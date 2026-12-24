// Package store owns the control SQLite database and its schema.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

const (
	busyTimeoutMS = 5000
)

var (
	// ErrConflict reports a uniqueness conflict.
	ErrConflict = errors.New("resource already exists")
	// ErrNotFound reports a missing resource.
	ErrNotFound = errors.New("resource not found")
	// ErrVersionConflict reports a stale revision precondition.
	ErrVersionConflict = errors.New("version conflict")
	// ErrInvalidDocument reports a document whose hash does not match.
	ErrInvalidDocument = errors.New("invalid document")
	// ErrInvalidInput reports a resource that fails validation.
	ErrInvalidInput = errors.New("invalid input")
	// ErrPreconditionFailed reports a stale conditional update or delete.
	ErrPreconditionFailed = errors.New("resource was modified")
)

// Store is a single-writer handle for the control database.
type Store struct {
	db *sql.DB

	auditMu   sync.RWMutex
	auditSink func(AuditEntry)
}

// Open opens the SQLite database, applies the required connection PRAGMAs,
// runs all migrations, and returns a control store.
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("database path is required")
	}

	if !isMemoryPath(path) {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// A single connection guarantees that connection-local PRAGMAs remain in
	// effect and matches the single-writer control-plane model.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	closeOnError := func(err error) (*Store, error) {
		_ = db.Close()
		return nil, err
	}

	if err := db.PingContext(ctx); err != nil {
		return closeOnError(fmt.Errorf("ping sqlite: %w", err))
	}
	if err := verifyPragmas(ctx, db, isMemoryPath(path)); err != nil {
		return closeOnError(err)
	}
	if err := migrate(ctx, db); err != nil {
		return closeOnError(fmt.Errorf("migrate control database: %w", err))
	}
	if !isMemoryPath(path) {
		// A previous process crash may have left in-flight login attempt
		// reservations behind. The control database has a single writer, so
		// clearing them at startup is safe and prevents permanent lockout.
		if _, err := db.ExecContext(ctx,
			"UPDATE login_rate_limits SET pending_attempts = 0 WHERE pending_attempts <> 0",
		); err != nil {
			return closeOnError(fmt.Errorf("reset pending login attempts: %w", err))
		}
		// Control database files contain session hashes, encrypted secrets,
		// audit history, and runtime state. Tighten the main file mode on
		// startup for existing volumes as well as fresh databases.
		if err := os.Chmod(path, 0o600); err != nil {
			return closeOnError(fmt.Errorf("tighten control database permissions: %w", err))
		}
	}

	return &Store{db: db}, nil
}

// Close closes the database handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Ping checks that the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// JournalMode returns the current SQLite journal mode.
func (s *Store) JournalMode(ctx context.Context) (string, error) {
	var mode string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return "", fmt.Errorf("read journal_mode: %w", err)
	}
	return strings.ToLower(mode), nil
}

func requireSite(ctx context.Context, queryer queryer, siteID string) error {
	var found int
	err := queryer.QueryRowContext(ctx, "SELECT 1 FROM sites WHERE id = ?", siteID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: site %q", ErrNotFound, siteID)
	}
	if err != nil {
		return fmt.Errorf("check site: %w", err)
	}
	return nil
}

func hashDocument(documentJSON string) string {
	sum := sha256.Sum256([]byte(documentJSON))
	return hex.EncodeToString(sum[:])
}

func resolveDocumentHash(
	documentJSON, supplied, mismatchDetail string,
) (string, error) {
	actual := hashDocument(documentJSON)
	if supplied == "" {
		return actual, nil
	}
	if !strings.EqualFold(supplied, actual) {
		return "", fmt.Errorf("%w: %s", ErrInvalidDocument, mismatchDetail)
	}
	return actual, nil
}

func (s *Store) withTx(
	ctx context.Context,
	label string,
	apply *ApplyRecord,
	fn func(*sql.Tx) error,
) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin %s: %w", label, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if apply != nil {
		if _, err := insertApplyRecordTx(ctx, tx, *apply); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", label, err)
	}
	return nil
}

func sqliteDSN(path string) string {
	if isMemoryPath(path) {
		// _journal_mode=wal is ignored for in-memory databases; kept for a
		// uniform DSN shape with the persistent path below.
		return "file::memory:?_journal_mode=wal&_foreign_keys=1&_busy_timeout=5000&_synchronous=full"
	}

	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Set("_journal_mode", "wal")
	q.Set("_foreign_keys", "1")
	q.Set("_busy_timeout", fmt.Sprintf("%d", busyTimeoutMS))
	q.Set("_synchronous", "full")
	u.RawQuery = q.Encode()
	return u.String()
}

func isMemoryPath(path string) bool {
	return path == ":memory:" || strings.HasPrefix(path, "file::memory:")
}

func verifyPragmas(ctx context.Context, db *sql.DB, memory bool) error {
	var foreignKeys int
	if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("read foreign_keys: %w", err)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("foreign_keys pragma is %d, want 1", foreignKeys)
	}

	var busyTimeout int
	if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		return fmt.Errorf("read busy_timeout: %w", err)
	}
	if busyTimeout != busyTimeoutMS {
		return fmt.Errorf("busy_timeout pragma is %d, want %d", busyTimeout, busyTimeoutMS)
	}

	var journalMode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		return fmt.Errorf("read journal_mode: %w", err)
	}
	// In-memory databases cannot use WAL; persistent control databases must.
	if !memory && strings.ToLower(journalMode) != "wal" {
		return fmt.Errorf("journal_mode is %q, want wal", journalMode)
	}
	return nil
}

func isUniqueViolation(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint failed") ||
		strings.Contains(msg, "constraint failed: unique")
}
