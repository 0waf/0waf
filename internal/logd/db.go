package logd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const eventSchemaVersion = 1

// eventStore is the single-writer SQLite event database. The event_id primary
// key makes replayed datagrams and archive imports idempotent.
type eventStore struct {
	db *sql.DB
}

func openEventStore(path string) (*eventStore, error) {
	if path == "" {
		return nil, errors.New("event database path is required")
	}
	if !isMemoryDatabasePath(path) {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create event database directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", eventDatabaseDSN(path))
	if err != nil {
		return nil, fmt.Errorf("open event database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	fail := func(err error) (*eventStore, error) {
		_ = db.Close()
		return nil, err
	}
	if err := db.Ping(); err != nil {
		return fail(fmt.Errorf("ping event database: %w", err))
	}
	if err := ensureEventSchema(db); err != nil {
		return fail(err)
	}
	if !isMemoryDatabasePath(path) {
		if err := os.Chmod(path, 0o600); err != nil {
			return fail(fmt.Errorf("tighten event database permissions: %w", err))
		}
	}
	return &eventStore{db: db}, nil
}

func ensureEventSchema(db *sql.DB) error {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read event schema version: %w", err)
	}
	if version > eventSchemaVersion {
		return fmt.Errorf(
			"event database schema version %d is newer than supported version %d",
			version, eventSchemaVersion,
		)
	}

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin event schema transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	statements := []string{
		`CREATE TABLE IF NOT EXISTS events (
			event_id TEXT PRIMARY KEY,
			schema_version INTEGER NOT NULL,
			ts TEXT NOT NULL,
			ts_unix_ms INTEGER NOT NULL,
			event_type TEXT NOT NULL DEFAULT '',
			request_id TEXT NOT NULL DEFAULT '',
			site_id TEXT NOT NULL,
			exception_id TEXT NOT NULL DEFAULT '',
			policy_revision INTEGER NOT NULL DEFAULT 0,
			pack_id TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			would_block INTEGER NOT NULL DEFAULT 0,
			status INTEGER NOT NULL DEFAULT 0,
			stage TEXT NOT NULL DEFAULT '',
			rule_id TEXT NOT NULL DEFAULT '',
			family TEXT NOT NULL DEFAULT '',
			field TEXT NOT NULL DEFAULT '',
			confidence TEXT NOT NULL DEFAULT '',
			trusted_client_ip TEXT NOT NULL DEFAULT '',
			bytes_inspected INTEGER NOT NULL DEFAULT 0,
			body_mode TEXT NOT NULL DEFAULT '',
			decision_reason TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL,
			ingested_at_ms INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS events_site_ts_idx
			ON events (site_id, ts_unix_ms)`,
		`CREATE INDEX IF NOT EXISTS events_action_ts_idx
			ON events (action, ts_unix_ms)`,
		`CREATE INDEX IF NOT EXISTS events_rule_ts_idx
			ON events (rule_id, ts_unix_ms)`,
		`CREATE INDEX IF NOT EXISTS events_ts_idx
			ON events (ts_unix_ms)`,
		`CREATE INDEX IF NOT EXISTS events_request_idx
			ON events (request_id)`,
		fmt.Sprintf("PRAGMA user_version = %d", eventSchemaVersion),
	}
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			return fmt.Errorf("apply event schema: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit event schema: %w", err)
	}
	return nil
}

// insert writes one event and reports whether it was new. Duplicate event IDs
// are ignored rather than overwritten.
func (s *eventStore) insert(ctx context.Context, event Event) (bool, error) {
	payload, err := json.Marshal(event)
	if err != nil {
		return false, fmt.Errorf("marshal event: %w", err)
	}
	ts := event.OccurredAt()
	wouldBlock := 0
	if event.WouldBlock {
		wouldBlock = 1
	}

	result, err := s.db.ExecContext(ctx, `
		INSERT OR IGNORE INTO events (
			event_id, schema_version, ts, ts_unix_ms, event_type, request_id,
			site_id, exception_id, policy_revision, pack_id,
			action, would_block, status, stage, rule_id, family, field,
			confidence, trusted_client_ip, bytes_inspected, body_mode,
			decision_reason, payload_json, ingested_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		event.EventID, event.SchemaVersion, event.Timestamp, ts.UnixMilli(),
		event.EventType, event.RequestID, event.SiteID,
		event.ExceptionID, event.PolicyRevision, event.PackID, event.Action,
		wouldBlock, event.Status, event.Stage, event.RuleID, event.Family,
		event.Field, event.Confidence, event.TrustedClientIP,
		event.BytesInspected, event.BodyMode, event.DecisionReason,
		string(payload), time.Now().UTC().UnixMilli(),
	)
	if err != nil {
		return false, fmt.Errorf("insert event: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("read inserted event count: %w", err)
	}
	return rows == 1, nil
}

// deleteOlderThan is the event retention primitive. It removes rows whose
// event timestamp is older than the cutoff.
func (s *eventStore) deleteOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx,
		"DELETE FROM events WHERE ts_unix_ms < ?", cutoff.UTC().UnixMilli(),
	)
	if err != nil {
		return 0, fmt.Errorf("delete expired events: %w", err)
	}
	return result.RowsAffected()
}

func (s *eventStore) count(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM events").Scan(&count); err != nil {
		return 0, fmt.Errorf("count events: %w", err)
	}
	return count, nil
}

func (s *eventStore) payload(ctx context.Context, eventID string) (string, error) {
	var payload string
	err := s.db.QueryRowContext(ctx,
		"SELECT payload_json FROM events WHERE event_id = ?", eventID,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return "", sql.ErrNoRows
	}
	if err != nil {
		return "", fmt.Errorf("read event payload: %w", err)
	}
	return payload, nil
}

func (s *eventStore) close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func eventDatabaseDSN(path string) string {
	if isMemoryDatabasePath(path) {
		return "file::memory:?_foreign_keys=1&_busy_timeout=5000"
	}
	u := url.URL{Scheme: "file", Path: path}
	query := u.Query()
	query.Set("_journal_mode", "wal")
	query.Set("_foreign_keys", "1")
	query.Set("_busy_timeout", "5000")
	query.Set("_synchronous", "normal")
	u.RawQuery = query.Encode()
	return u.String()
}

func isMemoryDatabasePath(path string) bool {
	return path == ":memory:" || strings.HasPrefix(path, "file::memory:")
}
