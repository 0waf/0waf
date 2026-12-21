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
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

const eventSchemaVersion = 1

// eventStore is the single-writer SQLite event database. The event_id primary
// key makes replayed datagrams and archive imports idempotent.
type eventStore struct {
	db   *sql.DB
	path string
	rows atomic.Int64
	// bytes tracks the approximate or last-refreshed on-disk size of the main
	// database and WAL file. It is refreshed before quota checks and on close.
	bytes    atomic.Int64
	walBytes atomic.Int64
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
	store := &eventStore{db: db, path: path}
	if err := store.refreshDiskStats(); err != nil {
		return fail(err)
	}
	rows, err := store.count(context.Background())
	if err != nil {
		return fail(err)
	}
	store.rows.Store(rows)
	return store, nil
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
	return s.insertEncoded(ctx, event, payload)
}

func (s *eventStore) insertEncoded(
	ctx context.Context,
	event Event,
	payload []byte,
) (bool, error) {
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
	if rows == 1 {
		s.rows.Add(1)
		s.bytes.Add(int64(len(payload)) + 512)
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
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read deleted event count: %w", err)
	}
	if removed > 0 {
		s.rows.Add(-removed)
	}
	return removed, nil
}

func (s *eventStore) evictOldest(ctx context.Context, limit int64) (int64, error) {
	if limit <= 0 {
		return 0, nil
	}
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM events
		WHERE event_id IN (
			SELECT event_id FROM events
			ORDER BY ts_unix_ms ASC, event_id ASC
			LIMIT ?
		)
	`, limit)
	if err != nil {
		return 0, fmt.Errorf("evict oldest events: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read evicted event count: %w", err)
	}
	if removed > 0 {
		s.rows.Add(-removed)
	}
	return removed, nil
}

func (s *eventStore) refreshDiskStats() error {
	if isMemoryDatabasePath(s.path) {
		s.bytes.Store(0)
		s.walBytes.Store(0)
		return nil
	}
	mainInfo, err := os.Stat(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat event database file: %w", err)
	}
	var mainSize int64
	if mainInfo != nil {
		mainSize = mainInfo.Size()
	}
	walInfo, err := os.Stat(s.path + "-wal")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat event database WAL: %w", err)
	}
	var walSize int64
	if walInfo != nil {
		walSize = walInfo.Size()
	}
	s.walBytes.Store(walSize)
	s.bytes.Store(mainSize + walSize)
	return nil
}

func (s *eventStore) checkpointTruncate(ctx context.Context) error {
	if isMemoryDatabasePath(s.path) {
		return nil
	}
	var busy, logFrames, checkpointed int
	if err := s.db.QueryRowContext(
		ctx,
		"PRAGMA wal_checkpoint(TRUNCATE)",
	).Scan(&busy, &logFrames, &checkpointed); err != nil {
		return fmt.Errorf("checkpoint event database WAL: %w", err)
	}
	return nil
}

func (s *eventStore) freelistBytes(ctx context.Context) (int64, error) {
	if isMemoryDatabasePath(s.path) {
		return 0, nil
	}
	var pageSize, freelist int64
	if err := s.db.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("read event database page size: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freelist); err != nil {
		return 0, fmt.Errorf("read event database freelist: %w", err)
	}
	if freelist < 0 {
		freelist = 0
	}
	return freelist * pageSize, nil
}

// enforceQuota keeps the event table within row and on-disk byte bounds before
// a new event is written. It evicts oldest rows in batches, truncates the WAL,
// and reuses freed pages. The caller counts evictions and drops the incoming
// event when allowed is false.
func (s *eventStore) enforceQuota(
	ctx context.Context,
	maxRows int64,
	maxBytes int64,
	incomingBytes int64,
) (evicted int64, allowed bool, err error) {
	if maxRows > 0 && s.rows.Load() >= maxRows {
		batch := maxRows / 10
		if batch < 1 {
			batch = 1
		}
		if rows := s.rows.Load(); batch > rows {
			batch = rows
		}
		removed, err := s.evictOldest(ctx, batch)
		if err != nil {
			return evicted, false, err
		}
		evicted += removed
	}

	if maxBytes <= 0 {
		return evicted, true, nil
	}
	if err := s.refreshDiskStats(); err != nil {
		return evicted, false, err
	}
	budget := incomingBytes + 512
	walLimit := maxBytes / 8
	if walLimit < 4<<10 {
		walLimit = 4 << 10
	}
	if s.walBytes.Load() > walLimit {
		if err := s.checkpointTruncate(ctx); err != nil {
			return evicted, false, err
		}
		if err := s.refreshDiskStats(); err != nil {
			return evicted, false, err
		}
	}
	for attempt := 0; attempt < 8; attempt++ {
		free, err := s.freelistBytes(ctx)
		if err != nil {
			return evicted, false, err
		}
		if s.bytes.Load()-free+budget <= maxBytes {
			return evicted, true, nil
		}
		rows := s.rows.Load()
		if rows <= 0 {
			break
		}
		// Leave roughly 10% headroom so quota enforcement does not need an
		// expensive WAL checkpoint on every subsequent event.
		averageRowBytes := s.bytes.Load() / rows
		if averageRowBytes < 512 {
			averageRowBytes = 512
		}
		target := maxBytes - maxBytes/10 - budget
		if target < 0 {
			target = 0
		}
		need := s.bytes.Load() - free - target
		if need < budget {
			need = budget
		}
		batch := (need + averageRowBytes - 1) / averageRowBytes
		if batch < 1 {
			batch = 1
		}
		if batch > rows {
			batch = rows
		}
		removed, err := s.evictOldest(ctx, batch)
		if err != nil {
			return evicted, false, err
		}
		evicted += removed
		if err := s.checkpointTruncate(ctx); err != nil {
			return evicted, false, err
		}
		if err := s.refreshDiskStats(); err != nil {
			return evicted, false, err
		}
	}
	free, err := s.freelistBytes(ctx)
	if err != nil {
		return evicted, false, err
	}
	return evicted, s.bytes.Load()-free+budget <= maxBytes, nil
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
