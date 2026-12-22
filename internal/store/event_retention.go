package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// EventRetentionRecord is the persisted console override for attack-log
// retention. Zero values disable time-based cleanup for the corresponding
// storage layer.
type EventRetentionRecord struct {
	RetentionDays        int
	ArchiveRetentionDays int
	UpdatedAt            string
}

// GetEventRetentionConfig returns the persisted retention override or
// ErrNotFound.
func (s *Store) GetEventRetentionConfig(
	ctx context.Context,
) (EventRetentionRecord, error) {
	var record EventRetentionRecord
	err := s.db.QueryRowContext(ctx, `
		SELECT retention_days, archive_retention_days, updated_at
		FROM event_retention_config
		WHERE id = 1
	`).Scan(
		&record.RetentionDays,
		&record.ArchiveRetentionDays,
		&record.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRetentionRecord{}, fmt.Errorf(
			"%w: event retention config",
			ErrNotFound,
		)
	}
	if err != nil {
		return EventRetentionRecord{}, fmt.Errorf(
			"get event retention config: %w",
			err,
		)
	}
	return record, nil
}

// SaveEventRetentionConfig upserts the singleton retention override.
func (s *Store) SaveEventRetentionConfig(
	ctx context.Context,
	retentionDays int,
	archiveRetentionDays int,
	updatedAt string,
) (EventRetentionRecord, error) {
	if retentionDays < 0 || archiveRetentionDays < 0 {
		return EventRetentionRecord{}, fmt.Errorf(
			"%w: retention days must not be negative",
			ErrInvalidInput,
		)
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return EventRetentionRecord{}, err
		}
		updatedAt = normalized
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO event_retention_config (
			id, retention_days, archive_retention_days, updated_at
		)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			retention_days = excluded.retention_days,
			archive_retention_days = excluded.archive_retention_days,
			updated_at = excluded.updated_at
	`, retentionDays, archiveRetentionDays, updatedAt); err != nil {
		return EventRetentionRecord{}, fmt.Errorf(
			"save event retention config: %w",
			err,
		)
	}
	return EventRetentionRecord{
		RetentionDays:        retentionDays,
		ArchiveRetentionDays: archiveRetentionDays,
		UpdatedAt:            updatedAt,
	}, nil
}

// DeleteEventRetentionConfig removes the singleton override if present.
func (s *Store) DeleteEventRetentionConfig(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM event_retention_config WHERE id = 1`,
	); err != nil {
		return fmt.Errorf("delete event retention config: %w", err)
	}
	return nil
}

// ReadEventRetentionConfigSnapshot reads the console override from control.db
// without migrating or writing the database. It is used by logd before
// control starts so persisted retention settings apply on restart.
func ReadEventRetentionConfigSnapshot(
	ctx context.Context,
	dbPath string,
) (EventRetentionRecord, bool, error) {
	if dbPath == "" {
		return EventRetentionRecord{}, false,
			errors.New("control database path is required")
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return EventRetentionRecord{}, false, nil
		}
		return EventRetentionRecord{}, false,
			fmt.Errorf("inspect control database: %w", err)
	}
	absolute, err := filepath.Abs(dbPath)
	if err != nil {
		return EventRetentionRecord{}, false, err
	}
	u := url.URL{Scheme: "file", Path: absolute}
	query := u.Query()
	query.Set("mode", "ro")
	query.Set("_busy_timeout", fmt.Sprintf("%d", busyTimeoutMS))
	query.Set("_query_only", "1")
	u.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return EventRetentionRecord{}, false,
			fmt.Errorf("open control database read-only: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	var tableName string
	err = db.QueryRowContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type = 'table' AND name = 'event_retention_config'
	`).Scan(&tableName)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRetentionRecord{}, false, nil
	}
	if err != nil {
		return EventRetentionRecord{}, false,
			fmt.Errorf("look up event retention config table: %w", err)
	}
	var record EventRetentionRecord
	err = db.QueryRowContext(ctx, `
		SELECT retention_days, archive_retention_days, updated_at
		FROM event_retention_config
		WHERE id = 1
	`).Scan(
		&record.RetentionDays,
		&record.ArchiveRetentionDays,
		&record.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return EventRetentionRecord{}, false, nil
	}
	if err != nil {
		return EventRetentionRecord{}, false,
			fmt.Errorf("read event retention config: %w", err)
	}
	return record, true, nil
}
