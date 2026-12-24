package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// SyslogConfigRecord is the persisted UI override for syslog forwarding.
// ConfigJSON contains only non-secret configuration (TLS file paths are paths,
// never key material).
type SyslogConfigRecord struct {
	ConfigJSON string
	SHA256     string
	UpdatedAt  string
}

// GetSyslogConfig returns the persisted syslog override or ErrNotFound.
func (s *Store) GetSyslogConfig(ctx context.Context) (SyslogConfigRecord, error) {
	var record SyslogConfigRecord
	err := s.db.QueryRowContext(ctx, `
		SELECT config_json, sha256, updated_at
		FROM syslog_config
		WHERE id = 1
	`).Scan(&record.ConfigJSON, &record.SHA256, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SyslogConfigRecord{}, fmt.Errorf("%w: syslog config", ErrNotFound)
	}
	if err != nil {
		return SyslogConfigRecord{}, fmt.Errorf("get syslog config: %w", err)
	}
	return record, nil
}

// SaveSyslogConfig upserts the singleton UI override and verifies its digest.
func (s *Store) SaveSyslogConfig(
	ctx context.Context,
	configJSON string,
	sha256Hex string,
	updatedAt string,
) (SyslogConfigRecord, error) {
	if strings.TrimSpace(configJSON) == "" {
		return SyslogConfigRecord{}, fmt.Errorf("%w: config JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		configJSON,
		sha256Hex,
		"sha256 does not match config JSON",
	)
	if err != nil {
		return SyslogConfigRecord{}, err
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return SyslogConfigRecord{}, err
		}
		updatedAt = normalized
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO syslog_config (id, config_json, sha256, updated_at)
		VALUES (1, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			config_json = excluded.config_json,
			sha256 = excluded.sha256,
			updated_at = excluded.updated_at
	`, configJSON, actualHash, updatedAt); err != nil {
		return SyslogConfigRecord{}, fmt.Errorf("save syslog config: %w", err)
	}
	return SyslogConfigRecord{
		ConfigJSON: configJSON,
		SHA256:     actualHash,
		UpdatedAt:  updatedAt,
	}, nil
}

// DeleteSyslogConfig removes the singleton override if present.
func (s *Store) DeleteSyslogConfig(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM syslog_config WHERE id = 1`,
	); err != nil {
		return fmt.Errorf("delete syslog config: %w", err)
	}
	return nil
}

// ReadSyslogConfigSnapshot reads the UI override from control.db without
// migrating or writing the database. It is used by logd before control starts
// so persisted UI settings take effect before any forwarding begins.
func ReadSyslogConfigSnapshot(
	ctx context.Context,
	dbPath string,
) (SyslogConfigRecord, bool, error) {
	if dbPath == "" {
		return SyslogConfigRecord{}, false, errors.New("control database path is required")
	}
	if _, err := os.Stat(dbPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyslogConfigRecord{}, false, nil
		}
		return SyslogConfigRecord{}, false, fmt.Errorf("inspect control database: %w", err)
	}
	absolute, err := filepath.Abs(dbPath)
	if err != nil {
		return SyslogConfigRecord{}, false, err
	}
	u := url.URL{Scheme: "file", Path: absolute}
	query := u.Query()
	query.Set("mode", "ro")
	query.Set("_busy_timeout", fmt.Sprintf("%d", busyTimeoutMS))
	query.Set("_query_only", "1")
	u.RawQuery = query.Encode()

	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return SyslogConfigRecord{}, false, fmt.Errorf("open control database read-only: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	var tableName string
	err = db.QueryRowContext(ctx, `
		SELECT name FROM sqlite_master
		WHERE type = 'table' AND name = 'syslog_config'
	`).Scan(&tableName)
	if errors.Is(err, sql.ErrNoRows) {
		return SyslogConfigRecord{}, false, nil
	}
	if err != nil {
		return SyslogConfigRecord{}, false, fmt.Errorf("look up syslog config table: %w", err)
	}
	var record SyslogConfigRecord
	err = db.QueryRowContext(ctx, `
		SELECT config_json, sha256, updated_at
		FROM syslog_config
		WHERE id = 1
	`).Scan(&record.ConfigJSON, &record.SHA256, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SyslogConfigRecord{}, false, nil
	}
	if err != nil {
		return SyslogConfigRecord{}, false, fmt.Errorf("read syslog config: %w", err)
	}
	return record, true, nil
}
