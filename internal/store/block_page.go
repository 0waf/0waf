package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// BlockPageConfig is the singleton global custom block-page configuration.
type BlockPageConfig struct {
	ConfigJSON string
	SHA256     string
	UpdatedAt  string
}

// GetBlockPageConfig returns the stored global block-page config or
// ErrNotFound when the singleton has not been saved yet.
func (s *Store) GetBlockPageConfig(ctx context.Context) (BlockPageConfig, error) {
	var record BlockPageConfig
	err := s.db.QueryRowContext(ctx, `
		SELECT config_json, sha256, updated_at
		FROM block_page_config
		WHERE id = 1
	`).Scan(&record.ConfigJSON, &record.SHA256, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return BlockPageConfig{}, fmt.Errorf("%w: block page config", ErrNotFound)
	}
	if err != nil {
		return BlockPageConfig{}, fmt.Errorf("get block page config: %w", err)
	}
	return record, nil
}

// SaveBlockPageConfig upserts the singleton global block-page config and
// optionally records the apply that made it active in the same transaction.
func (s *Store) SaveBlockPageConfig(
	ctx context.Context,
	configJSON string,
	sha256Hex string,
	updatedAt string,
	apply *ApplyRecord,
) (BlockPageConfig, error) {
	if configJSON == "" {
		return BlockPageConfig{}, fmt.Errorf("%w: config JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		configJSON,
		sha256Hex,
		"sha256 does not match config JSON",
	)
	if err != nil {
		return BlockPageConfig{}, err
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return BlockPageConfig{}, err
		}
		updatedAt = normalized
	}
	err = s.withTx(ctx, "block page config save", apply, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO block_page_config (id, config_json, sha256, updated_at)
			VALUES (1, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				config_json = excluded.config_json,
				sha256 = excluded.sha256,
				updated_at = excluded.updated_at
		`, configJSON, actualHash, updatedAt); err != nil {
			return fmt.Errorf("save block page config: %w", err)
		}
		return nil
	})
	if err != nil {
		return BlockPageConfig{}, err
	}
	return BlockPageConfig{
		ConfigJSON: configJSON,
		SHA256:     actualHash,
		UpdatedAt:  updatedAt,
	}, nil
}
