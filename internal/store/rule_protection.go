package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RuleProtectionConfig is the singleton global rule protection configuration
// row: the default protection policy and global custom rule library.
type RuleProtectionConfig struct {
	ConfigJSON string
	SHA256     string
	UpdatedAt  string
}

// GetRuleProtectionConfig returns the stored global rule protection config or
// ErrNotFound when the singleton has not been saved yet.
func (s *Store) GetRuleProtectionConfig(ctx context.Context) (RuleProtectionConfig, error) {
	var record RuleProtectionConfig
	err := s.db.QueryRowContext(ctx, `
		SELECT config_json, sha256, updated_at
		FROM rule_protection_config
		WHERE id = 1
	`).Scan(&record.ConfigJSON, &record.SHA256, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RuleProtectionConfig{}, fmt.Errorf("%w: rule protection config", ErrNotFound)
	}
	if err != nil {
		return RuleProtectionConfig{}, fmt.Errorf("get rule protection config: %w", err)
	}
	return record, nil
}

// SaveRuleProtectionConfig upserts the singleton global rule protection config
// and optionally records the apply that made it active.
func (s *Store) SaveRuleProtectionConfig(
	ctx context.Context,
	configJSON string,
	sha256Hex string,
	updatedAt string,
	apply *ApplyRecord,
) (RuleProtectionConfig, error) {
	if configJSON == "" {
		return RuleProtectionConfig{}, fmt.Errorf("%w: config JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		configJSON,
		sha256Hex,
		"sha256 does not match config JSON",
	)
	if err != nil {
		return RuleProtectionConfig{}, err
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return RuleProtectionConfig{}, err
		}
		updatedAt = normalized
	}
	err = s.withTx(ctx, "rule protection config save", apply, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_protection_config (id, config_json, sha256, updated_at)
			VALUES (1, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				config_json = excluded.config_json,
				sha256 = excluded.sha256,
				updated_at = excluded.updated_at
		`, configJSON, actualHash, updatedAt); err != nil {
			return fmt.Errorf("save rule protection config: %w", err)
		}
		return nil
	})
	if err != nil {
		return RuleProtectionConfig{}, err
	}
	return RuleProtectionConfig{
		ConfigJSON: configJSON,
		SHA256:     actualHash,
		UpdatedAt:  updatedAt,
	}, nil
}
