package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RuntimeRuleCatalog is the singleton imported vulnerability rule package used
// by the control plane. An absent record means the runtime catalog is empty.
type RuntimeRuleCatalog struct {
	PackageJSON string
	SHA256      string
	UpdatedAt   string
}

// GetRuntimeRuleCatalog returns the imported runtime rule package or
// ErrNotFound when no runtime catalog has been imported.
func (s *Store) GetRuntimeRuleCatalog(ctx context.Context) (RuntimeRuleCatalog, error) {
	var record RuntimeRuleCatalog
	err := s.db.QueryRowContext(ctx, `
		SELECT package_json, sha256, updated_at
		FROM runtime_rule_catalog
		WHERE id = 1
	`).Scan(&record.PackageJSON, &record.SHA256, &record.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return RuntimeRuleCatalog{}, fmt.Errorf("%w: runtime rule catalog", ErrNotFound)
	}
	if err != nil {
		return RuntimeRuleCatalog{}, fmt.Errorf("get runtime rule catalog: %w", err)
	}
	return record, nil
}

// SaveRuntimeRuleCatalog upserts the singleton runtime rule package and
// optionally records the apply that made it active.
func (s *Store) SaveRuntimeRuleCatalog(
	ctx context.Context,
	packageJSON string,
	sha256Hex string,
	updatedAt string,
	apply *ApplyRecord,
) (RuntimeRuleCatalog, error) {
	if packageJSON == "" {
		return RuntimeRuleCatalog{}, fmt.Errorf("%w: rule package JSON is required", ErrInvalidInput)
	}
	actualHash, err := resolveDocumentHash(
		packageJSON,
		sha256Hex,
		"sha256 does not match rule package JSON",
	)
	if err != nil {
		return RuntimeRuleCatalog{}, err
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return RuntimeRuleCatalog{}, err
		}
		updatedAt = normalized
	}
	err = s.withTx(ctx, "runtime rule catalog save", apply, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO runtime_rule_catalog (id, package_json, sha256, updated_at)
			VALUES (1, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				package_json = excluded.package_json,
				sha256 = excluded.sha256,
				updated_at = excluded.updated_at
		`, packageJSON, actualHash, updatedAt); err != nil {
			return fmt.Errorf("save runtime rule catalog: %w", err)
		}
		return nil
	})
	if err != nil {
		return RuntimeRuleCatalog{}, err
	}
	return RuntimeRuleCatalog{
		PackageJSON: packageJSON,
		SHA256:      actualHash,
		UpdatedAt:   updatedAt,
	}, nil
}
