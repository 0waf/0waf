package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// CertificateAPIKey is the persisted hash of the external certificate API key.
// The raw key is never stored.
type CertificateAPIKey struct {
	KeyHash   string
	UpdatedAt string
}

// GetCertificateAPIKey returns the configured external certificate API key
// hash or ErrNotFound when no key is configured.
func (s *Store) GetCertificateAPIKey(ctx context.Context) (CertificateAPIKey, error) {
	var key CertificateAPIKey
	err := s.db.QueryRowContext(ctx, `
		SELECT key_hash, updated_at
		FROM certificate_api_key
		WHERE id = 1
	`).Scan(&key.KeyHash, &key.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return CertificateAPIKey{}, fmt.Errorf("%w: certificate API key is not configured", ErrNotFound)
	}
	if err != nil {
		return CertificateAPIKey{}, fmt.Errorf("get certificate API key: %w", err)
	}
	return key, nil
}

// SetCertificateAPIKey replaces the single certificate API key hash.
func (s *Store) SetCertificateAPIKey(
	ctx context.Context,
	keyHash string,
	updatedAt string,
) (CertificateAPIKey, error) {
	if !validTokenHash(keyHash) {
		return CertificateAPIKey{}, fmt.Errorf(
			"%w: certificate API key hash must be 64 lowercase hex characters",
			ErrInvalidInput,
		)
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return CertificateAPIKey{}, err
		}
		updatedAt = normalized
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO certificate_api_key (id, key_hash, updated_at)
		VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			key_hash = excluded.key_hash,
			updated_at = excluded.updated_at
	`, keyHash, updatedAt); err != nil {
		return CertificateAPIKey{}, fmt.Errorf("set certificate API key: %w", err)
	}
	return CertificateAPIKey{KeyHash: keyHash, UpdatedAt: updatedAt}, nil
}

// DeleteCertificateAPIKey removes the configured external certificate API key.
func (s *Store) DeleteCertificateAPIKey(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM certificate_api_key WHERE id = 1`); err != nil {
		return fmt.Errorf("delete certificate API key: %w", err)
	}
	return nil
}
