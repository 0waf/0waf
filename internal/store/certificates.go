package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Certificate is one imported certificate record. The private key is always
// stored encrypted; CertificatePEM is the public chain and is never exposed by
// the HTTP API.
type Certificate struct {
	ID                       string
	Name                     string
	CommonName               string
	SANsJSON                 string
	Issuer                   string
	Serial                   string
	NotBefore                string
	NotAfter                 string
	FingerprintSHA256        string
	ChainLength              int
	CertificatePEM           string
	CertSHA256               string
	PrivateKeyCiphertext     []byte
	EncryptionNonce          []byte
	EncryptionKeyFingerprint string
	EncryptionKeyVersion     string
	MaterializedDir          string
	CertificatePath          string
	KeyPath                  string
	CreatedAt                string
	UpdatedAt                string
}

const certificateColumns = `
	id, name, common_name, sans_json, issuer, serial,
	not_before, not_after, fingerprint_sha256, chain_length,
	certificate_pem, cert_sha256,
	private_key_ciphertext, encryption_nonce,
	encryption_key_fingerprint, encryption_key_version,
	materialized_dir, certificate_path, key_path,
	created_at, updated_at
`

// CreateCertificate inserts an imported certificate. Duplicate names return
// ErrConflict.
func (s *Store) CreateCertificate(
	ctx context.Context,
	cert Certificate,
) (Certificate, error) {
	if err := validateCertificateRecord(cert); err != nil {
		return Certificate{}, err
	}
	if err := setCreateTimestamps(&cert.CreatedAt, &cert.UpdatedAt); err != nil {
		return Certificate{}, err
	}

	_, err := s.db.ExecContext(ctx, `
		INSERT INTO certificates (
			`+certificateColumns+`
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		cert.ID,
		cert.Name,
		cert.CommonName,
		cert.SANsJSON,
		cert.Issuer,
		cert.Serial,
		cert.NotBefore,
		cert.NotAfter,
		cert.FingerprintSHA256,
		cert.ChainLength,
		cert.CertificatePEM,
		cert.CertSHA256,
		cert.PrivateKeyCiphertext,
		cert.EncryptionNonce,
		cert.EncryptionKeyFingerprint,
		cert.EncryptionKeyVersion,
		cert.MaterializedDir,
		cert.CertificatePath,
		cert.KeyPath,
		cert.CreatedAt,
		cert.UpdatedAt,
	)
	if err != nil {
		return Certificate{}, mapCertificateWriteError(err, cert.Name)
	}
	return cert, nil
}

// ListCertificates returns all certificates in stable creation order.
func (s *Store) ListCertificates(ctx context.Context) ([]Certificate, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+certificateColumns+`
		FROM certificates
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	defer rows.Close()

	certificates := make([]Certificate, 0)
	for rows.Next() {
		cert, err := scanCertificate(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate: %w", err)
		}
		certificates = append(certificates, cert)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	return certificates, nil
}

// GetCertificate returns one certificate or ErrNotFound.
func (s *Store) GetCertificate(ctx context.Context, id string) (Certificate, error) {
	return getCertificate(ctx, s.db, id)
}

// GetCertificateByName returns one certificate by unique name or ErrNotFound.
func (s *Store) GetCertificateByName(
	ctx context.Context,
	name string,
) (Certificate, error) {
	cert, err := scanCertificate(s.db.QueryRowContext(ctx, `
		SELECT `+certificateColumns+`
		FROM certificates
		WHERE name = ?
	`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, fmt.Errorf("%w: certificate %q", ErrNotFound, name)
	}
	if err != nil {
		return Certificate{}, fmt.Errorf("get certificate by name: %w", err)
	}
	return cert, nil
}

// UpdateCertificate replaces the mutable metadata and encrypted key material
// of an existing certificate while preserving its id, name, and created_at.
// When expectedUpdatedAt is non-empty, a different current updated_at returns
// ErrPreconditionFailed and no row is modified.
func (s *Store) UpdateCertificate(
	ctx context.Context,
	cert Certificate,
	expectedUpdatedAt string,
) (Certificate, error) {
	if err := validateCertificateRecord(cert); err != nil {
		return Certificate{}, err
	}
	err := s.withTx(ctx, "certificate update", nil, func(tx *sql.Tx) error {
		current, err := getCertificate(ctx, tx, cert.ID)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		cert.ID = current.ID
		cert.Name = current.Name
		cert.CreatedAt = current.CreatedAt
		normalized, err := normalizeStoredTime(cert.UpdatedAt)
		if err != nil {
			return err
		}
		if normalized == current.UpdatedAt {
			normalized = nowStoredTime()
		}
		cert.UpdatedAt = normalized
		result, err := tx.ExecContext(ctx, `
			UPDATE certificates
			SET common_name = ?, sans_json = ?, issuer = ?, serial = ?,
				not_before = ?, not_after = ?, fingerprint_sha256 = ?, chain_length = ?,
				certificate_pem = ?, cert_sha256 = ?,
				private_key_ciphertext = ?, encryption_nonce = ?,
				encryption_key_fingerprint = ?, encryption_key_version = ?,
				materialized_dir = ?, certificate_path = ?, key_path = ?,
				updated_at = ?
			WHERE id = ? AND updated_at = ?
		`,
			cert.CommonName,
			cert.SANsJSON,
			cert.Issuer,
			cert.Serial,
			cert.NotBefore,
			cert.NotAfter,
			cert.FingerprintSHA256,
			cert.ChainLength,
			cert.CertificatePEM,
			cert.CertSHA256,
			cert.PrivateKeyCiphertext,
			cert.EncryptionNonce,
			cert.EncryptionKeyFingerprint,
			cert.EncryptionKeyVersion,
			cert.MaterializedDir,
			cert.CertificatePath,
			cert.KeyPath,
			cert.UpdatedAt,
			cert.ID,
			current.UpdatedAt,
		)
		if err != nil {
			return mapCertificateWriteError(err, cert.Name)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read certificate update count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: certificate %q", ErrPreconditionFailed, cert.ID)
		}
		return nil
	})
	if err != nil {
		return Certificate{}, err
	}
	return cert, nil
}

// CertificateKeyRotation carries the new encrypted private key material for
// one certificate during an offline master key rotation. Identity, certificate
// metadata, materialization paths, and created_at are not part of the update,
// so they remain unchanged.
type CertificateKeyRotation struct {
	ID                       string
	PrivateKeyCiphertext     []byte
	EncryptionNonce          []byte
	EncryptionKeyFingerprint string
	EncryptionKeyVersion     string
}

// RuleFeedTokenRotation carries the newly enveloped rule-feed subscription
// token for an offline master key rotation. The token mask and URL override
// remain unchanged.
type RuleFeedTokenRotation struct {
	Ciphertext     []byte
	Nonce          []byte
	KeyFingerprint string
	KeyVersion     string
}

// RotateCertificateMasterKeys atomically replaces the encrypted private key
// material for all rotations and appends audit in the same SQLite transaction.
// Every rotated row receives the same updated_at value: updatedAt when
// provided, otherwise one UTC RFC3339Nano timestamp captured once for the
// batch. Only the encrypted-key columns and updated_at are written. Any error
// (invalid input, a missing certificate, a database failure, or an audit
// insertion failure) rolls back every certificate update and the audit insert.
//
// The audit entry is sanitized by the same path as RecordAudit before it is
// inserted, so sensitive keys and PEM values are redacted consistently.
func (s *Store) RotateCertificateMasterKeys(
	ctx context.Context,
	rotations []CertificateKeyRotation,
	updatedAt string,
	audit AuditEntry,
) (AuditEntry, error) {
	return s.RotateMasterKeys(ctx, rotations, nil, updatedAt, audit)
}

// RotateMasterKeys atomically replaces all encrypted certificate private keys,
// optionally re-encrypts the singleton rule-feed subscription token, and
// appends one sanitized audit entry in a single SQLite transaction. Any
// validation or database failure rolls back every certificate and token update
// as well as the audit insert.
func (s *Store) RotateMasterKeys(
	ctx context.Context,
	rotations []CertificateKeyRotation,
	tokenRotation *RuleFeedTokenRotation,
	updatedAt string,
	audit AuditEntry,
) (AuditEntry, error) {
	seen := make(map[string]struct{}, len(rotations))
	for _, rotation := range rotations {
		if err := validateCertificateKeyRotation(rotation); err != nil {
			return AuditEntry{}, err
		}
		if _, exists := seen[rotation.ID]; exists {
			return AuditEntry{}, fmt.Errorf(
				"%w: duplicate certificate id %q",
				ErrInvalidInput,
				rotation.ID,
			)
		}
		seen[rotation.ID] = struct{}{}
	}
	if tokenRotation != nil {
		if err := validateRuleFeedTokenRotation(*tokenRotation); err != nil {
			return AuditEntry{}, err
		}
	}
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(updatedAt)
		if err != nil {
			return AuditEntry{}, err
		}
		updatedAt = normalized
	}

	var recorded AuditEntry
	err := s.withTx(ctx, "certificate master key rotation", nil, func(tx *sql.Tx) error {
		for _, rotation := range rotations {
			result, err := tx.ExecContext(ctx, `
				UPDATE certificates
				SET private_key_ciphertext = ?,
					encryption_nonce = ?,
					encryption_key_fingerprint = ?,
					encryption_key_version = ?,
					updated_at = ?
				WHERE id = ?
			`,
				rotation.PrivateKeyCiphertext,
				rotation.EncryptionNonce,
				rotation.EncryptionKeyFingerprint,
				rotation.EncryptionKeyVersion,
				updatedAt,
				rotation.ID,
			)
			if err != nil {
				return fmt.Errorf(
					"update certificate %q encrypted private key: %w",
					rotation.ID,
					err,
				)
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf(
					"read certificate %q rotation count: %w",
					rotation.ID,
					err,
				)
			}
			if affected != 1 {
				return fmt.Errorf("%w: certificate %q", ErrNotFound, rotation.ID)
			}
		}

		if tokenRotation != nil {
			result, err := tx.ExecContext(ctx, `
				UPDATE rule_feed_config
				SET token_ciphertext = ?,
					token_nonce = ?,
					token_key_fingerprint = ?,
					token_key_version = ?,
					updated_at = ?
				WHERE id = 1
			`,
				tokenRotation.Ciphertext,
				tokenRotation.Nonce,
				tokenRotation.KeyFingerprint,
				tokenRotation.KeyVersion,
				updatedAt,
			)
			if err != nil {
				return fmt.Errorf("update rule feed token encryption: %w", err)
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("read rule feed token rotation count: %w", err)
			}
			if affected != 1 {
				return fmt.Errorf("%w: rule feed token configuration", ErrNotFound)
			}
		}

		entry, err := recordAuditWith(ctx, tx, audit)
		if err != nil {
			return err
		}
		recorded = entry
		return nil
	})
	if err != nil {
		return AuditEntry{}, err
	}
	s.emitAudit(recorded)
	return recorded, nil
}

func validateRuleFeedTokenRotation(rotation RuleFeedTokenRotation) error {
	switch {
	case len(rotation.Ciphertext) == 0:
		return fmt.Errorf("%w: encrypted rule feed token is required", ErrInvalidInput)
	case len(rotation.Nonce) != 12:
		return fmt.Errorf("%w: rule feed token nonce must be 12 bytes", ErrInvalidInput)
	case len(rotation.KeyFingerprint) != 64:
		return fmt.Errorf("%w: rule feed token key fingerprint must be sha256 hex", ErrInvalidInput)
	case rotation.KeyVersion == "":
		return fmt.Errorf("%w: rule feed token key version is required", ErrInvalidInput)
	}
	return nil
}

func validateCertificateKeyRotation(rotation CertificateKeyRotation) error {
	switch {
	case strings.TrimSpace(rotation.ID) == "":
		return fmt.Errorf("%w: certificate id is required", ErrInvalidInput)
	case len(rotation.PrivateKeyCiphertext) == 0:
		return fmt.Errorf("%w: encrypted private key is required", ErrInvalidInput)
	case len(rotation.EncryptionNonce) != 12:
		return fmt.Errorf("%w: encryption nonce must be 12 bytes", ErrInvalidInput)
	case len(rotation.EncryptionKeyFingerprint) != 64:
		return fmt.Errorf("%w: encryption key fingerprint must be sha256 hex", ErrInvalidInput)
	case rotation.EncryptionKeyVersion == "":
		return fmt.Errorf("%w: encryption key version is required", ErrInvalidInput)
	}
	return nil
}

// DeleteCertificate removes one certificate record. Callers must reject
// deletion while an active site still references the certificate ID.
// A stale expectedUpdatedAt returns ErrPreconditionFailed.
func (s *Store) DeleteCertificate(
	ctx context.Context,
	id string,
	expectedUpdatedAt string,
) error {
	return s.withTx(ctx, "certificate delete", nil, func(tx *sql.Tx) error {
		current, err := getCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			"DELETE FROM certificates WHERE id = ? AND updated_at = ?",
			id,
			current.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(err, "certificate is in use")
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read certificate delete count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: certificate %q", ErrPreconditionFailed, id)
		}
		return nil
	})
}

func getCertificate(
	ctx context.Context,
	queryer queryer,
	id string,
) (Certificate, error) {
	cert, err := scanCertificate(queryer.QueryRowContext(ctx, `
		SELECT `+certificateColumns+`
		FROM certificates
		WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Certificate{}, fmt.Errorf("%w: certificate %q", ErrNotFound, id)
	}
	if err != nil {
		return Certificate{}, fmt.Errorf("get certificate: %w", err)
	}
	return cert, nil
}

func scanCertificate(scanner rowScanner) (Certificate, error) {
	var cert Certificate
	if err := scanner.Scan(
		&cert.ID,
		&cert.Name,
		&cert.CommonName,
		&cert.SANsJSON,
		&cert.Issuer,
		&cert.Serial,
		&cert.NotBefore,
		&cert.NotAfter,
		&cert.FingerprintSHA256,
		&cert.ChainLength,
		&cert.CertificatePEM,
		&cert.CertSHA256,
		&cert.PrivateKeyCiphertext,
		&cert.EncryptionNonce,
		&cert.EncryptionKeyFingerprint,
		&cert.EncryptionKeyVersion,
		&cert.MaterializedDir,
		&cert.CertificatePath,
		&cert.KeyPath,
		&cert.CreatedAt,
		&cert.UpdatedAt,
	); err != nil {
		return Certificate{}, err
	}
	return cert, nil
}

func validateCertificateRecord(cert Certificate) error {
	switch {
	case strings.TrimSpace(cert.ID) == "":
		return fmt.Errorf("%w: certificate id is required", ErrInvalidInput)
	case strings.TrimSpace(cert.Name) == "":
		return fmt.Errorf("%w: certificate name is required", ErrInvalidInput)
	case cert.CertificatePEM == "":
		return fmt.Errorf("%w: certificate PEM is required", ErrInvalidInput)
	case len(cert.PrivateKeyCiphertext) == 0:
		return fmt.Errorf("%w: encrypted private key is required", ErrInvalidInput)
	case len(cert.EncryptionNonce) != 12:
		return fmt.Errorf("%w: encryption nonce must be 12 bytes", ErrInvalidInput)
	case len(cert.FingerprintSHA256) != 64 || len(cert.CertSHA256) != 64:
		return fmt.Errorf("%w: certificate hashes must be sha256 hex", ErrInvalidInput)
	case len(cert.EncryptionKeyFingerprint) != 64:
		return fmt.Errorf("%w: encryption key fingerprint must be sha256 hex", ErrInvalidInput)
	case cert.ChainLength < 1:
		return fmt.Errorf("%w: chain length must be positive", ErrInvalidInput)
	case cert.MaterializedDir == "" || cert.CertificatePath == "" || cert.KeyPath == "":
		return fmt.Errorf("%w: materialized paths are required", ErrInvalidInput)
	}
	return nil
}

func mapCertificateWriteError(err error, name string) error {
	return mapResourceWriteError(
		err,
		fmt.Sprintf("certificate name %q already exists", name),
	)
}
