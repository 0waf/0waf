package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/store"
)

const (
	rotateMasterKeyAction = "certificate.master_key_rotate"
	rotateMasterKeyActor  = "local"
)

type rotateMasterKeySummary struct {
	Rotated              int    `json:"rotated"`
	RuleFeedTokenRotated bool   `json:"rule_feed_token_rotated"`
	OldKeyFingerprint    string `json:"old_key_fingerprint"`
	NewKeyFingerprint    string `json:"new_key_fingerprint"`
	OldKeyVersion        string `json:"old_key_version"`
	NewKeyVersion        string `json:"new_key_version"`
}

// runRotateMasterKey implements the offline operator command
// `wafd rotate-master-key --config <path> --new-master-key-file <path>`.
// wafd control must be stopped before it runs. The command loads the current
// key from control.certificates.master_key_file and the replacement key from
// --new-master-key-file without modifying either file, decrypts and validates
// every stored certificate private key against its stored certificate chain
// using the current key, re-encrypts every private key with the new key, and
// re-encrypts the stored rule-feed subscription token (when present) in one
// SQLite transaction together with a safe append-only audit entry.
//
// Expired and not-yet-valid certificates are accepted; only corrupt or
// mismatched key/certificate material is rejected. On any failure the
// transaction rolls back so all certificate rows and the audit log remain
// unchanged. On success stdout receives exactly one non-secret JSON summary;
// key bytes, private PEM, file paths, and database contents are never printed.
func runRotateMasterKey(args []string, stdout, stderr io.Writer) error {
	return runRotateMasterKeyWithNow(args, stdout, stderr, time.Now)
}

func parseRotateMasterKeyFlags(
	args []string,
	stderr io.Writer,
) (string, string, error) {
	fs := flag.NewFlagSet("rotate-master-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the shared YAML/JSON config")
	newKeyPath := fs.String(
		"new-master-key-file",
		"",
		"path to the new certificate master key file",
	)
	if err := fs.Parse(args); err != nil {
		return "", "", err
	}
	if fs.NArg() != 0 {
		return "", "", fmt.Errorf("rotate-master-key: unexpected arguments: %v", fs.Args())
	}
	if *configPath == "" {
		return "", "", errors.New("rotate-master-key: --config is required")
	}
	if *newKeyPath == "" {
		return "", "", errors.New("rotate-master-key: --new-master-key-file is required")
	}
	return *configPath, *newKeyPath, nil
}

func loadRotateMasterKeyMaterial(
	configPath, newKeyPath string,
) (*certificate.MasterKey, *certificate.MasterKey, string, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("rotate-master-key: %w", err)
	}
	if cfg.Control.Database == "" {
		return nil, nil, "", errors.New("rotate-master-key: control.database is required")
	}
	oldKeyPath := cfg.Control.Certificates.MasterKeyFile
	if oldKeyPath == "" {
		return nil, nil, "", errors.New(
			"rotate-master-key: control.certificates.master_key_file is required",
		)
	}

	oldKey, err := certificate.LoadMasterKeyFile(oldKeyPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("rotate-master-key: load configured master key: %w", err)
	}
	newKey, err := certificate.LoadMasterKeyFile(newKeyPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("rotate-master-key: load new master key: %w", err)
	}
	if oldKey.Fingerprint() == newKey.Fingerprint() {
		return nil, nil, "", errors.New(
			"rotate-master-key: new master key is identical to the configured master key",
		)
	}
	return oldKey, newKey, cfg.Control.Database, nil
}

func buildCertificateKeyRotations(
	ctx context.Context,
	st *store.Store,
	oldKey, newKey *certificate.MasterKey,
	rotationTime time.Time,
) ([]store.CertificateKeyRotation, error) {
	certificates, err := st.ListCertificates(ctx)
	if err != nil {
		return nil, fmt.Errorf("rotate-master-key: list certificates: %w", err)
	}
	rotations := make([]store.CertificateKeyRotation, 0, len(certificates))
	for _, cert := range certificates {
		keyPEM, err := oldKey.Decrypt(cert.PrivateKeyCiphertext, cert.EncryptionNonce)
		if err != nil {
			return nil, fmt.Errorf(
				"rotate-master-key: decrypt certificate %q private key: %w",
				cert.ID,
				err,
			)
		}
		// ValidatePEM validates the private key and its match with the stored
		// leaf certificate. Expired and not-yet-valid certificates are reported
		// via Validated.Status without rejecting them: rotation must not depend
		// on the current validity window.
		if _, err := certificate.ValidatePEM(
			[]byte(cert.CertificatePEM), keyPEM, rotationTime,
		); err != nil {
			return nil, fmt.Errorf(
				"rotate-master-key: validate certificate %q private key: %w",
				cert.ID,
				err,
			)
		}
		ciphertext, nonce, err := newKey.Encrypt(keyPEM)
		if err != nil {
			return nil, fmt.Errorf(
				"rotate-master-key: encrypt certificate %q private key: %w",
				cert.ID,
				err,
			)
		}
		rotations = append(rotations, store.CertificateKeyRotation{
			ID:                       cert.ID,
			PrivateKeyCiphertext:     ciphertext,
			EncryptionNonce:          nonce,
			EncryptionKeyFingerprint: newKey.Fingerprint(),
			EncryptionKeyVersion:     newKey.Version(),
		})
	}
	return rotations, nil
}

func runRotateMasterKeyWithNow(
	args []string,
	stdout, stderr io.Writer,
	now func() time.Time,
) error {
	configPath, newKeyPath, err := parseRotateMasterKeyFlags(args, stderr)
	if err != nil {
		return err
	}
	// Load and validate both keys before opening the database.
	oldKey, newKey, database, err := loadRotateMasterKeyMaterial(configPath, newKeyPath)
	if err != nil {
		return err
	}

	ctx, stop := commandContext()
	defer stop()

	rotationTime := now().UTC()
	st, err := store.Open(ctx, database)
	if err != nil {
		return fmt.Errorf("rotate-master-key: open database: %w", err)
	}
	defer func() { _ = st.Close() }()

	rotations, err := buildCertificateKeyRotations(ctx, st, oldKey, newKey, rotationTime)
	if err != nil {
		return err
	}
	ruleFeedConfig, err := st.GetRuleFeedConfig(ctx)
	if err != nil {
		return fmt.Errorf("rotate-master-key: read rule feed token configuration: %w", err)
	}
	tokenRotation, tokenRotated, err := rulefeed.ReencryptStoredTokenForMasterKeyRotation(
		oldKey,
		newKey,
		ruleFeedConfig,
	)
	if err != nil {
		return fmt.Errorf("rotate-master-key: rule feed token: %w", err)
	}

	summary := rotateMasterKeySummary{
		Rotated:              len(rotations),
		RuleFeedTokenRotated: tokenRotated,
		OldKeyFingerprint:    oldKey.Fingerprint(),
		NewKeyFingerprint:    newKey.Fingerprint(),
		OldKeyVersion:        oldKey.Version(),
		NewKeyVersion:        newKey.Version(),
	}
	auditDetail, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("rotate-master-key: encode audit detail: %w", err)
	}

	updatedAt := rotationTime.Format(time.RFC3339Nano)
	if _, err := st.RotateMasterKeys(
		ctx,
		rotations,
		tokenRotation,
		updatedAt,
		store.AuditEntry{
			TS:           updatedAt,
			Actor:        rotateMasterKeyActor,
			Action:       rotateMasterKeyAction,
			ResourceType: "certificate",
			Result:       store.AuditResultSuccess,
			Detail:       auditDetail,
		},
	); err != nil {
		return fmt.Errorf("rotate-master-key: %w", err)
	}

	if _, err := writeJSONSummary(stdout, summary); err != nil {
		return fmt.Errorf("%s: %w", "rotate-master-key", err)
	}
	return nil
}
