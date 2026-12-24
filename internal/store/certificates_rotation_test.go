package store

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
)

func rotationTestKeys(t *testing.T) (
	oldKey, newKey *certificate.MasterKey,
	oldRaw, newRaw []byte,
) {
	t.Helper()
	oldRaw = bytes.Repeat([]byte{0x61}, certificate.MasterKeyBytes)
	newRaw = bytes.Repeat([]byte{0x62}, certificate.MasterKeyBytes)
	var err error
	oldKey, err = certificate.NewMasterKey(oldRaw)
	if err != nil {
		t.Fatalf("NewMasterKey old: %v", err)
	}
	newKey, err = certificate.NewMasterKey(newRaw)
	if err != nil {
		t.Fatalf("NewMasterKey new: %v", err)
	}
	return oldKey, newKey, oldRaw, newRaw
}

func rotationTestCertificatePEM(
	t *testing.T,
	commonName string,
	notBefore, notAfter time.Time,
) (certPEM, keyPEM string, validated certificate.Validated) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x7b7b),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"WAF Rotation Test"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{commonName},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	validated, err = certificate.ValidatePEM(certPEMBytes, keyPEMBytes, notBefore.Add(time.Minute))
	if err != nil {
		t.Fatalf("ValidatePEM: %v", err)
	}
	return string(certPEMBytes), string(keyPEMBytes), validated
}

func newRotationTestCertificate(
	t *testing.T,
	id, name, baseDir string,
	key *certificate.MasterKey,
	notBefore, notAfter time.Time,
	createdAt string,
) (Certificate, string) {
	t.Helper()
	_, keyPEM, validated := rotationTestCertificatePEM(
		t,
		name+".example.com",
		notBefore,
		notAfter,
	)
	ciphertext, nonce, err := key.Encrypt([]byte(keyPEM))
	if err != nil {
		t.Fatalf("Encrypt(%s): %v", id, err)
	}
	dir := filepath.Join(baseDir, id)
	return Certificate{
		ID:                       id,
		Name:                     name,
		CommonName:               validated.CommonName,
		SANsJSON:                 string(validated.SANsJSON),
		Issuer:                   validated.Issuer,
		Serial:                   validated.Serial,
		NotBefore:                validated.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:                 validated.NotAfter.UTC().Format(time.RFC3339),
		FingerprintSHA256:        validated.FingerprintSHA256,
		ChainLength:              validated.ChainLength,
		CertificatePEM:           string(validated.CertificatePEM),
		CertSHA256:               validated.CertSHA256,
		PrivateKeyCiphertext:     ciphertext,
		EncryptionNonce:          nonce,
		EncryptionKeyFingerprint: key.Fingerprint(),
		EncryptionKeyVersion:     key.Version(),
		MaterializedDir:          dir,
		CertificatePath:          filepath.Join(dir, certificate.FullchainFilename),
		KeyPath:                  filepath.Join(dir, certificate.PrivateKeyFilename),
		CreatedAt:                createdAt,
		UpdatedAt:                createdAt,
	}, keyPEM
}

func seedRotationTestCertificates(
	t *testing.T,
	st *Store,
	oldKey *certificate.MasterKey,
	count int,
) ([]Certificate, map[string]string) {
	t.Helper()
	baseDir := filepath.Join(t.TempDir(), "certs")
	baseTime := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	originals := make([]Certificate, 0, count)
	keyPEMs := make(map[string]string, count)
	for index := 0; index < count; index++ {
		id := fmt.Sprintf("cert_rotate_%02d", index+1)
		createdAt := baseTime.Add(time.Duration(index) * time.Minute).Format(time.RFC3339Nano)
		record, keyPEM := newRotationTestCertificate(
			t,
			id,
			fmt.Sprintf("rotate-%d", index+1),
			baseDir,
			oldKey,
			baseTime.Add(-time.Hour),
			baseTime.Add(24*time.Hour),
			createdAt,
		)
		created, err := st.CreateCertificate(t.Context(), record)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", id, err)
		}
		originals = append(originals, created)
		keyPEMs[id] = keyPEM
	}
	return originals, keyPEMs
}

func buildRotationTestUpdates(
	t *testing.T,
	records []Certificate,
	oldKey, newKey *certificate.MasterKey,
) []CertificateKeyRotation {
	t.Helper()
	updates := make([]CertificateKeyRotation, 0, len(records))
	for _, record := range records {
		keyPEM, err := oldKey.Decrypt(record.PrivateKeyCiphertext, record.EncryptionNonce)
		if err != nil {
			t.Fatalf("Decrypt(%s) old key: %v", record.ID, err)
		}
		ciphertext, nonce, err := newKey.Encrypt(keyPEM)
		if err != nil {
			t.Fatalf("Encrypt(%s) new key: %v", record.ID, err)
		}
		updates = append(updates, CertificateKeyRotation{
			ID:                       record.ID,
			PrivateKeyCiphertext:     ciphertext,
			EncryptionNonce:          nonce,
			EncryptionKeyFingerprint: newKey.Fingerprint(),
			EncryptionKeyVersion:     newKey.Version(),
		})
	}
	return updates
}

func rotationTestAuditEntry(
	t *testing.T,
	rotated int,
	oldKey, newKey *certificate.MasterKey,
) AuditEntry {
	t.Helper()
	detail, err := json.Marshal(map[string]any{
		"rotated":             rotated,
		"old_key_fingerprint": oldKey.Fingerprint(),
		"new_key_fingerprint": newKey.Fingerprint(),
		"old_key_version":     oldKey.Version(),
		"new_key_version":     newKey.Version(),
	})
	if err != nil {
		t.Fatalf("marshal audit detail: %v", err)
	}
	return AuditEntry{
		TS:           "2026-12-15T13:00:00.123456789Z",
		Actor:        "local",
		Action:       "certificate.master_key_rotate",
		ResourceType: "certificate",
		Result:       AuditResultSuccess,
		Detail:       detail,
	}
}

func assertRotationNoSecretMaterial(
	t *testing.T,
	label string,
	data []byte,
	keyPEMs []string,
	rawKeys ...[]byte,
) {
	t.Helper()
	needles := [][]byte{
		[]byte("-----BEGIN"),
		[]byte("PRIVATE KEY-----"),
	}
	for _, raw := range rawKeys {
		lowerHex := hex.EncodeToString(raw)
		needles = append(
			needles,
			[]byte(lowerHex),
			[]byte(strings.ToUpper(lowerHex)),
			[]byte(base64.StdEncoding.EncodeToString(raw)),
			[]byte(base64.RawStdEncoding.EncodeToString(raw)),
		)
	}
	for _, keyPEM := range keyPEMs {
		for _, line := range strings.Split(strings.TrimSpace(keyPEM), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "-----") {
				continue
			}
			needles = append(needles, []byte(line))
		}
	}
	for _, needle := range needles {
		if len(needle) > 0 && bytes.Contains(data, needle) {
			t.Fatalf("%s leaked secret material %q", label, needle)
		}
	}
}

func assertRotationMetadataPreserved(t *testing.T, original, rotated Certificate) {
	t.Helper()
	want := original
	want.PrivateKeyCiphertext = nil
	want.EncryptionNonce = nil
	want.EncryptionKeyFingerprint = ""
	want.EncryptionKeyVersion = ""
	want.UpdatedAt = ""
	got := rotated
	got.PrivateKeyCiphertext = nil
	got.EncryptionNonce = nil
	got.EncryptionKeyFingerprint = ""
	got.EncryptionKeyVersion = ""
	got.UpdatedAt = ""
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rotated certificate metadata changed:\ngot  = %+v\nwant = %+v", got, want)
	}
}

func queryAllRotationAudits(t *testing.T, st *Store) []AuditEntry {
	t.Helper()
	page, err := st.QueryAuditLogs(t.Context(), AuditQuery{
		Action: "certificate.master_key_rotate",
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	return page.AuditLogs
}

func TestRotateMasterKeysRollsBackOnRuleFeedTokenUpdateFailure(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, _, _ := rotationTestKeys(t)
	seedRotationTestCertificates(t, st, oldKey, 2)
	bi := make([]byte, 12)
	for index := range bi {
		bi[index] = byte(index + 1)
	}
	if _, err := st.UpdateRuleFeedConfig(ctx, RuleFeedConfigPatch{
		URLOverride: ptrStringStore("https://rules.example.com/feed"),
		Token: &RuleFeedTokenPatch{
			Ciphertext:     []byte("old-ciphertext"),
			Nonce:          bi,
			Masked:         "****1234",
			KeyFingerprint: oldKey.Fingerprint(),
			KeyVersion:     oldKey.Version(),
		},
		UpdatedAt: "2026-12-15T12:00:00Z",
	}); err != nil {
		t.Fatalf("seed rule feed config: %v", err)
	}
	certificates, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	updates := buildRotationTestUpdates(t, certificates, oldKey, newKey)
	if _, err := st.db.ExecContext(ctx, `
		CREATE TRIGGER reject_rule_feed_token_rotation
		BEFORE UPDATE ON rule_feed_config
		BEGIN
			SELECT RAISE(ABORT, 'injected rule feed token rotation failure');
		END
	`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	_, err = st.RotateMasterKeys(
		ctx,
		updates,
		&RuleFeedTokenRotation{
			Ciphertext:     []byte("new-ciphertext"),
			Nonce:          bi,
			KeyFingerprint: newKey.Fingerprint(),
			KeyVersion:     newKey.Version(),
		},
		"2026-12-15T13:00:00Z",
		rotationTestAuditEntry(t, len(updates), oldKey, newKey),
	)
	if err == nil || !strings.Contains(err.Error(), "injected rule feed token rotation failure") {
		t.Fatalf("RotateMasterKeys error = %v", err)
	}

	afterCerts, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates after: %v", err)
	}
	for index := range afterCerts {
		if !reflect.DeepEqual(afterCerts[index], certificates[index]) {
			t.Fatalf("certificate %s changed on rollback", afterCerts[index].ID)
		}
	}
	config, err := st.GetRuleFeedConfig(ctx)
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	if string(config.TokenCiphertext) != "old-ciphertext" ||
		config.TokenKeyFingerprint != oldKey.Fingerprint() ||
		config.URLOverride != "https://rules.example.com/feed" ||
		config.TokenMasked != "****1234" {
		t.Fatalf("rule feed config changed on rollback: %+v", config)
	}
	if audits := queryAllRotationAudits(t, st); len(audits) != 0 {
		t.Fatalf("rollback left audits: %+v", audits)
	}
}

func TestRotateCertificateMasterKeysSuccessPreservesMetadata(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, oldRaw, newRaw := rotationTestKeys(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	baseDir := filepath.Join(t.TempDir(), "certs")
	specs := []struct {
		id, name  string
		notBefore time.Time
		notAfter  time.Time
		createdAt time.Time
	}{
		{
			id:        "cert_valid",
			name:      "valid",
			notBefore: now.Add(-time.Hour),
			notAfter:  now.Add(24 * time.Hour),
			createdAt: now.Add(-3 * time.Minute),
		},
		{
			id:        "cert_expired",
			name:      "expired",
			notBefore: now.Add(-72 * time.Hour),
			notAfter:  now.Add(-24 * time.Hour),
			createdAt: now.Add(-2 * time.Minute),
		},
		{
			id:        "cert_future",
			name:      "future",
			notBefore: now.Add(24 * time.Hour),
			notAfter:  now.Add(72 * time.Hour),
			createdAt: now.Add(-time.Minute),
		},
	}

	originals := make(map[string]Certificate, len(specs))
	keyPEMs := make(map[string]string, len(specs))
	keyPEMList := make([]string, 0, len(specs))
	for _, spec := range specs {
		record, keyPEM := newRotationTestCertificate(
			t,
			spec.id,
			spec.name,
			baseDir,
			oldKey,
			spec.notBefore,
			spec.notAfter,
			spec.createdAt.Format(time.RFC3339Nano),
		)
		created, err := st.CreateCertificate(ctx, record)
		if err != nil {
			t.Fatalf("CreateCertificate(%s): %v", spec.id, err)
		}
		originals[created.ID] = created
		keyPEMs[created.ID] = keyPEM
		keyPEMList = append(keyPEMList, keyPEM)
	}

	listed, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(listed) != len(specs) {
		t.Fatalf("ListCertificates count = %d, want %d", len(listed), len(specs))
	}
	updates := buildRotationTestUpdates(t, listed, oldKey, newKey)
	updatedAt := "2026-12-15T13:00:00.123456789Z"
	recorded, err := st.RotateCertificateMasterKeys(
		ctx,
		updates,
		updatedAt,
		rotationTestAuditEntry(t, len(updates), oldKey, newKey),
	)
	if err != nil {
		t.Fatalf("RotateCertificateMasterKeys: %v", err)
	}
	if recorded.ID == 0 || recorded.Actor != "local" ||
		recorded.Action != "certificate.master_key_rotate" ||
		recorded.ResourceType != "certificate" ||
		recorded.Result != AuditResultSuccess {
		t.Fatalf("recorded audit = %+v", recorded)
	}

	after, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates after rotation: %v", err)
	}
	if len(after) != len(specs) {
		t.Fatalf("after rotation count = %d, want %d", len(after), len(specs))
	}
	for _, rotated := range after {
		original, ok := originals[rotated.ID]
		if !ok {
			t.Fatalf("unexpected certificate %q", rotated.ID)
		}
		assertRotationMetadataPreserved(t, original, rotated)
		if rotated.UpdatedAt != updatedAt {
			t.Fatalf("%s updated_at = %q, want %q", rotated.ID, rotated.UpdatedAt, updatedAt)
		}
		if bytes.Equal(rotated.PrivateKeyCiphertext, original.PrivateKeyCiphertext) {
			t.Fatalf("%s ciphertext did not change", rotated.ID)
		}
		if bytes.Equal(rotated.EncryptionNonce, original.EncryptionNonce) {
			t.Fatalf("%s nonce did not change", rotated.ID)
		}
		if rotated.EncryptionKeyFingerprint != newKey.Fingerprint() {
			t.Fatalf("%s key fingerprint = %q", rotated.ID, rotated.EncryptionKeyFingerprint)
		}
		if rotated.EncryptionKeyVersion != newKey.Version() {
			t.Fatalf("%s key version = %q", rotated.ID, rotated.EncryptionKeyVersion)
		}
		if _, err := oldKey.Decrypt(
			rotated.PrivateKeyCiphertext,
			rotated.EncryptionNonce,
		); err == nil {
			t.Fatalf("%s ciphertext still decrypts with the old key", rotated.ID)
		}
		decrypted, err := newKey.Decrypt(
			rotated.PrivateKeyCiphertext,
			rotated.EncryptionNonce,
		)
		if err != nil {
			t.Fatalf("%s decrypt with new key: %v", rotated.ID, err)
		}
		if string(decrypted) != keyPEMs[rotated.ID] {
			t.Fatalf("%s private key plaintext changed", rotated.ID)
		}
	}

	audits := queryAllRotationAudits(t, st)
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1", len(audits))
	}
	audit := audits[0]
	if audit.ID != recorded.ID ||
		audit.TS != updatedAt ||
		audit.Actor != "local" ||
		audit.Action != "certificate.master_key_rotate" ||
		audit.ResourceType != "certificate" ||
		audit.ResourceID != "" ||
		audit.Result != AuditResultSuccess ||
		audit.ErrorCode != "" {
		t.Fatalf("stored audit = %+v", audit)
	}
	var detail map[string]any
	if err := json.Unmarshal(audit.Detail, &detail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if len(detail) != 5 ||
		detail["rotated"] != float64(len(specs)) ||
		detail["old_key_fingerprint"] != oldKey.Fingerprint() ||
		detail["new_key_fingerprint"] != newKey.Fingerprint() ||
		detail["old_key_version"] != oldKey.Version() ||
		detail["new_key_version"] != newKey.Version() {
		t.Fatalf("audit detail = %v", detail)
	}
	auditJSON, err := json.Marshal(audit)
	if err != nil {
		t.Fatalf("marshal stored audit: %v", err)
	}
	assertRotationNoSecretMaterial(t, "stored audit", auditJSON, keyPEMList, oldRaw, newRaw)
	assertRotationNoSecretMaterial(
		t,
		"audit detail",
		audit.Detail,
		keyPEMList,
		oldRaw,
		newRaw,
	)
}

func TestRotateCertificateMasterKeysEmptySetRecordsAudit(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, _, _ := rotationTestKeys(t)
	recorded, err := st.RotateCertificateMasterKeys(
		ctx,
		nil,
		"2026-12-15T13:00:00Z",
		rotationTestAuditEntry(t, 0, oldKey, newKey),
	)
	if err != nil {
		t.Fatalf("RotateCertificateMasterKeys(empty): %v", err)
	}
	if recorded.ID == 0 || recorded.Result != AuditResultSuccess {
		t.Fatalf("recorded audit = %+v", recorded)
	}
	certificates, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(certificates) != 0 {
		t.Fatalf("certificates = %d, want 0", len(certificates))
	}
	audits := queryAllRotationAudits(t, st)
	if len(audits) != 1 {
		t.Fatalf("audit count = %d, want 1", len(audits))
	}
	var detail map[string]any
	if err := json.Unmarshal(audits[0].Detail, &detail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if detail["rotated"] != float64(0) ||
		detail["old_key_fingerprint"] != oldKey.Fingerprint() ||
		detail["new_key_fingerprint"] != newKey.Fingerprint() ||
		detail["old_key_version"] != oldKey.Version() ||
		detail["new_key_version"] != newKey.Version() {
		t.Fatalf("audit detail = %v", detail)
	}
}

func TestRotateCertificateMasterKeysRollsBackOnUpdateFailure(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, _, _ := rotationTestKeys(t)
	originals, _ := seedRotationTestCertificates(t, st, oldKey, 3)
	updates := buildRotationTestUpdates(t, originals, oldKey, newKey)
	if len(updates) != 3 {
		t.Fatalf("updates = %d, want 3", len(updates))
	}
	if _, err := st.db.ExecContext(ctx, `
		CREATE TRIGGER reject_second_certificate_rotation
		BEFORE UPDATE ON certificates
		WHEN OLD.id = 'cert_rotate_02'
		BEGIN
			SELECT RAISE(ABORT, 'injected certificate update failure');
		END
	`); err != nil {
		t.Fatalf("create update failure trigger: %v", err)
	}

	_, err = st.RotateCertificateMasterKeys(
		ctx,
		updates,
		"2026-12-15T13:00:00Z",
		rotationTestAuditEntry(t, len(updates), oldKey, newKey),
	)
	if err == nil || !strings.Contains(err.Error(), "injected certificate update failure") {
		t.Fatalf("RotateCertificateMasterKeys error = %v, want injected failure", err)
	}
	after, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates after failure: %v", err)
	}
	if !reflect.DeepEqual(after, originals) {
		t.Fatalf("certificate rows changed after rollback:\ngot  = %+v\nwant = %+v", after, originals)
	}
	if audits := queryAllRotationAudits(t, st); len(audits) != 0 {
		t.Fatalf("audit count = %d, want 0 after rollback", len(audits))
	}
}

func TestRotateCertificateMasterKeysRollsBackOnAuditFailure(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, _, _ := rotationTestKeys(t)
	originals, _ := seedRotationTestCertificates(t, st, oldKey, 2)
	updates := buildRotationTestUpdates(t, originals, oldKey, newKey)
	if _, err := st.db.ExecContext(ctx, `
		CREATE TRIGGER reject_master_key_rotation_audit
		BEFORE INSERT ON audit_logs
		BEGIN
			SELECT RAISE(ABORT, 'injected audit insert failure');
		END
	`); err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}

	_, err = st.RotateCertificateMasterKeys(
		ctx,
		updates,
		"2026-12-15T13:00:00Z",
		rotationTestAuditEntry(t, len(updates), oldKey, newKey),
	)
	if err == nil || !strings.Contains(err.Error(), "injected audit insert failure") {
		t.Fatalf("RotateCertificateMasterKeys error = %v, want injected audit failure", err)
	}
	after, err := st.ListCertificates(ctx)
	if err != nil {
		t.Fatalf("ListCertificates after failure: %v", err)
	}
	if !reflect.DeepEqual(after, originals) {
		t.Fatalf("certificate rows changed after audit rollback:\ngot  = %+v\nwant = %+v", after, originals)
	}
	if audits := queryAllRotationAudits(t, st); len(audits) != 0 {
		t.Fatalf("audit count = %d, want 0 after rollback", len(audits))
	}
}

func TestRotateCertificateMasterKeysValidationAndMissingRow(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	oldKey, newKey, _, _ := rotationTestKeys(t)
	originals, _ := seedRotationTestCertificates(t, st, oldKey, 1)
	valid := buildRotationTestUpdates(t, originals, oldKey, newKey)[0]
	validAudit := rotationTestAuditEntry(t, 1, oldKey, newKey)

	cases := []struct {
		name      string
		updates   func() []CertificateKeyRotation
		audit     func() AuditEntry
		wantError error
	}{
		{
			name: "empty id",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.ID = ""
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "empty ciphertext",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.PrivateKeyCiphertext = nil
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "invalid nonce",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.EncryptionNonce = bytes.Repeat([]byte{0x01}, 11)
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "invalid fingerprint",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.EncryptionKeyFingerprint = "short"
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "empty version",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.EncryptionKeyVersion = ""
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "duplicate id",
			updates: func() []CertificateKeyRotation {
				return []CertificateKeyRotation{valid, valid}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrInvalidInput,
		},
		{
			name: "missing certificate",
			updates: func() []CertificateKeyRotation {
				update := valid
				update.ID = "cert_missing"
				return []CertificateKeyRotation{update}
			},
			audit:     func() AuditEntry { return validAudit },
			wantError: ErrNotFound,
		},
		{
			name: "invalid audit result",
			updates: func() []CertificateKeyRotation {
				return []CertificateKeyRotation{valid}
			},
			audit: func() AuditEntry {
				entry := validAudit
				entry.Result = ""
				return entry
			},
			wantError: ErrInvalidAuditEntry,
		},
	}

	for _, test := range cases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			_, err := st.RotateCertificateMasterKeys(
				ctx,
				test.updates(),
				"2026-12-15T13:00:00Z",
				test.audit(),
			)
			if !errors.Is(err, test.wantError) {
				t.Fatalf("error = %v, want %v", err, test.wantError)
			}
			after, err := st.ListCertificates(ctx)
			if err != nil {
				t.Fatalf("ListCertificates: %v", err)
			}
			if !reflect.DeepEqual(after, originals) {
				t.Fatalf("certificate row changed on invalid rotation")
			}
			if audits := queryAllRotationAudits(t, st); len(audits) != 0 {
				t.Fatalf("audit count = %d, want 0", len(audits))
			}
		})
	}
}
