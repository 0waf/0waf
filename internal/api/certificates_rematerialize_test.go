package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificateAPIRematerializeRepairsAndIsIdempotent(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"remat.example.com",
		[]string{"remat.example.com"},
	)
	created, etag := importCertificateViaAPI(t, env.ts.URL, "remat-cert", material, nil)
	oldRecord, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	certBytes, keyBytes, certInfo, keyInfo := snapshotCertificateDisk(t, created)
	rematURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/rematerialize"

	// Existing identical files: idempotent 200 with no rewrite.
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		rematURL,
		"",
		nil,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent rematerialize status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("rematerialize ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	same := decodeCertificateResponse(t, resp.StatusCode, body)
	if same.ID != created.ID || same.Name != created.Name ||
		same.CertSHA256 != created.CertSHA256 || same.UpdatedAt != created.UpdatedAt {
		t.Fatalf("idempotent response = %+v", same)
	}
	certInfoAfter, err := os.Stat(created.CertificatePath)
	if err != nil {
		t.Fatalf("Stat fullchain: %v", err)
	}
	keyInfoAfter, err := os.Stat(created.KeyPath)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}
	if !os.SameFile(certInfo, certInfoAfter) || !os.SameFile(keyInfo, keyInfoAfter) {
		t.Fatal("idempotent rematerialize rewrote existing files")
	}
	assertCertificateDiskBytes(t, created, certBytes, keyBytes)
	assertCertificateRecordUnchanged(t, env, oldRecord)

	// Missing key is recreated without rewriting fullchain.
	if err := os.Remove(created.KeyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}
	resp, body = doAPIRequest(t, http.MethodPost, rematURL, "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rematerialize missing key status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("rematerialize missing key ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	assertCertificateDiskBytes(t, created, certBytes, keyBytes)
	assertAPIMode(t, filepath.Join(env.root, created.ID), 0o750)
	certInfoAfter, err = os.Stat(created.CertificatePath)
	if err != nil || !os.SameFile(certInfo, certInfoAfter) {
		t.Fatalf("key repair rewrote fullchain: %v", err)
	}
	assertCertificateRecordUnchanged(t, env, oldRecord)

	// Missing fullchain is recreated without rewriting key.
	keyInfoBefore, err := os.Stat(created.KeyPath)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}
	if err := os.Remove(created.CertificatePath); err != nil {
		t.Fatalf("remove fullchain: %v", err)
	}
	resp, body = doAPIRequest(t, http.MethodPost, rematURL, "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rematerialize missing fullchain status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("rematerialize missing fullchain ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	assertCertificateDiskBytes(t, created, certBytes, keyBytes)
	keyInfoAfter, err = os.Stat(created.KeyPath)
	if err != nil || !os.SameFile(keyInfoBefore, keyInfoAfter) {
		t.Fatalf("fullchain repair rewrote key: %v", err)
	}
	assertCertificateRecordUnchanged(t, env, oldRecord)

	// Missing directory is recreated with both files and required modes.
	if err := os.RemoveAll(filepath.Join(env.root, created.ID)); err != nil {
		t.Fatalf("remove certificate dir: %v", err)
	}
	resp, body = doAPIRequest(t, http.MethodPost, rematURL, "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rematerialize missing dir status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("rematerialize missing dir ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	assertCertificateDiskBytes(t, created, certBytes, keyBytes)
	assertAPIMode(t, filepath.Join(env.root, created.ID), 0o750)
	rootEntries, err := os.ReadDir(env.root)
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != created.ID {
		t.Fatalf("root entries after rematerialize = %v, %v", rootEntries, err)
	}
	dirEntries, err := os.ReadDir(filepath.Join(env.root, created.ID))
	if err != nil || len(dirEntries) != 2 {
		t.Fatalf("certificate dir entries after rematerialize = %v, %v", dirEntries, err)
	}
	assertCertificateRecordUnchanged(t, env, oldRecord)

	// GET still sees the original stable ETag.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != etag {
		t.Fatalf("GET after rematerialize status=%d etag=%q, body=%s",
			resp.StatusCode, resp.Header.Get("ETag"), body)
	}

	audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
	if len(audits) != 4 {
		t.Fatalf("rematerialize audit logs = %+v, want 4", audits)
	}
	for _, entry := range audits {
		if entry.ResourceType != "certificate" ||
			entry.ResourceID != created.ID ||
			entry.Result != store.AuditResultSuccess ||
			entry.BeforeHash != oldRecord.CertSHA256 ||
			entry.AfterHash != oldRecord.CertSHA256 {
			t.Fatalf("rematerialize audit entry = %+v", entry)
		}
		assertAuditNoPEM(t, "rematerialize audit", entry, material.certPEM, material.keyPEM)
		var detail map[string]any
		if err := json.Unmarshal(entry.Detail, &detail); err != nil {
			t.Fatalf("decode rematerialize audit detail: %v", err)
		}
		if detail["name"] != "remat-cert" ||
			detail["common_name"] != "remat.example.com" ||
			detail["chain_length"] != float64(1) ||
			detail["fingerprint_sha256"] != created.FingerprintSHA256 ||
			detail["cert_sha256"] != created.CertSHA256 ||
			detail["status"] != certificate.CertificateStatusValid ||
			detail["expired"] != false ||
			detail["not_yet_valid"] != false {
			t.Fatalf("rematerialize audit detail = %+v", detail)
		}
	}
}

func TestCertificateAPIRematerializeConflictsWithoutOverwrite(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"conflict-remat.example.com",
		[]string{"conflict-remat.example.com"},
	)
	otherMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"other-remat.example.com",
		[]string{"other-remat.example.com"},
	)

	t.Run("different content", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, etag := importCertificateViaAPI(t, env.ts.URL, "remat-conflict", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, _, _, _ := snapshotCertificateDisk(t, created)
		tamperedKey := []byte(otherMaterial.keyPEM)
		if err := os.WriteFile(created.KeyPath, tamperedKey, 0o600); err != nil {
			t.Fatalf("write tampered key: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "rematerialize conflict", body, material.keyPEM, otherMaterial.keyPEM)
		assertCertificateDiskBytes(t, created, oldCertBytes, tamperedKey)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "materialization_conflict" {
			t.Fatalf("rematerialize conflict audit = %+v", audits)
		}
		assertAuditNoPEM(t, "rematerialize conflict audit", audits[0], material.keyPEM, otherMaterial.keyPEM)
	})

	t.Run("wrong file mode", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-mode", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		if err := os.Chmod(created.KeyPath, 0o644); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		certBytes, err := os.ReadFile(created.CertificatePath)
		if err != nil || !bytes.Equal(certBytes, oldCertBytes) {
			t.Fatalf("fullchain changed on wrong-mode refusal: %v", err)
		}
		keyBytes, err := os.ReadFile(created.KeyPath)
		if err != nil || !bytes.Equal(keyBytes, oldKeyBytes) {
			t.Fatalf("key content changed on wrong-mode refusal: %v", err)
		}
		assertAPIMode(t, created.KeyPath, 0o644)
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("wrong directory mode", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-dir-mode", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		if err := os.Chmod(filepath.Join(env.root, created.ID), 0o700); err != nil {
			t.Fatalf("chmod dir: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertAPIMode(t, filepath.Join(env.root, created.ID), 0o700)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("symlink key", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-symlink", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, _, _, _ := snapshotCertificateDisk(t, created)
		target := filepath.Join(t.TempDir(), "remat-target-key.pem")
		if err := os.WriteFile(target, []byte(otherMaterial.keyPEM), 0o600); err != nil {
			t.Fatalf("write symlink target: %v", err)
		}
		if err := os.Remove(created.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Symlink(target, created.KeyPath); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if info, err := os.Lstat(created.KeyPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("key symlink was replaced: %v, %v", info, err)
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != otherMaterial.keyPEM {
			t.Fatalf("symlink target modified: %v", err)
		}
		certBytes, err := os.ReadFile(created.CertificatePath)
		if err != nil || !bytes.Equal(certBytes, oldCertBytes) {
			t.Fatalf("fullchain changed on symlink refusal: %v", err)
		}
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("unexpected entry", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-extra", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		extra := filepath.Join(env.root, created.ID, "unexpected.txt")
		if err := os.WriteFile(extra, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write unexpected entry: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
			t.Fatalf("unexpected entry modified: %q, %v", data, err)
		}
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
	})
}

func TestCertificateAPIRematerializeStoredKeyFailures(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"stored-key.example.com",
		[]string{"stored-key.example.com"},
	)
	otherMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"other-stored.example.com",
		[]string{"other-stored.example.com"},
	)

	t.Run("master key fingerprint mismatch", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, etag := importCertificateViaAPI(t, env.ts.URL, "stored-key-mismatch", material, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		otherKey, err := certificate.NewMasterKey(bytes.Repeat([]byte{0x66}, certificate.MasterKeyBytes))
		if err != nil {
			t.Fatalf("NewMasterKey: %v", err)
		}
		otherServer := newCertificateAPIServerForStore(
			t,
			env.st,
			env.clock,
			otherKey,
			env.root,
		)
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			otherServer.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "key mismatch", body, material.keyPEM, otherMaterial.keyPEM)
		assertNoPEMHeaders(t, "key mismatch", body)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "key_mismatch" {
			t.Fatalf("key mismatch audit = %+v", audits)
		}
		assertAuditNoPEM(t, "key mismatch audit", audits[0], material.keyPEM)
	})

	t.Run("decrypt failure", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "stored-decrypt-fail", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET private_key_ciphertext = ? WHERE id = ?",
			[]byte{0x00, 0x01, 0x02, 0x03},
			created.ID,
		); err != nil {
			t.Fatalf("tamper ciphertext: %v", err)
		}
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate after tamper: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "decrypt failure", body, material.keyPEM)
		assertNoPEMHeaders(t, "decrypt failure", body)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "decryption_failed" {
			t.Fatalf("decrypt failure audit = %+v", audits)
		}
		assertAuditNoPEM(t, "decrypt failure audit", audits[0], material.keyPEM)
	})

	t.Run("encryption key version mismatch", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "stored-version-mismatch", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET encryption_key_version = ? WHERE id = ?",
			"aes-256-gcm-v2",
			created.ID,
		); err != nil {
			t.Fatalf("tamper encryption_key_version: %v", err)
		}
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate after tamper: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "version mismatch", body, material.keyPEM)
		assertNoPEMHeaders(t, "version mismatch", body)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "key_mismatch" {
			t.Fatalf("version mismatch audit = %+v", audits)
		}
		assertAuditNoPEM(t, "version mismatch audit", audits[0], material.keyPEM)
	})

	t.Run("stored certificate does not match stored key", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "stored-cert-mismatch", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET certificate_pem = ? WHERE id = ?",
			otherMaterial.certPEM,
			created.ID,
		); err != nil {
			t.Fatalf("tamper certificate_pem: %v", err)
		}
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate after tamper: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "stored cert mismatch", body, material.keyPEM, otherMaterial.keyPEM)
		assertNoPEMHeaders(t, "stored cert mismatch", body)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "stored_certificate_invalid" {
			t.Fatalf("stored cert mismatch audit = %+v", audits)
		}
		assertAuditNoPEM(t, "stored cert mismatch audit", audits[0], material.keyPEM)
	})

	t.Run("stored metadata hash mismatch", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "stored-meta-mismatch", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET cert_sha256 = ? WHERE id = ?",
			strings.Repeat("0", 64),
			created.ID,
		); err != nil {
			t.Fatalf("tamper cert_sha256: %v", err)
		}
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate after tamper: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "stored_certificate_mismatch" {
			t.Fatalf("stored metadata mismatch audit = %+v", audits)
		}
		assertAuditNoPEM(t, "stored metadata mismatch audit", audits[0], material.keyPEM)
	})
}

func TestCertificateAPIRematerializePathMismatch(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"remat-path.example.com",
		[]string{"remat-path.example.com"},
	)

	t.Run("stored path inconsistent", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-path", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET materialized_dir = ? WHERE id = ?",
			filepath.Join(t.TempDir(), created.ID),
			created.ID,
		); err != nil {
			t.Fatalf("tamper materialized_dir: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "path mismatch", body, material.keyPEM)
		assertNoPEMHeaders(t, "path mismatch", body)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		rootEntries, err := os.ReadDir(env.root)
		if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != created.ID {
			t.Fatalf("root entries after path mismatch = %v, %v", rootEntries, err)
		}
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "materialization_unsafe" {
			t.Fatalf("path mismatch audit = %+v", audits)
		}
		assertAuditNoPEM(t, "path mismatch audit", audits[0], material.keyPEM)
	})

	t.Run("configured materialization root changed", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(t, env.ts.URL, "remat-root", material, nil)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		changedRoot := filepath.Join(t.TempDir(), "changed-remat-root")
		changedServer := newCertificateAPIServerForStore(
			t,
			env.st,
			env.clock,
			env.masterKey,
			changedRoot,
		)
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			changedServer.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
			"",
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if _, err := os.Lstat(changedRoot); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("changed root was created despite rejection: %v", err)
		}
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
	})
}

func TestCertificateAPIRematerializeIfMatchNotFoundAndMethod(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"remat-ifmatch.example.com",
		[]string{"remat-ifmatch.example.com"},
	)
	created, etag := importCertificateViaAPI(t, env.ts.URL, "remat-ifmatch", material, nil)
	record, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
	rematURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/rematerialize"

	if err := os.Remove(created.KeyPath); err != nil {
		t.Fatalf("remove key: %v", err)
	}

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		rematURL,
		"",
		nil,
		"",
		map[string]string{"If-Match": `"stale-etag"`},
	)
	assertAPIProblem(t, resp, body, http.StatusPreconditionFailed)
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("412 ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	if _, err := os.Lstat(created.KeyPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale If-Match still repaired key: %v", err)
	}

	for _, ifMatch := range []string{"W/" + etag, "not-quoted", `"a", "b"`} {
		resp, body = doAPIRequest(
			t,
			http.MethodPost,
			rematURL,
			"",
			nil,
			"",
			map[string]string{"If-Match": ifMatch},
		)
		assertAPIProblem(t, resp, body, http.StatusBadRequest)
		if _, err := os.Lstat(created.KeyPath); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("malformed If-Match %q still repaired key: %v", ifMatch, err)
		}
	}
	assertCertificateRecordUnchanged(t, env, record)

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/cert_missing/rematerialize",
		"",
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusNotFound)

	// Matching If-Match proceeds and restores the missing key.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		rematURL,
		"",
		nil,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rematerialize matching If-Match status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("rematerialize ETag = %q, want %q", resp.Header.Get("ETag"), etag)
	}
	assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
	assertCertificateRecordUnchanged(t, env, record)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		resp, body = doAPIRequest(t, method, rematURL, "", nil, "", nil)
		assertAPIProblem(t, resp, body, http.StatusMethodNotAllowed)
		if resp.Header.Get("Allow") != http.MethodPost {
			t.Fatalf("%s rematerialize Allow = %q, want POST", method, resp.Header.Get("Allow"))
		}
	}
}
