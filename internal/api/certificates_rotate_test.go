package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificateAPIRotateSuccessMetadataDiskAndAudit(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"old.example.com",
		[]string{"old.example.com"},
	)
	newMaterial := generateTestCertificateChain(
		t,
		base.Add(-30*time.Minute),
		base.Add(48*time.Hour),
		"rotated.example.com",
		[]string{"rotated.example.com", "www.rotated.example.com"},
	)

	created, oldETag := importCertificateViaAPI(
		t,
		env.ts.URL,
		"rotate-cert",
		oldMaterial,
		map[string]string{"X-Request-ID": "req_certificate_import"},
	)
	oldRecord, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate old: %v", err)
	}
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
	oldDirInfo, err := os.Stat(filepath.Join(env.root, created.ID))
	if err != nil {
		t.Fatalf("Stat old cert dir: %v", err)
	}

	env.clock.Advance(time.Minute)
	now := env.clock.Now().UTC()
	validated, err := certificate.ValidatePEM(
		[]byte(newMaterial.certPEM),
		[]byte(newMaterial.keyPEM),
		now,
	)
	if err != nil {
		t.Fatalf("ValidatePEM new material: %v", err)
	}

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
		rotateCertificateRequestJSON(t, newMaterial),
		nil,
		"",
		map[string]string{
			"If-Match":     oldETag,
			"X-Request-ID": "req_certificate_rotate",
		},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate status = %d, body = %s", resp.StatusCode, body)
	}
	assertBytesDoNotContain(
		t,
		"rotate response",
		body,
		oldMaterial.certPEM,
		oldMaterial.keyPEM,
		newMaterial.certPEM,
		newMaterial.keyPEM,
	)
	assertNoPEMHeaders(t, "rotate response", body)
	newETag := resp.Header.Get("ETag")
	if newETag == "" || newETag == oldETag ||
		!strings.HasPrefix(newETag, `"`) || !strings.HasSuffix(newETag, `"`) {
		t.Fatalf("new ETag = %q, old = %q", newETag, oldETag)
	}
	rotated := decodeCertificateResponse(t, resp.StatusCode, body)
	if rotated.ID != created.ID || rotated.Name != "rotate-cert" ||
		rotated.CreatedAt != created.CreatedAt {
		t.Fatalf("rotated identity = %+v, want id=%q name=rotate-cert created_at=%q",
			rotated, created.ID, created.CreatedAt)
	}
	if rotated.UpdatedAt == created.UpdatedAt {
		t.Fatalf("updated_at did not change: %q", rotated.UpdatedAt)
	}
	if rotated.CommonName != "rotated.example.com" ||
		rotated.ChainLength != 2 ||
		rotated.FingerprintSHA256 != validated.FingerprintSHA256 ||
		rotated.CertSHA256 != validated.CertSHA256 ||
		rotated.Status != certificate.CertificateStatusValid ||
		rotated.Expired || rotated.NotYetValid {
		t.Fatalf("rotated metadata = %+v", rotated)
	}
	if !reflect.DeepEqual(rotated.SANs, validated.SANs) {
		t.Fatalf("rotated SANs = %+v, want %+v", rotated.SANs, validated.SANs)
	}
	if rotated.KeyFingerprint != env.masterKey.Fingerprint() ||
		rotated.KeyVersion != env.masterKey.Version() {
		t.Fatalf("rotated key metadata = %q / %q", rotated.KeyFingerprint, rotated.KeyVersion)
	}
	if rotated.CertificatePath != created.CertificatePath ||
		rotated.KeyPath != created.KeyPath {
		t.Fatalf("rotated paths = %q / %q", rotated.CertificatePath, rotated.KeyPath)
	}

	// GET returns the same new ETag and metadata.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET after rotate status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != newETag {
		t.Fatalf("GET ETag = %q, want %q", resp.Header.Get("ETag"), newETag)
	}
	fetched := decodeCertificateResponse(t, resp.StatusCode, body)
	if fetched.CertSHA256 != rotated.CertSHA256 || fetched.CommonName != rotated.CommonName {
		t.Fatalf("GET after rotate = %+v", fetched)
	}

	// Disk replacement: directory and files have exact bytes and modes, and
	// temporary/backup entries were cleaned up.
	assertAPIMode(t, filepath.Join(env.root, created.ID), 0o750)
	assertAPIMode(t, created.CertificatePath, 0o644)
	assertAPIMode(t, created.KeyPath, 0o600)
	diskCert, err := os.ReadFile(created.CertificatePath)
	if err != nil {
		t.Fatalf("read rotated fullchain: %v", err)
	}
	if !bytes.Equal(diskCert, validated.CertificatePEM) || bytes.Equal(diskCert, oldCertBytes) {
		t.Fatalf("rotated fullchain bytes do not match new chain")
	}
	diskKey, err := os.ReadFile(created.KeyPath)
	if err != nil {
		t.Fatalf("read rotated key: %v", err)
	}
	if !bytes.Equal(diskKey, validated.PrivateKeyPEM) || bytes.Equal(diskKey, oldKeyBytes) {
		t.Fatalf("rotated key bytes do not match new key")
	}
	rootEntries, err := os.ReadDir(env.root)
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != created.ID {
		t.Fatalf("root entries after rotate = %v, %v", rootEntries, err)
	}
	dirEntries, err := os.ReadDir(filepath.Join(env.root, created.ID))
	if err != nil || len(dirEntries) != 2 {
		t.Fatalf("certificate dir entries after rotate = %v, %v", dirEntries, err)
	}

	// Store row updated with new metadata and encrypted key.
	stored, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate after rotate: %v", err)
	}
	if stored.ID != oldRecord.ID || stored.Name != oldRecord.Name ||
		stored.CreatedAt != oldRecord.CreatedAt {
		t.Fatalf("stored identity changed: %+v", stored)
	}
	if stored.CommonName != validated.CommonName ||
		stored.SANsJSON != string(validated.SANsJSON) ||
		stored.Issuer != validated.Issuer ||
		stored.Serial != validated.Serial ||
		stored.FingerprintSHA256 != validated.FingerprintSHA256 ||
		stored.ChainLength != validated.ChainLength ||
		stored.CertificatePEM != string(validated.CertificatePEM) ||
		stored.CertSHA256 != validated.CertSHA256 ||
		stored.EncryptionKeyFingerprint != env.masterKey.Fingerprint() ||
		stored.EncryptionKeyVersion != env.masterKey.Version() ||
		stored.UpdatedAt != rotated.UpdatedAt {
		t.Fatalf("stored rotated record = %+v", stored)
	}
	if bytes.Equal(stored.PrivateKeyCiphertext, oldRecord.PrivateKeyCiphertext) {
		t.Fatal("private key ciphertext was not replaced")
	}
	decrypted, err := env.masterKey.Decrypt(stored.PrivateKeyCiphertext, stored.EncryptionNonce)
	if err != nil {
		t.Fatalf("decrypt rotated private key: %v", err)
	}
	if !bytes.Equal(decrypted, validated.PrivateKeyPEM) {
		t.Fatal("rotated ciphertext does not decrypt to the new private key")
	}
	if len(stored.PrivateKeyCiphertext) == 0 ||
		bytes.Contains(stored.PrivateKeyCiphertext, validated.PrivateKeyPEM) {
		t.Fatal("stored ciphertext contains plaintext private key")
	}

	// Raw SQLite/WAL files must not contain old or new private-key PEM.
	dbFiles, err := filepath.Glob(env.dbPath + "*")
	if err != nil || len(dbFiles) == 0 {
		t.Fatalf("glob database files: %v, %v", dbFiles, err)
	}
	for _, dbFile := range dbFiles {
		data, err := os.ReadFile(dbFile)
		if err != nil {
			t.Fatalf("read %s: %v", dbFile, err)
		}
		assertBytesDoNotContain(t, "database file "+dbFile, data, oldMaterial.keyPEM, newMaterial.keyPEM)
	}

	// Successful rotation audit with before/after hashes and safe metadata.
	audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
	if len(audits) != 1 {
		t.Fatalf("rotate audit logs = %+v", audits)
	}
	entry := audits[0]
	if entry.ResourceType != "certificate" ||
		entry.ResourceID != created.ID ||
		entry.Result != store.AuditResultSuccess ||
		entry.BeforeHash != oldRecord.CertSHA256 ||
		entry.AfterHash != validated.CertSHA256 ||
		entry.RequestID != "req_certificate_rotate" {
		t.Fatalf("rotate audit entry = %+v", entry)
	}
	assertAuditNoPEM(
		t,
		"rotate audit",
		entry,
		oldMaterial.certPEM,
		oldMaterial.keyPEM,
		newMaterial.certPEM,
		newMaterial.keyPEM,
	)
	var detail map[string]any
	if err := json.Unmarshal(entry.Detail, &detail); err != nil {
		t.Fatalf("decode rotate audit detail: %v", err)
	}
	if detail["name"] != "rotate-cert" ||
		detail["common_name"] != "rotated.example.com" ||
		detail["chain_length"] != float64(2) ||
		detail["fingerprint_sha256"] != validated.FingerprintSHA256 ||
		detail["cert_sha256"] != validated.CertSHA256 ||
		detail["status"] != certificate.CertificateStatusValid ||
		detail["expired"] != false ||
		detail["not_yet_valid"] != false {
		t.Fatalf("rotate audit detail = %+v", detail)
	}

	// The new certificate directory is a fresh replacement, not the old one.
	newDirInfo, err := os.Stat(filepath.Join(env.root, created.ID))
	if err != nil {
		t.Fatalf("Stat new cert dir: %v", err)
	}
	if os.SameFile(oldDirInfo, newDirInfo) {
		t.Fatal("rotation reused the old directory inode")
	}
}

func TestCertificateAPIRotateIfMatchValidationAndErrors(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"ifmatch.example.com",
		[]string{"ifmatch.example.com"},
	)
	newMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"new.example.com",
		[]string{"new.example.com"},
	)
	created, oldETag := importCertificateViaAPI(
		t,
		env.ts.URL,
		"ifmatch-cert",
		oldMaterial,
		nil,
	)
	oldRecord, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
	rotateURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/rotate"
	validBody := rotateCertificateRequestJSON(t, newMaterial)

	encryptedKeyPEM := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
		"AAAA\n" +
		"-----END RSA PRIVATE KEY-----\n"
	badChain := testCertificateMaterial{
		certPEM: newMaterial.certPEM + "not-a-pem-block\n",
		keyPEM:  newMaterial.keyPEM,
		cert:    newMaterial.cert,
	}

	type rotateCase struct {
		name        string
		url         string
		body        string
		headers     map[string]string
		wantStatus  int
		wantETag    string
		wantErrCode string
		resourceID  string
	}
	cases := []rotateCase{
		{
			name:        "stale If-Match",
			url:         rotateURL,
			body:        validBody,
			headers:     map[string]string{"If-Match": `"stale-etag"`},
			wantStatus:  http.StatusPreconditionFailed,
			wantETag:    oldETag,
			wantErrCode: "precondition_failed",
			resourceID:  created.ID,
		},
		{
			name:        "weak If-Match",
			url:         rotateURL,
			body:        validBody,
			headers:     map[string]string{"If-Match": "W/" + oldETag},
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "invalid_request",
			resourceID:  created.ID,
		},
		{
			name:        "malformed If-Match",
			url:         rotateURL,
			body:        validBody,
			headers:     map[string]string{"If-Match": "not-a-quoted-etag"},
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "invalid_request",
			resourceID:  created.ID,
		},
		{
			name:        "missing certificate id",
			url:         env.ts.URL + "/api/v1/certificates/cert_missing/rotate",
			body:        validBody,
			wantStatus:  http.StatusNotFound,
			wantErrCode: "not_found",
			resourceID:  "cert_missing",
		},
		{
			name: "unknown field name",
			url:  rotateURL,
			body: `{"certificate_pem":"` + escapeJSON(newMaterial.certPEM) +
				`","private_key_pem":"` + escapeJSON(newMaterial.keyPEM) + `","name":"renamed"}`,
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "invalid_request",
			resourceID:  created.ID,
		},
		{
			name:        "trailing JSON",
			url:         rotateURL,
			body:        validBody + `{"certificate_pem":"x"}`,
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "invalid_request",
			resourceID:  created.ID,
		},
		{
			name: "malformed certificate",
			url:  rotateURL,
			body: `{"certificate_pem":"not a pem","private_key_pem":"` +
				escapeJSON(newMaterial.keyPEM) + `"}`,
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "validation_failed",
			resourceID:  created.ID,
		},
		{
			name: "mismatched private key",
			url:  rotateURL,
			body: rotateCertificateRequestJSON(t, testCertificateMaterial{
				certPEM: newMaterial.certPEM,
				keyPEM:  oldMaterial.keyPEM,
				cert:    newMaterial.cert,
			}),
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "validation_failed",
			resourceID:  created.ID,
		},
		{
			name: "encrypted private key",
			url:  rotateURL,
			body: rotateCertificateRequestJSON(t, testCertificateMaterial{
				certPEM: newMaterial.certPEM,
				keyPEM:  encryptedKeyPEM,
				cert:    newMaterial.cert,
			}),
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "validation_failed",
			resourceID:  created.ID,
		},
		{
			name:        "bad chain",
			url:         rotateURL,
			body:        rotateCertificateRequestJSON(t, badChain),
			wantStatus:  http.StatusBadRequest,
			wantErrCode: "validation_failed",
			resourceID:  created.ID,
		},
		{
			name: "oversized body",
			url:  rotateURL,
			body: `{"certificate_pem":"` + strings.Repeat("A", 1<<20) +
				`","private_key_pem":""}`,
			wantStatus:  http.StatusRequestEntityTooLarge,
			wantErrCode: "invalid_request",
			resourceID:  created.ID,
		},
	}

	for _, test := range cases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			resp, body := doAPIRequest(
				t,
				http.MethodPost,
				test.url,
				test.body,
				nil,
				"",
				test.headers,
			)
			assertAPIProblem(t, resp, body, test.wantStatus)
			if test.wantETag != "" && resp.Header.Get("ETag") != test.wantETag {
				t.Fatalf("ETag header = %q, want %q", resp.Header.Get("ETag"), test.wantETag)
			}
			if bytes.Contains(body, []byte("PRIVATE KEY-----")) {
				t.Fatalf("error response leaked private key header: %s", body)
			}
			assertBytesDoNotContain(
				t,
				"rotate error response",
				body,
				oldMaterial.keyPEM,
				newMaterial.keyPEM,
				oldMaterial.certPEM,
				newMaterial.certPEM,
			)
			assertNoPEMHeaders(t, "rotate error response", body)

			// Disk and DB must remain unchanged after every rejected request.
			diskCert, err := os.ReadFile(created.CertificatePath)
			if err != nil || !bytes.Equal(diskCert, oldCertBytes) {
				t.Fatalf("fullchain changed on rejected rotate: %v", err)
			}
			diskKey, err := os.ReadFile(created.KeyPath)
			if err != nil || !bytes.Equal(diskKey, oldKeyBytes) {
				t.Fatalf("key changed on rejected rotate: %v", err)
			}
			assertAPIMode(t, created.CertificatePath, 0o644)
			assertAPIMode(t, created.KeyPath, 0o600)
			stored, err := env.st.GetCertificate(t.Context(), created.ID)
			if err != nil {
				t.Fatalf("GetCertificate after rejected rotate: %v", err)
			}
			if !reflect.DeepEqual(stored, oldRecord) {
				t.Fatalf("stored record changed on rejected rotate: %+v", stored)
			}

			audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
			if len(audits) == 0 {
				t.Fatal("rejected rotate was not audited")
			}
			entry := audits[0]
			if entry.Result != store.AuditResultFailure ||
				entry.ErrorCode != test.wantErrCode ||
				entry.ResourceType != "certificate" ||
				entry.ResourceID != test.resourceID {
				t.Fatalf("failed rotate audit = %+v, want code %q", entry, test.wantErrCode)
			}
			assertAuditNoPEM(
				t,
				"failed rotate audit",
				entry,
				oldMaterial.certPEM,
				oldMaterial.keyPEM,
				newMaterial.certPEM,
				newMaterial.keyPEM,
			)
		})
	}

	// Omitting If-Match is allowed and rotates successfully.
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		rotateURL,
		validBody,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate without If-Match status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") == "" || resp.Header.Get("ETag") == oldETag {
		t.Fatalf("rotate without If-Match ETag = %q, old = %q", resp.Header.Get("ETag"), oldETag)
	}
	rotated := decodeCertificateResponse(t, resp.StatusCode, body)
	if rotated.CommonName != "new.example.com" {
		t.Fatalf("rotated common_name = %q", rotated.CommonName)
	}
}

func TestCertificateAPIRotateUnconfiguredAndMethodNotAllowed(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"unconfigured.example.com",
		[]string{"unconfigured.example.com"},
	)
	body := rotateCertificateRequestJSON(t, material)

	t.Run("master key unavailable", func(t *testing.T) {
		env := newCertificateAPIEnv(t, false, AuthOptions{}, "")
		for _, action := range []string{"rotate", "rematerialize"} {
			resp, respBody := doAPIRequest(
				t,
				http.MethodPost,
				env.ts.URL+"/api/v1/certificates/cert_missing/"+action,
				body,
				nil,
				"",
				nil,
			)
			assertAPIProblem(t, resp, respBody, http.StatusServiceUnavailable)
			if strings.Contains(string(respBody), env.root) ||
				strings.Contains(string(respBody), "PRIVATE KEY") {
				t.Fatalf("%s 503 leaked details: %s", action, respBody)
			}
		}
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "certificate_key_unavailable" {
			t.Fatalf("rotate key-unavailable audit = %+v", audits)
		}
		rematAudits := queryCertificateAuditLogs(t, env.st, "certificate.rematerialize")
		if len(rematAudits) != 1 || rematAudits[0].Result != store.AuditResultFailure ||
			rematAudits[0].ErrorCode != "certificate_key_unavailable" {
			t.Fatalf("rematerialize key-unavailable audit = %+v", rematAudits)
		}
	})

	t.Run("materialization directory unavailable", func(t *testing.T) {
		st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		key, err := certificate.NewMasterKey(bytes.Repeat([]byte{0x12}, certificate.MasterKeyBytes))
		if err != nil {
			t.Fatalf("NewMasterKey: %v", err)
		}
		server := newCertificateAPIServerForStore(t, st, &authTestClock{now: base}, key, "")
		for _, action := range []string{"rotate", "rematerialize"} {
			resp, respBody := doAPIRequest(
				t,
				http.MethodPost,
				server.URL+"/api/v1/certificates/cert_missing/"+action,
				body,
				nil,
				"",
				nil,
			)
			assertAPIProblem(t, resp, respBody, http.StatusServiceUnavailable)
			if strings.Contains(string(respBody), "PRIVATE KEY") {
				t.Fatalf("%s 503 leaked key material: %s", action, respBody)
			}
		}
		audits := queryCertificateAuditLogs(t, st, "certificate.rotate")
		if len(audits) != 1 || audits[0].ErrorCode != "certificate_materialization_unavailable" {
			t.Fatalf("rotate materialization-unavailable audit = %+v", audits)
		}
	})

	t.Run("only POST is allowed", func(t *testing.T) {
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, _ := importCertificateViaAPI(
			t,
			env.ts.URL,
			"methods-cert",
			generateTestCertificateMaterial(
				t,
				base.Add(-time.Hour),
				base.Add(24*time.Hour),
				"methods.example.com",
				[]string{"methods.example.com"},
			),
			nil,
		)
		for _, action := range []string{"rotate", "rematerialize"} {
			actionURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/" + action
			for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
				resp, respBody := doAPIRequest(t, method, actionURL, "", nil, "", nil)
				assertAPIProblem(t, resp, respBody, http.StatusMethodNotAllowed)
				if resp.Header.Get("Allow") != http.MethodPost {
					t.Fatalf("%s %s Allow = %q, want POST", method, action, resp.Header.Get("Allow"))
				}
			}
		}
	})
}

func TestCertificateAPIRotateUnsafeMaterializationRefusal(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"safe.example.com",
		[]string{"safe.example.com"},
	)
	newMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(48*time.Hour),
		"unsafe-new.example.com",
		[]string{"unsafe-new.example.com"},
	)

	newEnvWithCert := func(t *testing.T) (*certificateAPIEnv, certificateResponse, string, store.Certificate) {
		t.Helper()
		env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
		created, etag := importCertificateViaAPI(t, env.ts.URL, "safe-cert", oldMaterial, nil)
		record, err := env.st.GetCertificate(t.Context(), created.ID)
		if err != nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		return env, created, etag, record
	}

	t.Run("unexpected entry", func(t *testing.T) {
		env, created, etag, record := newEnvWithCert(t)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		extra := filepath.Join(env.root, created.ID, "extra.txt")
		if err := os.WriteFile(extra, []byte("keep"), 0o600); err != nil {
			t.Fatalf("write extra: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
			rotateCertificateRequestJSON(t, newMaterial),
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertBytesDoNotContain(t, "rotate conflict", body, oldMaterial.keyPEM, newMaterial.keyPEM)
		if data, err := os.ReadFile(extra); err != nil || string(data) != "keep" {
			t.Fatalf("unexpected entry modified: %q, %v", data, err)
		}
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "materialization_unsafe" {
			t.Fatalf("unsafe rotate audit = %+v", audits)
		}
	})

	t.Run("symlink key", func(t *testing.T) {
		env, created, etag, record := newEnvWithCert(t)
		oldCertBytes, _, _, _ := snapshotCertificateDisk(t, created)
		target := filepath.Join(t.TempDir(), "target-key.pem")
		if err := os.WriteFile(target, []byte("outside-key"), 0o600); err != nil {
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
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
			rotateCertificateRequestJSON(t, newMaterial),
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if data, err := os.ReadFile(target); err != nil || string(data) != "outside-key" {
			t.Fatalf("symlink target modified: %q, %v", data, err)
		}
		if info, err := os.Lstat(created.KeyPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("key symlink was replaced: %v, %v", info, err)
		}
		certBytes, err := os.ReadFile(created.CertificatePath)
		if err != nil || !bytes.Equal(certBytes, oldCertBytes) {
			t.Fatalf("fullchain changed on unsafe rotate: %v", err)
		}
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("non-regular key", func(t *testing.T) {
		env, created, etag, record := newEnvWithCert(t)
		oldCertBytes, _, _, _ := snapshotCertificateDisk(t, created)
		if err := os.Remove(created.KeyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := os.Mkdir(created.KeyPath, 0o700); err != nil {
			t.Fatalf("mkdir key path: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
			rotateCertificateRequestJSON(t, newMaterial),
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if info, err := os.Lstat(created.KeyPath); err != nil || !info.IsDir() {
			t.Fatalf("non-regular key was replaced: %v, %v", info, err)
		}
		certBytes, err := os.ReadFile(created.CertificatePath)
		if err != nil || !bytes.Equal(certBytes, oldCertBytes) {
			t.Fatalf("fullchain changed on unsafe rotate: %v", err)
		}
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("configured materialization root changed", func(t *testing.T) {
		env, created, etag, record := newEnvWithCert(t)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		changedRoot := filepath.Join(t.TempDir(), "changed-root")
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
			changedServer.URL+"/api/v1/certificates/"+created.ID+"/rotate",
			rotateCertificateRequestJSON(t, newMaterial),
			nil,
			"",
			map[string]string{"If-Match": etag},
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		if _, err := os.Lstat(changedRoot); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("changed root was created despite rejection: %v", err)
		}
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		assertCertificateRecordUnchanged(t, env, record)
	})

	t.Run("stored paths inconsistent", func(t *testing.T) {
		env, created, _, _ := newEnvWithCert(t)
		oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
		rawDB := openCertificateRawDB(t, env.dbPath)
		if _, err := rawDB.ExecContext(
			t.Context(),
			"UPDATE certificates SET certificate_path = ? WHERE id = ?",
			filepath.Join(env.root, created.ID, "tampered.pem"),
			created.ID,
		); err != nil {
			t.Fatalf("tamper certificate_path: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
			rotateCertificateRequestJSON(t, newMaterial),
			nil,
			"",
			nil,
		)
		assertAPIProblem(t, resp, body, http.StatusConflict)
		assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
		rootEntries, err := os.ReadDir(env.root)
		if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != created.ID {
			t.Fatalf("root entries after rejected rotate = %v, %v", rootEntries, err)
		}
		audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
		if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
			audits[0].ErrorCode != "materialization_unsafe" {
			t.Fatalf("path mismatch rotate audit = %+v", audits)
		}
	})
}

func TestCertificateAPIRotateDBUpdateFailureRestoresFiles(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"rollback.example.com",
		[]string{"rollback.example.com"},
	)
	newMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(48*time.Hour),
		"rollback-new.example.com",
		[]string{"rollback-new.example.com"},
	)
	created, oldETag := importCertificateViaAPI(t, env.ts.URL, "rollback-cert", oldMaterial, nil)
	oldRecord, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
	oldDirInfo, err := os.Stat(filepath.Join(env.root, created.ID))
	if err != nil {
		t.Fatalf("Stat old dir: %v", err)
	}

	rawDB := openCertificateRawDB(t, env.dbPath)
	if _, err := rawDB.ExecContext(t.Context(), `
		CREATE TRIGGER simulate_certificate_rotate_update_failure
		BEFORE UPDATE ON certificates
		BEGIN
			SELECT RAISE(ABORT, 'simulated certificate update failure');
		END
	`); err != nil {
		t.Fatalf("create update trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = rawDB.ExecContext(t.Context(), "DROP TRIGGER IF EXISTS simulate_certificate_rotate_update_failure")
	})

	env.clock.Advance(time.Minute)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
		rotateCertificateRequestJSON(t, newMaterial),
		nil,
		"",
		map[string]string{"If-Match": oldETag},
	)
	assertAPIProblem(t, resp, body, http.StatusInternalServerError)
	if strings.Contains(string(body), "simulated certificate update failure") {
		t.Fatalf("DB error detail leaked to client: %s", body)
	}
	assertBytesDoNotContain(
		t,
		"rotate DB failure response",
		body,
		oldMaterial.keyPEM,
		newMaterial.keyPEM,
	)

	// Previous directory and files must be restored intact, with no staged or
	// backup directories left behind.
	restoredDirInfo, err := os.Stat(filepath.Join(env.root, created.ID))
	if err != nil {
		t.Fatalf("Stat restored dir: %v", err)
	}
	if !os.SameFile(oldDirInfo, restoredDirInfo) {
		t.Fatal("DB failure rollback did not restore the previous directory")
	}
	assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)
	assertAPIMode(t, filepath.Join(env.root, created.ID), 0o750)
	assertAPIMode(t, created.CertificatePath, 0o644)
	assertAPIMode(t, created.KeyPath, 0o600)
	rootEntries, err := os.ReadDir(env.root)
	if err != nil || len(rootEntries) != 1 || rootEntries[0].Name() != created.ID {
		t.Fatalf("root entries after DB failure = %v, %v", rootEntries, err)
	}
	dirEntries, err := os.ReadDir(filepath.Join(env.root, created.ID))
	if err != nil || len(dirEntries) != 2 {
		t.Fatalf("certificate dir entries after DB failure = %v, %v", dirEntries, err)
	}
	stored, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate after DB failure: %v", err)
	}
	if !reflect.DeepEqual(stored, oldRecord) {
		t.Fatalf("DB row changed despite failed update: %+v", stored)
	}

	// GET still returns the old ETag.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != oldETag {
		t.Fatalf("GET after DB failure status=%d etag=%q, body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}

	audits := queryCertificateAuditLogs(t, env.st, "certificate.rotate")
	if len(audits) != 1 || audits[0].Result != store.AuditResultFailure ||
		audits[0].ErrorCode == "" ||
		audits[0].BeforeHash != oldRecord.CertSHA256 ||
		audits[0].AfterHash != "" {
		t.Fatalf("failed rotate audit = %+v", audits)
	}
	assertAuditNoPEM(
		t,
		"failed rotate DB update audit",
		audits[0],
		oldMaterial.certPEM,
		oldMaterial.keyPEM,
		newMaterial.certPEM,
		newMaterial.keyPEM,
	)

	// Removing the failure reproduces a successful rotation.
	if _, err := rawDB.ExecContext(
		t.Context(),
		"DROP TRIGGER IF EXISTS simulate_certificate_rotate_update_failure",
	); err != nil {
		t.Fatalf("drop trigger: %v", err)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+created.ID+"/rotate",
		rotateCertificateRequestJSON(t, newMaterial),
		nil,
		"",
		map[string]string{"If-Match": oldETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate after dropping trigger status = %d, body = %s", resp.StatusCode, body)
	}
	rotated := decodeCertificateResponse(t, resp.StatusCode, body)
	if rotated.CommonName != "rollback-new.example.com" {
		t.Fatalf("rotated common_name = %q", rotated.CommonName)
	}
}

func TestCertificateActionAPIAuthAndCSRF(t *testing.T) {
	t.Parallel()

	authOptions := AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "cert-action-password"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   time.Minute,
	}
	env := newCertificateAPIEnv(t, true, authOptions, "")
	base := env.clock.Now()
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"auth-action.example.com",
		[]string{"auth-action.example.com"},
	)
	newMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(48*time.Hour),
		"auth-action-new.example.com",
		[]string{"auth-action-new.example.com"},
	)

	cookie, session := loginAs(t, env.ts.URL, "admin", "cert-action-password")
	importRes, importBody := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "auth-action", oldMaterial),
		cookie,
		session.CSRFToken,
		nil,
	)
	if importRes.StatusCode != http.StatusCreated {
		t.Fatalf("import status = %d, body = %s", importRes.StatusCode, importBody)
	}
	created := decodeCertificateResponse(t, importRes.StatusCode, importBody)
	etag := importRes.Header.Get("ETag")
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, created)
	rotateURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/rotate"
	rotateBody := rotateCertificateRequestJSON(t, newMaterial)

	// No session -> 401 for rotate and rematerialize.
	resp, body := doAPIRequest(t, http.MethodPost, rotateURL, rotateBody, nil, "", nil)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+created.ID+"/rematerialize",
		"",
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)
	assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)

	// Authenticated without CSRF -> 403 and no rotation side effects.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		rotateURL,
		rotateBody,
		cookie,
		"",
		map[string]string{"If-Match": etag},
	)
	assertAPIProblem(t, resp, body, http.StatusForbidden)
	assertCertificateDiskBytes(t, created, oldCertBytes, oldKeyBytes)

	// Authenticated with CSRF -> rotation succeeds.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		rotateURL,
		rotateBody,
		cookie,
		session.CSRFToken,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated rotate status = %d, body = %s", resp.StatusCode, body)
	}
	newETag := resp.Header.Get("ETag")
	if newETag == "" || newETag == etag {
		t.Fatalf("authenticated rotate ETag = %q", newETag)
	}

	// Authenticated rematerialize without CSRF -> 403; with CSRF -> 200.
	rematURL := env.ts.URL + "/api/v1/certificates/" + created.ID + "/rematerialize"
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		rematURL,
		"",
		cookie,
		"",
		map[string]string{"If-Match": newETag},
	)
	assertAPIProblem(t, resp, body, http.StatusForbidden)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		rematURL,
		"",
		cookie,
		session.CSRFToken,
		map[string]string{"If-Match": newETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated rematerialize status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != newETag {
		t.Fatalf("authenticated rematerialize ETag = %q, want %q", resp.Header.Get("ETag"), newETag)
	}
}
