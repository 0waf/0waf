package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificateAPIImportListGetDelete(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"example.com",
		[]string{"example.com", "www.example.com"},
	)

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/certificates", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial GET status = %d, body = %s", resp.StatusCode, body)
	}
	var empty []certificateResponse
	if err := json.Unmarshal(body, &empty); err != nil {
		t.Fatalf("decode empty certificates: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("initial certificates = %#v, want empty array", empty)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "example", material),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST certificate status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Location"); !strings.HasPrefix(got, "/api/v1/certificates/cert_") {
		t.Fatalf("Location = %q", got)
	}
	importETag := resp.Header.Get("ETag")
	if importETag == "" {
		t.Fatal("import ETag is empty")
	}
	created := decodeCertificateResponse(t, resp.StatusCode, body)
	if !certificateIDPattern.MatchString(created.ID) {
		t.Fatalf("certificate id = %q, want cert_ UUIDv7", created.ID)
	}
	if resp.Header.Get("Location") != "/api/v1/certificates/"+created.ID {
		t.Fatalf("Location = %q", resp.Header.Get("Location"))
	}
	if created.Name != "example" || created.CommonName != "example.com" ||
		created.Status != certificate.CertificateStatusValid ||
		created.Expired || created.NotYetValid || created.ChainLength != 1 {
		t.Fatalf("created certificate = %+v", created)
	}
	if len(created.SANs.DNSNames) != 2 || created.SANs.DNSNames[1] != "www.example.com" ||
		len(created.SANs.IPAddresses) != 1 || created.SANs.IPAddresses[0] != "192.0.2.20" {
		t.Fatalf("created SANs = %+v", created.SANs)
	}
	if created.CertificatePath != filepath.Join(env.root, created.ID, "fullchain.pem") ||
		created.KeyPath != filepath.Join(env.root, created.ID, "key.pem") {
		t.Fatalf("materialized paths = %q / %q", created.CertificatePath, created.KeyPath)
	}
	if created.KeyFingerprint != env.masterKey.Fingerprint() ||
		created.KeyVersion != certificate.MasterKeyVersion {
		t.Fatalf("key metadata = %q / %q", created.KeyFingerprint, created.KeyVersion)
	}
	if len(created.FingerprintSHA256) != 64 || len(created.CertSHA256) != 64 {
		t.Fatalf("hashes = %q / %q", created.FingerprintSHA256, created.CertSHA256)
	}
	if strings.Contains(string(body), "PRIVATE KEY") ||
		strings.Contains(string(body), material.keyPEM) ||
		strings.Contains(string(body), material.certPEM) {
		t.Fatalf("import response leaked PEM: %s", body)
	}

	// The raw SQLite files must not contain the private key PEM. The stored
	// ciphertext column must be non-empty and not equal to the key PEM.
	stored, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if len(stored.PrivateKeyCiphertext) == 0 ||
		bytes.Contains(stored.PrivateKeyCiphertext, []byte(material.keyPEM)) {
		t.Fatal("stored private key ciphertext contains plaintext")
	}
	keyLines := strings.Split(strings.TrimSpace(material.keyPEM), "\n")
	needles := [][]byte{[]byte(material.keyPEM)}
	if len(keyLines) > 1 {
		needles = append(needles, []byte(strings.TrimSpace(keyLines[1])))
	}
	dbFiles, err := filepath.Glob(env.dbPath + "*")
	if err != nil || len(dbFiles) == 0 {
		t.Fatalf("glob database files: %v, %v", dbFiles, err)
	}
	for _, dbFile := range dbFiles {
		data, err := os.ReadFile(dbFile)
		if err != nil {
			t.Fatalf("read %s: %v", dbFile, err)
		}
		for _, needle := range needles {
			if len(needle) > 0 && bytes.Contains(data, needle) {
				t.Fatalf("database file %s contains raw private key PEM", dbFile)
			}
		}
	}

	// Materialized files and modes.
	assertAPIMode(t, filepath.Join(env.root, created.ID), 0o750)
	assertAPIMode(t, created.CertificatePath, 0o644)
	assertAPIMode(t, created.KeyPath, 0o600)
	certBytes, err := os.ReadFile(created.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain: %v", err)
	}
	if string(certBytes) != material.certPEM {
		t.Fatalf("fullchain content mismatch")
	}
	keyBytes, err := os.ReadFile(created.KeyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if string(keyBytes) != material.keyPEM {
		t.Fatalf("key content mismatch")
	}

	// List metadata.
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/certificates", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET list status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "PRIVATE KEY") ||
		strings.Contains(string(body), "BEGIN CERTIFICATE") {
		t.Fatalf("list response leaked PEM: %s", body)
	}
	var list []certificateResponse
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list) != 1 || list[0].ID != created.ID {
		t.Fatalf("list = %+v", list)
	}

	// Detail + ETag.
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
		t.Fatalf("GET detail status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != importETag {
		t.Fatalf("GET ETag = %q, want %q", resp.Header.Get("ETag"), importETag)
	}
	fetched := decodeCertificateResponse(t, resp.StatusCode, body)
	if fetched.ID != created.ID || fetched.CertSHA256 != created.CertSHA256 {
		t.Fatalf("fetched = %+v", fetched)
	}

	// Unknown ID.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/cert_missing",
		"",
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusNotFound)

	// Duplicate name.
	other := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"other.example.com",
		[]string{"other.example.com"},
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "example", other),
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusConflict)
	entries, err := os.ReadDir(env.root)
	if err != nil {
		t.Fatalf("ReadDir root: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("duplicate import left extra materialization dirs: %v", entries)
	}

	// Strong If-Match mismatch.
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		map[string]string{"If-Match": `"not-the-etag"`},
	)
	assertAPIProblem(t, resp, body, http.StatusPreconditionFailed)
	if _, err := os.Stat(created.CertificatePath); err != nil {
		t.Fatalf("certificate files removed after failed precondition: %v", err)
	}

	// DELETE with matching strong ETag.
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		map[string]string{"If-Match": importETag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, body = %s", resp.StatusCode, body)
	}
	if _, err := os.Lstat(filepath.Join(env.root, created.ID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("materialized certificate dir still exists: %v", err)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusNotFound)
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusNotFound)
}

func TestCertificateAPIETagStableAcrossExpiry(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(2*time.Hour),
		"expiring.example.com",
		[]string{"expiring.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "expiring", material),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	created := decodeCertificateResponse(t, resp.StatusCode, body)
	if created.Status != certificate.CertificateStatusValid {
		t.Fatalf("initial status = %q", created.Status)
	}

	env.clock.Advance(3 * time.Hour)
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
		t.Fatalf("GET after expiry status = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("ETag changed after time advanced: %q, want %q", resp.Header.Get("ETag"), etag)
	}
	after := decodeCertificateResponse(t, resp.StatusCode, body)
	if after.Status != certificate.CertificateStatusExpired || !after.Expired || after.NotYetValid {
		t.Fatalf("expired metadata = %+v", after)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+created.ID,
		"",
		nil,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE with stable ETag status = %d, body = %s", resp.StatusCode, body)
	}
}

func TestCertificateAPIExpiryPolicyAndNotYetValid(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	expired := generateTestCertificateMaterial(
		t,
		base.Add(-48*time.Hour),
		base.Add(-time.Hour),
		"expired.example.com",
		[]string{"expired.example.com"},
	)
	notYet := generateTestCertificateMaterial(
		t,
		base.Add(time.Hour),
		base.Add(48*time.Hour),
		"future.example.com",
		[]string{"future.example.com"},
	)

	for _, test := range []struct {
		name       string
		nameValue  string
		material   testCertificateMaterial
		wantStatus string
		wantExp    bool
		wantNotYet bool
	}{
		{
			name:       "expired",
			nameValue:  "expired",
			material:   expired,
			wantStatus: certificate.CertificateStatusExpired,
			wantExp:    true,
		},
		{
			name:       "not yet valid",
			nameValue:  "future",
			material:   notYet,
			wantStatus: certificate.CertificateStatusNotYetValid,
			wantNotYet: true,
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			resp, body := doAPIRequest(
				t,
				http.MethodPost,
				env.ts.URL+"/api/v1/certificates",
				importCertificateRequestJSON(t, test.nameValue, test.material),
				nil,
				"",
				nil,
			)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("POST status = %d, body = %s", resp.StatusCode, body)
			}
			response := decodeCertificateResponse(t, resp.StatusCode, body)
			if response.Status != test.wantStatus ||
				response.Expired != test.wantExp ||
				response.NotYetValid != test.wantNotYet {
				t.Fatalf("response status = %+v", response)
			}
		})
	}
}

func TestCertificateAPIDeleteReferencedBySite(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"tls.example.com",
		[]string{"tls.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "tls", material),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create certificate status = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	cert := decodeCertificateResponse(t, resp.StatusCode, body)

	httpListener := mustCreateListenerForCertTest(
		t,
		env,
		createListenerRequest{BindAddress: "127.0.0.1", Port: 18080, Protocol: "http"},
	)
	httpsListener := mustCreateListenerForCertTest(
		t,
		env,
		createListenerRequest{BindAddress: "127.0.0.1", Port: 18443, Protocol: "https", HTTP2: true},
	)
	siteBody := certificateSiteRequestJSON(
		t,
		"tls-site",
		"tls.example.com",
		httpsListener.ID,
		cert.ID,
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteBody,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create site status = %d, body = %s", resp.StatusCode, body)
	}
	site := decodeJSON[siteResponse](t, body)
	siteETag := resp.Header.Get("ETag")

	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		nil,
		"",
		map[string]string{"If-Match": etag},
	)
	assertAPIProblem(t, resp, body, http.StatusConflict)
	if !strings.Contains(string(body), site.Name) {
		t.Fatalf("delete problem does not name referencing site %q: %s", site.Name, body)
	}
	if _, err := os.Stat(cert.KeyPath); err != nil {
		t.Fatalf("key removed while site referenced it: %v", err)
	}

	// Move the site to the HTTP-only listener without a certificate, then
	// deletion succeeds.
	updateBody := certificateSiteDetachRequestJSON(t, httpListener.ID, "tls.example.com")
	resp, body = doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		updateBody,
		nil,
		"",
		map[string]string{"If-Match": siteETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update site status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		nil,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete certificate status = %d, body = %s", resp.StatusCode, body)
	}
	if _, err := os.Lstat(filepath.Dir(cert.CertificatePath)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("certificate dir still exists: %v", err)
	}
}

func TestCertificateAPIMasterKeyUnavailableFailClosed(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, false, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"nokey.example.com",
		[]string{"nokey.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "nokey", material),
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusServiceUnavailable)
	if !strings.Contains(string(body), "主密钥") {
		t.Fatalf("503 problem does not mention master key: %s", body)
	}
	if _, err := os.Lstat(env.root); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unavailable key still materialized files: %v", err)
	}
	records, err := env.st.ListCertificates(t.Context())
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("certificate was stored without master key: %+v", records)
	}

	// Existing endpoints stay functional.
	seedTestListener(t, env.st, "listener_nokey", 18080)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "still-works", testSiteConfigJSON("listener_nokey", "still-works.example", "origin")),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("site create without master key status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/status", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("system status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), env.root) || strings.Contains(string(body), "PRIVATE KEY") {
		t.Fatalf("system status leaked certificate paths or secrets: %s", body)
	}
	var status systemStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	if status.Status != "ok" ||
		status.Certificates.Configured ||
		status.Certificates.Available ||
		status.Certificates.Status != statusUnconfigured {
		t.Fatalf("system status certificates = %+v (overall %q)", status.Certificates, status.Status)
	}

	// With a master key configured, status reports available without paths.
	configured := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	resp, body = doAPIRequest(t, http.MethodGet, configured.ts.URL+"/api/v1/system/status", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configured system status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), configured.root) ||
		strings.Contains(string(body), configured.masterKey.Fingerprint()) {
		t.Fatalf("configured system status exposed paths or key metadata: %s", body)
	}
	var configuredStatus systemStatusResponse
	if err := json.Unmarshal(body, &configuredStatus); err != nil {
		t.Fatalf("decode configured system status: %v", err)
	}
	if !configuredStatus.Certificates.Configured ||
		!configuredStatus.Certificates.Available ||
		configuredStatus.Certificates.Status != "ok" {
		t.Fatalf("configured certificates status = %+v", configuredStatus.Certificates)
	}
}

func TestCertificateAPIMaterializeDirRequired(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := certificate.NewMasterKey(bytes.Repeat([]byte{0x11}, certificate.MasterKeyBytes))
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Certificates: CertificateOptions{MasterKey: key},
	}))
	t.Cleanup(ts.Close)

	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(time.Hour),
		"nodir.example.com",
		[]string{"nodir.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "nodir", material),
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusServiceUnavailable)
	if !strings.Contains(string(body), "物化目录") {
		t.Fatalf("503 problem = %s", body)
	}
}

func TestCertificateETagHelperIsStable(t *testing.T) {
	t.Parallel()

	record := store.Certificate{
		ID:                       "cert_stable",
		Name:                     "stable",
		CertSHA256:               strings.Repeat("a", 64),
		FingerprintSHA256:        strings.Repeat("b", 64),
		PrivateKeyCiphertext:     []byte("cipher"),
		EncryptionNonce:          bytes.Repeat([]byte{1}, 12),
		EncryptionKeyFingerprint: strings.Repeat("c", 64),
		EncryptionKeyVersion:     certificate.MasterKeyVersion,
		MaterializedDir:          "/var/lib/waf/certs/cert_stable",
		CertificatePath:          "/var/lib/waf/certs/cert_stable/fullchain.pem",
		KeyPath:                  "/var/lib/waf/certs/cert_stable/key.pem",
		NotBefore:                "2026-12-01T00:00:00Z",
		NotAfter:                 "2027-12-01T00:00:00Z",
		CreatedAt:                "2026-12-15T00:00:00Z",
		UpdatedAt:                "2026-12-15T00:00:00Z",
	}
	first, err := resourceETag(record)
	if err != nil {
		t.Fatalf("certificateETag: %v", err)
	}
	second, err := resourceETag(record)
	if err != nil || first != second {
		t.Fatalf("certificateETag unstable: %q vs %q (%v)", first, second, err)
	}
	if !strings.HasPrefix(first, `"`) || !strings.HasSuffix(first, `"`) || len(first) != 66 {
		t.Fatalf("certificateETag = %q, want quoted 64-hex strong ETag", first)
	}
	record.Name = "changed"
	changed, err := resourceETag(record)
	if err != nil || changed == first {
		t.Fatalf("certificateETag did not change for modified record: %q vs %q", changed, first)
	}
}

func TestCertificateResponseSHA256Fields(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"hash.example.com",
		[]string{"hash.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "hash", material),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("import status = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeCertificateResponse(t, resp.StatusCode, body)
	leafSum := sha256.Sum256(material.cert.Raw)
	if created.FingerprintSHA256 != hex.EncodeToString(leafSum[:]) {
		t.Fatalf("fingerprint = %q, want %q", created.FingerprintSHA256, hex.EncodeToString(leafSum[:]))
	}
	fullchain, err := os.ReadFile(created.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain: %v", err)
	}
	chainSum := sha256.Sum256(fullchain)
	if created.CertSHA256 != hex.EncodeToString(chainSum[:]) {
		t.Fatalf("cert_sha256 = %q, want %q", created.CertSHA256, hex.EncodeToString(chainSum[:]))
	}
}
