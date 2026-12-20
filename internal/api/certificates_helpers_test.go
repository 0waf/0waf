package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

var certificateIDPattern = regexp.MustCompile(
	`^cert_[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
)

type testCertificateMaterial struct {
	certPEM string
	keyPEM  string
	cert    *x509.Certificate
}

func generateTestCertificateMaterial(
	t *testing.T,
	notBefore time.Time,
	notAfter time.Time,
	commonName string,
	dnsNames []string,
) testCertificateMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x5a5a1234),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"WAF API Test"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.20")},
		EmailAddresses:        []string{"ops@example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return testCertificateMaterial{
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		cert:    cert,
	}
}

type certificateAPIEnv struct {
	ts        *httptest.Server
	st        *store.Store
	deployer  *fakeDeployer
	root      string
	dbPath    string
	clock     *authTestClock
	masterKey *certificate.MasterKey
}

func newCertificateAPIEnv(
	t *testing.T,
	withKey bool,
	authOptions AuthOptions,
	materializeDirOverride string,
) *certificateAPIEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	clock := &authTestClock{now: base}
	root := filepath.Join(t.TempDir(), "certs")
	var masterKey *certificate.MasterKey
	if withKey {
		raw := bytes.Repeat([]byte{0x37}, certificate.MasterKeyBytes)
		masterKey, err = certificate.NewMasterKey(raw)
		if err != nil {
			t.Fatalf("NewMasterKey: %v", err)
		}
	}
	materializeDir := root
	if materializeDirOverride != "" {
		materializeDir = materializeDirOverride
	}
	fake := &fakeDeployer{}
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Now:  clock.Now,
		Auth: authOptions,
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(t.TempDir(), "artifacts"),
			InstallRoot:             filepath.Join(t.TempDir(), "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                fake,
		},
		Certificates: CertificateOptions{
			MasterKey:      masterKey,
			MaterializeDir: materializeDir,
		},
	}))
	t.Cleanup(ts.Close)
	return &certificateAPIEnv{
		ts:        ts,
		st:        st,
		deployer:  fake,
		root:      root,
		dbPath:    dbPath,
		clock:     clock,
		masterKey: masterKey,
	}
}

func importCertificateRequestJSON(
	t *testing.T,
	name string,
	material testCertificateMaterial,
) string {
	t.Helper()
	payload, err := json.Marshal(importCertificateRequest{
		Name:           name,
		CertificatePEM: material.certPEM,
		PrivateKeyPEM:  material.keyPEM,
	})
	if err != nil {
		t.Fatalf("marshal import request: %v", err)
	}
	return string(payload)
}

func certificateSiteRequestJSON(
	t *testing.T,
	name string,
	host string,
	listenerID string,
	certificateID string,
) string {
	t.Helper()
	return string(mustMarshalJSON(t, map[string]any{
		"name":           name,
		"listener_ids":   []string{listenerID},
		"host":           host,
		"certificate_id": certificateID,
		"upstream": map[string]any{
			"algorithm": "round_robin",
			"servers": []map[string]any{{
				"address": "127.0.0.1:9000", "weight": 100, "enabled": true,
			}},
		},
		"policy": map[string]any{
			"mode": "observe", "fail_mode": "open",
			"waf": map[string]any{"common": map[string]any{
				"enabled": true, "block_level": "medium",
			}},
		},
	}))
}

func certificateSiteDetachRequestJSON(t *testing.T, listenerID, host string) string {
	t.Helper()
	return string(mustMarshalJSON(t, map[string]any{
		"listener_ids": []string{listenerID},
		"host":         host,
		"upstream": map[string]any{
			"algorithm": "round_robin",
			"servers": []map[string]any{{
				"address": "127.0.0.1:9000", "weight": 100, "enabled": true,
			}},
		},
		"policy": map[string]any{
			"mode": "observe", "fail_mode": "open",
			"waf": map[string]any{"common": map[string]any{
				"enabled": true, "block_level": "medium",
			}},
		},
	}))
}

func rotateCertificateRequestJSON(
	t *testing.T,
	material testCertificateMaterial,
) string {
	t.Helper()
	payload, err := json.Marshal(rotateCertificateRequest{
		CertificatePEM: material.certPEM,
		PrivateKeyPEM:  material.keyPEM,
	})
	if err != nil {
		t.Fatalf("marshal rotate request: %v", err)
	}
	return string(payload)
}

func decodeCertificateResponse(
	t *testing.T,
	status int,
	body []byte,
) certificateResponse {
	t.Helper()
	if status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("unexpected certificate status = %d, body = %s", status, body)
	}
	var response certificateResponse
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode certificate response %q: %v", body, err)
	}
	return response
}

func generateTestCertificateChain(
	t *testing.T,
	notBefore time.Time,
	notAfter time.Time,
	commonName string,
	dnsNames []string,
) testCertificateMaterial {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca ecdsa.GenerateKey: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(0x1001),
		Subject:               pkix.Name{CommonName: "WAF Test CA"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(
		rand.Reader,
		caTemplate,
		caTemplate,
		caKey.Public(),
		caKey,
	)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("leaf ecdsa.GenerateKey: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(0x2002),
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"WAF API Test"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
	}
	leafDER, err := x509.CreateCertificate(
		rand.Reader,
		leafTemplate,
		caCert,
		leafKey.Public(),
		caKey,
	)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf private key: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return testCertificateMaterial{
		certPEM: certPEM,
		keyPEM:  keyPEM,
		cert:    leafCert,
	}
}

func newCertificateAPIServerForStore(
	t *testing.T,
	st *store.Store,
	clock *authTestClock,
	key *certificate.MasterKey,
	materializeDir string,
) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Now: clock.Now,
		Certificates: CertificateOptions{
			MasterKey:      key,
			MaterializeDir: materializeDir,
		},
	}))
	t.Cleanup(ts.Close)
	return ts
}

func importCertificateViaAPI(
	t *testing.T,
	baseURL string,
	name string,
	material testCertificateMaterial,
	headers map[string]string,
) (certificateResponse, string) {
	t.Helper()
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		baseURL+"/api/v1/certificates",
		importCertificateRequestJSON(t, name, material),
		nil,
		"",
		headers,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("import status = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("import ETag is empty")
	}
	return decodeCertificateResponse(t, resp.StatusCode, body), etag
}

func openCertificateRawDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	u := url.URL{Scheme: "file", Path: dbPath}
	q := u.Query()
	q.Set("_journal_mode", "wal")
	q.Set("_busy_timeout", "5000")
	q.Set("_foreign_keys", "1")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(t.Context()); err != nil {
		t.Fatalf("ping raw sqlite: %v", err)
	}
	return db
}

func certificatePEMNeedles(pemText string) [][]byte {
	trimmed := strings.TrimSpace(pemText)
	if trimmed == "" {
		return nil
	}
	needles := [][]byte{[]byte(trimmed)}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		needles = append(needles, []byte(line))
	}
	return needles
}

func assertBytesDoNotContain(
	t *testing.T,
	label string,
	data []byte,
	pems ...string,
) {
	t.Helper()
	for _, pemText := range pems {
		for _, needle := range certificatePEMNeedles(pemText) {
			if len(needle) > 0 && bytes.Contains(data, needle) {
				t.Fatalf("%s leaked PEM material: %s", label, data)
			}
		}
	}
}

func assertNoPEMHeaders(t *testing.T, label string, data []byte) {
	t.Helper()
	if bytes.Contains(data, []byte("-----BEGIN")) ||
		bytes.Contains(data, []byte("PRIVATE KEY-----")) {
		t.Fatalf("%s leaked PEM header: %s", label, data)
	}
}

func queryCertificateAuditLogs(
	t *testing.T,
	st *store.Store,
	action string,
) []store.AuditEntry {
	t.Helper()
	page, err := st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: action,
		Limit:  100,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs(%s): %v", action, err)
	}
	return page.AuditLogs
}

func snapshotCertificateDisk(
	t *testing.T,
	cert certificateResponse,
) (certBytes, keyBytes []byte, certInfo, keyInfo fs.FileInfo) {
	t.Helper()
	var err error
	certBytes, err = os.ReadFile(cert.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain: %v", err)
	}
	keyBytes, err = os.ReadFile(cert.KeyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	certInfo, err = os.Stat(cert.CertificatePath)
	if err != nil {
		t.Fatalf("stat fullchain: %v", err)
	}
	keyInfo, err = os.Stat(cert.KeyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	return certBytes, keyBytes, certInfo, keyInfo
}

func assertAPIProblem(
	t *testing.T,
	resp *http.Response,
	body []byte,
	wantStatus int,
) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d, body = %s", resp.StatusCode, wantStatus, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("Content-Type = %q, want application/problem+json", got)
	}
	var problem problemResponse
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem+json %q: %v", body, err)
	}
	if problem.Status != wantStatus {
		t.Fatalf("problem status = %d, want %d", problem.Status, wantStatus)
	}
}

func assertAPIMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}

func escapeJSON(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded[1 : len(encoded)-1])
}

func assertCertificateDiskBytes(
	t *testing.T,
	cert certificateResponse,
	wantCert, wantKey []byte,
) {
	t.Helper()
	certBytes, err := os.ReadFile(cert.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain: %v", err)
	}
	if !bytes.Equal(certBytes, wantCert) {
		t.Fatal("fullchain content changed")
	}
	keyBytes, err := os.ReadFile(cert.KeyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(keyBytes, wantKey) {
		t.Fatal("key content changed")
	}
	assertAPIMode(t, cert.CertificatePath, 0o644)
	assertAPIMode(t, cert.KeyPath, 0o600)
}

func assertCertificateRecordUnchanged(
	t *testing.T,
	env *certificateAPIEnv,
	want store.Certificate,
) {
	t.Helper()
	got, err := env.st.GetCertificate(t.Context(), want.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("certificate record changed: %+v, want %+v", got, want)
	}
}

func assertAuditNoPEM(
	t *testing.T,
	label string,
	entry store.AuditEntry,
	pems ...string,
) {
	t.Helper()
	for _, forbidden := range []string{
		"PRIVATE KEY",
		"BEGIN CERTIFICATE",
		"private_key_pem",
		"certificate_pem",
	} {
		if strings.Contains(string(entry.Detail), forbidden) {
			t.Fatalf("%s detail leaked %q: %s", label, forbidden, entry.Detail)
		}
	}
	assertBytesDoNotContain(t, label, entry.Detail, pems...)
	assertNoPEMHeaders(t, label, entry.Detail)
}
