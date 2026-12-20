package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificateAPIValidationAndBodyLimits(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"valid.example.com",
		[]string{"valid.example.com"},
	)
	other := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"other.example.com",
		[]string{"other.example.com"},
	)

	encryptedKeyPEM := "-----BEGIN RSA PRIVATE KEY-----\n" +
		"Proc-Type: 4,ENCRYPTED\n" +
		"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n" +
		"AAAA\n" +
		"-----END RSA PRIVATE KEY-----\n"

	tests := []struct {
		name        string
		body        string
		contentType string
		wantStatus  int
	}{
		{
			name:        "unknown field",
			body:        `{"name":"x","certificate_pem":"","private_key_pem":"","extra":true}`,
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "wrong content type",
			body:        importCertificateRequestJSON(t, "x", material),
			contentType: "text/plain",
			wantStatus:  http.StatusUnsupportedMediaType,
		},
		{
			name:        "invalid name",
			body:        importCertificateRequestJSON(t, "bad name!", material),
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "missing certificate",
			body:        `{"name":"missing","certificate_pem":"","private_key_pem":"x"}`,
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "malformed certificate",
			body:        `{"name":"badcert","certificate_pem":"not a pem","private_key_pem":"` + escapeJSON(material.keyPEM) + `"}`,
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "mismatched private key",
			body:        importCertificateRequestJSON(t, "mismatch", testCertificateMaterial{certPEM: material.certPEM, keyPEM: other.keyPEM, cert: material.cert}),
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "encrypted private key",
			body:        importCertificateRequestJSON(t, "encrypted", testCertificateMaterial{certPEM: material.certPEM, keyPEM: encryptedKeyPEM, cert: material.cert}),
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "oversized PEM",
			body:        importCertificateRequestJSON(t, "oversized", testCertificateMaterial{certPEM: strings.Repeat("A", 64<<10), keyPEM: material.keyPEM, cert: material.cert}),
			contentType: "application/json",
			wantStatus:  http.StatusBadRequest,
		},
		{
			name:        "oversized body",
			body:        `{"name":"big","certificate_pem":"` + strings.Repeat("A", 1<<20) + `","private_key_pem":""}`,
			contentType: "application/json",
			wantStatus:  http.StatusRequestEntityTooLarge,
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				env.ts.URL+"/api/v1/certificates",
				strings.NewReader(test.body),
			)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("Content-Type", test.contentType)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			defer resp.Body.Close()
			var body bytes.Buffer
			if _, err := body.ReadFrom(resp.Body); err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != test.wantStatus {
				t.Fatalf("status = %d, want %d, body = %s", resp.StatusCode, test.wantStatus, body.String())
			}
			if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
				t.Fatalf("Content-Type = %q, want problem+json", got)
			}
			if strings.Contains(body.String(), "PRIVATE KEY-----") {
				t.Fatalf("error response leaked private key: %s", body.String())
			}
		})
	}

	// None of the rejected imports should have materialized files or stored
	// records.
	entries, err := os.ReadDir(env.root)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("ReadDir root: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected imports created materialization dirs: %v", entries)
	}
	records, err := env.st.ListCertificates(t.Context())
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("rejected imports stored records: %+v", records)
	}

	// Unsupported methods.
	resp, body := doAPIRequest(t, http.MethodPut, env.ts.URL+"/api/v1/certificates", "{}", nil, "", nil)
	assertAPIProblem(t, resp, body, http.StatusMethodNotAllowed)
	if got := resp.Header.Get("Allow"); got != "GET, POST" {
		t.Fatalf("Allow = %q", got)
	}
}

func TestCertificateAPIAuditRedaction(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"audit.example.com",
		[]string{"audit.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "audit-cert", material),
		nil,
		"",
		map[string]string{"X-Request-ID": "req_certificate_import"},
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("import status = %d, body = %s", resp.StatusCode, body)
	}
	cert := decodeCertificateResponse(t, resp.StatusCode, body)

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Action: "certificate.import"})
	if err != nil {
		t.Fatalf("QueryAuditLogs import: %v", err)
	}
	if len(page.AuditLogs) != 1 {
		t.Fatalf("import audit logs = %+v", page.AuditLogs)
	}
	importEntry := page.AuditLogs[0]
	if importEntry.ResourceType != "certificate" ||
		importEntry.ResourceID != cert.ID ||
		importEntry.Result != store.AuditResultSuccess ||
		importEntry.BeforeHash != "" ||
		importEntry.AfterHash != cert.CertSHA256 ||
		importEntry.RequestID != "req_certificate_import" {
		t.Fatalf("import audit entry = %+v", importEntry)
	}
	detailText := string(importEntry.Detail)
	for _, forbidden := range []string{
		"PRIVATE KEY",
		"BEGIN CERTIFICATE",
		material.keyPEM,
		material.certPEM,
		"private_key_pem",
		"certificate_pem",
	} {
		if strings.Contains(detailText, forbidden) {
			t.Fatalf("import audit detail leaked %q: %s", forbidden, detailText)
		}
	}
	var detail map[string]any
	if err := json.Unmarshal(importEntry.Detail, &detail); err != nil {
		t.Fatalf("decode import audit detail: %v", err)
	}
	if detail["name"] != "audit-cert" ||
		detail["common_name"] != "audit.example.com" ||
		detail["cert_sha256"] != cert.CertSHA256 ||
		detail["status"] != certificate.CertificateStatusValid {
		t.Fatalf("import audit detail = %+v", detail)
	}

	// Failed duplicate import is audited without PEM material.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "audit-cert", material),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate status = %d, body = %s", resp.StatusCode, body)
	}
	failedPage, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Action: "certificate.import"})
	if err != nil {
		t.Fatalf("QueryAuditLogs failed import: %v", err)
	}
	if len(failedPage.AuditLogs) != 2 {
		t.Fatalf("expected 2 import audit logs, got %+v", failedPage.AuditLogs)
	}
	failure := failedPage.AuditLogs[0]
	if failure.Result != store.AuditResultFailure || failure.ErrorCode != "conflict" {
		t.Fatalf("failed import audit = %+v", failure)
	}
	if strings.Contains(string(failure.Detail), "PRIVATE KEY") ||
		strings.Contains(string(failure.Detail), "BEGIN CERTIFICATE") {
		t.Fatalf("failed import audit leaked PEM: %s", failure.Detail)
	}

	// Successful delete audit records the before hash and no after hash.
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s", resp.StatusCode, body)
	}
	deletePage, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Action: "certificate.delete"})
	if err != nil {
		t.Fatalf("QueryAuditLogs delete: %v", err)
	}
	if len(deletePage.AuditLogs) != 1 {
		t.Fatalf("delete audit logs = %+v", deletePage.AuditLogs)
	}
	deleteEntry := deletePage.AuditLogs[0]
	if deleteEntry.ResourceType != "certificate" ||
		deleteEntry.ResourceID != cert.ID ||
		deleteEntry.BeforeHash != cert.CertSHA256 ||
		deleteEntry.AfterHash != "" {
		t.Fatalf("delete audit entry = %+v", deleteEntry)
	}
	if strings.Contains(string(deleteEntry.Detail), "PRIVATE KEY") ||
		strings.Contains(string(deleteEntry.Detail), "BEGIN CERTIFICATE") {
		t.Fatalf("delete audit detail leaked PEM: %s", deleteEntry.Detail)
	}
}

func TestCertificateAPIAuthAndCSRF(t *testing.T) {
	t.Parallel()

	authOptions := AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "cert-admin-password"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   time.Minute,
	}
	env := newCertificateAPIEnv(t, true, authOptions, "")
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"auth.example.com",
		[]string{"auth.example.com"},
	)
	payload := importCertificateRequestJSON(t, "auth-cert", material)

	// No session -> 401.
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		payload,
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	cookie, session := loginAs(t, env.ts.URL, "admin", "cert-admin-password")

	// Authenticated write without CSRF -> 403.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		payload,
		cookie,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusForbidden)

	// Authenticated write with CSRF -> 201.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		payload,
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("authenticated import status = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	cert := decodeCertificateResponse(t, resp.StatusCode, body)

	// Authenticated read works.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET status = %d, body = %s", resp.StatusCode, body)
	}

	// Authenticated delete without CSRF -> 403; with CSRF -> 204.
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		cookie,
		"",
		map[string]string{"If-Match": etag},
	)
	assertAPIProblem(t, resp, body, http.StatusForbidden)
	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		cookie,
		session.CSRFToken,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("authenticated delete status = %d, body = %s", resp.StatusCode, body)
	}
}
