package api

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

const testCertificateAPIKey = "external-webhook-key-0123456789abcdef"

func certificateAuthOptions(t *testing.T) AuthOptions {
	t.Helper()
	return AuthOptions{
		Enabled:       true,
		AdminUsername: "admin",
		PasswordHash:  testArgonHash(t, "admin-password"),
	}
}

func configureCertificateAPIKey(t *testing.T, env *certificateAPIEnv, key string) {
	t.Helper()
	if _, err := env.st.SetCertificateAPIKey(
		t.Context(),
		auth.HashAPIToken(key),
		env.clock.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		t.Fatalf("SetCertificateAPIKey: %v", err)
	}
}

func externalCertificateCreateJSON(
	t *testing.T,
	name string,
	material testCertificateMaterial,
) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"name":    name,
		"cert":    material.certPEM,
		"privkey": material.keyPEM,
	})
	if err != nil {
		t.Fatalf("marshal external create: %v", err)
	}
	return string(payload)
}

func externalCertificatePatchJSON(t *testing.T, material testCertificateMaterial) string {
	t.Helper()
	payload, err := json.Marshal(map[string]string{
		"cert":    material.certPEM,
		"privkey": material.keyPEM,
	})
	if err != nil {
		t.Fatalf("marshal external patch: %v", err)
	}
	return string(payload)
}

func apiKeyHeader(key string) map[string]string {
	return map[string]string{"X-API-Key": key}
}

func TestCertificateAPIKeyConfigAPI(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, false, certificateAuthOptions(t), "")
	cookie, session := loginAs(t, env.ts.URL, "admin", "admin-password")
	baseURL := env.ts.URL + "/api/v1/certificates/api-key"

	resp, body := doAPIRequest(t, http.MethodGet, baseURL, "", nil, "", nil)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(t, http.MethodGet, baseURL, "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", resp.StatusCode, body)
	}
	var status certificateAPIKeyResponse
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if status.Configured {
		t.Fatalf("initial status = %+v, want unconfigured", status)
	}

	key := "config-api-key-0123456789abcdefghijklmnop"
	payload, _ := json.Marshal(map[string]string{"api_key": key})
	resp, body = doAPIRequest(t, http.MethodPut, baseURL, string(payload), cookie, "", nil)
	assertAPIProblem(t, resp, body, http.StatusForbidden)

	resp, body = doAPIRequest(t, http.MethodPut, baseURL, string(payload), cookie, session.CSRFToken, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), key) || strings.Contains(string(body), auth.HashAPIToken(key)) {
		t.Fatalf("PUT response leaked API key: %s", body)
	}
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if !status.Configured || status.UpdatedAt == "" {
		t.Fatalf("PUT status = %+v", status)
	}
	stored, err := env.st.GetCertificateAPIKey(t.Context())
	if err != nil || stored.KeyHash != auth.HashAPIToken(key) {
		t.Fatalf("stored key = %+v, %v", stored, err)
	}

	resp, body = doAPIRequest(t, http.MethodGet, baseURL, "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK || !json.Valid(body) {
		t.Fatalf("GET configured status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), key) || strings.Contains(string(body), stored.KeyHash) {
		t.Fatalf("GET status leaked API key material: %s", body)
	}

	resp, body = doAPIRequest(t, http.MethodDelete, baseURL, "", cookie, "", nil)
	assertAPIProblem(t, resp, body, http.StatusForbidden)
	resp, body = doAPIRequest(t, http.MethodDelete, baseURL, "", cookie, session.CSRFToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, body = %s", resp.StatusCode, body)
	}
	if _, err := env.st.GetCertificateAPIKey(t.Context()); err == nil {
		t.Fatal("certificate API key still exists after DELETE")
	}

	auditEntries := queryCertificateAuditLogs(t, env.st, "certificate_api_key.update")
	for _, entry := range auditEntries {
		if strings.Contains(string(entry.Detail), key) ||
			strings.Contains(string(entry.Detail), auth.HashAPIToken(key)) {
			t.Fatalf("audit detail leaked API key: %+v", entry)
		}
	}
}

func TestCertificateExternalCreateAPI(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, certificateAuthOptions(t), "")
	configureCertificateAPIKey(t, env, testCertificateAPIKey)
	base := env.clock.Now()
	material := generateTestCertificateChain(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"webhook.example.com",
		[]string{"webhook.example.com", "www.webhook.example.com"},
	)
	url := env.ts.URL + "/api/v1/certificates"

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		url,
		externalCertificateCreateJSON(t, "webhook-cert", material),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("external create status = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeCertificateResponse(t, resp.StatusCode, body)
	if created.Name != "webhook-cert" ||
		created.CommonName != "webhook.example.com" ||
		created.ChainLength != 2 {
		t.Fatalf("created certificate = %+v", created)
	}
	if resp.Header.Get("ETag") == "" ||
		resp.Header.Get("Location") != "/api/v1/certificates/"+created.ID {
		t.Fatalf("headers ETag=%q Location=%q", resp.Header.Get("ETag"), resp.Header.Get("Location"))
	}
	assertBytesDoNotContain(t, "external create response", body, material.certPEM, material.keyPEM)
	if _, err := os.Stat(created.CertificatePath); err != nil {
		t.Fatalf("materialized certificate missing: %v", err)
	}

	wrongKeyMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"wrong-key.example.com",
		[]string{"wrong-key.example.com"},
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		externalCertificateCreateJSON(t, "wrong-key-cert", wrongKeyMaterial),
		nil,
		"",
		apiKeyHeader("wrong-api-key"),
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		externalCertificateCreateJSON(t, "missing-key-cert", wrongKeyMaterial),
		nil,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		externalCertificateCreateJSON(t, "webhook-cert", wrongKeyMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusConflict)

	mixedPayload, _ := json.Marshal(map[string]string{
		"name":            "mixed-fields",
		"cert":            material.certPEM,
		"privkey":         material.keyPEM,
		"certificate_pem": material.certPEM,
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		string(mixedPayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	invalidNamePayload, _ := json.Marshal(map[string]string{
		"name":    "bad name!",
		"cert":    material.certPEM,
		"privkey": material.keyPEM,
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		string(invalidNamePayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	mismatchPayload, _ := json.Marshal(map[string]string{
		"name":    "mismatch-key",
		"cert":    material.certPEM,
		"privkey": wrongKeyMaterial.keyPEM,
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		string(mismatchPayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	records, err := env.st.ListCertificates(t.Context())
	if err != nil {
		t.Fatalf("ListCertificates: %v", err)
	}
	if len(records) != 1 || records[0].ID != created.ID {
		t.Fatalf("certificates after rejected external creates = %+v", records)
	}

	auditEntries := queryCertificateAuditLogs(t, env.st, "certificate.import")
	foundSuccess := false
	for _, entry := range auditEntries {
		if strings.Contains(string(entry.Detail), testCertificateAPIKey) ||
			strings.Contains(string(entry.Detail), auth.HashAPIToken(testCertificateAPIKey)) {
			t.Fatalf("import audit detail leaked API key: %+v", entry)
		}
		if entry.Actor == "api-key" && entry.Result == store.AuditResultSuccess {
			foundSuccess = true
			if entry.AfterHash != created.CertSHA256 {
				t.Fatalf("api-key import audit = %+v", entry)
			}
			assertAuditNoPEM(t, "external import audit", entry, material.certPEM, material.keyPEM)
		}
	}
	if !foundSuccess {
		t.Fatalf("no successful api-key import audit entry: %+v", auditEntries)
	}

	cookie, session := loginAs(t, env.ts.URL, "admin", "admin-password")
	legacyMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"legacy.example.com",
		[]string{"legacy.example.com"},
	)
	legacyBody := importCertificateRequestJSON(t, "legacy-session-cert", legacyMaterial)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		legacyBody,
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("legacy session import status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		importCertificateRequestJSON(t, "legacy-no-csrf", legacyMaterial),
		cookie,
		"",
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusForbidden)
}

func TestCertificateExternalCreateRequiresAPIKeyWhenAuthDisabled(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	configureCertificateAPIKey(t, env, testCertificateAPIKey)
	base := env.clock.Now()
	material := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"no-auth.example.com",
		[]string{"no-auth.example.com"},
	)
	url := env.ts.URL + "/api/v1/certificates"
	bodyText := externalCertificateCreateJSON(t, "no-auth-cert", material)

	resp, body := doAPIRequest(t, http.MethodPost, url, bodyText, nil, "", nil)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		bodyText,
		nil,
		"",
		map[string]string{"X-API-Key": "wrong-key"},
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		url,
		bodyText,
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("external create status = %d, body = %s", resp.StatusCode, body)
	}
}
