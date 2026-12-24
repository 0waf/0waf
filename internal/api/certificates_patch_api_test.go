package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificatePatchViaAPIKey(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, certificateAuthOptions(t), "")
	configureCertificateAPIKey(t, env, testCertificateAPIKey)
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
		"new.example.com",
		[]string{"new.example.com", "www.new.example.com"},
	)
	createURL := env.ts.URL + "/api/v1/certificates"

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		createURL,
		externalCertificateCreateJSON(t, "patch-cert", oldMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", resp.StatusCode, body)
	}
	oldCert := decodeCertificateResponse(t, resp.StatusCode, body)
	oldETag := resp.Header.Get("ETag")
	oldRecord, err := env.st.GetCertificate(t.Context(), oldCert.ID)
	if err != nil {
		t.Fatalf("GetCertificate old: %v", err)
	}
	oldCertBytes, oldKeyBytes, _, _ := snapshotCertificateDisk(t, oldCert)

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
	itemURL := env.ts.URL + "/api/v1/certificates/" + oldCert.ID
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, newMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH status = %d, body = %s", resp.StatusCode, body)
	}
	newETag := resp.Header.Get("ETag")
	if newETag == "" || newETag == oldETag {
		t.Fatalf("PATCH ETag = %q, old = %q", newETag, oldETag)
	}
	assertBytesDoNotContain(t, "PATCH response", body, oldMaterial.certPEM, oldMaterial.keyPEM, newMaterial.certPEM, newMaterial.keyPEM)
	patched := decodeCertificateResponse(t, resp.StatusCode, body)
	if patched.ID != oldCert.ID || patched.Name != "patch-cert" || patched.CreatedAt != oldCert.CreatedAt {
		t.Fatalf("patched identity = %+v", patched)
	}
	if patched.UpdatedAt == oldCert.UpdatedAt {
		t.Fatalf("updated_at did not change: %q", patched.UpdatedAt)
	}
	if patched.CommonName != "new.example.com" ||
		patched.ChainLength != 2 ||
		patched.CertSHA256 != validated.CertSHA256 ||
		patched.FingerprintSHA256 != validated.FingerprintSHA256 {
		t.Fatalf("patched metadata = %+v", patched)
	}

	diskCert, err := os.ReadFile(patched.CertificatePath)
	if err != nil {
		t.Fatalf("read patched fullchain: %v", err)
	}
	diskKey, err := os.ReadFile(patched.KeyPath)
	if err != nil {
		t.Fatalf("read patched key: %v", err)
	}
	if !bytes.Equal(diskCert, validated.CertificatePEM) || bytes.Equal(diskCert, oldCertBytes) {
		t.Fatal("materialized fullchain was not replaced")
	}
	if !bytes.Equal(diskKey, validated.PrivateKeyPEM) || bytes.Equal(diskKey, oldKeyBytes) {
		t.Fatal("materialized private key was not replaced")
	}
	stored, err := env.st.GetCertificate(t.Context(), oldCert.ID)
	if err != nil {
		t.Fatalf("GetCertificate patched: %v", err)
	}
	if stored.CertSHA256 != validated.CertSHA256 ||
		bytes.Equal(stored.PrivateKeyCiphertext, oldRecord.PrivateKeyCiphertext) {
		t.Fatalf("stored certificate was not replaced: %+v", stored)
	}
	_, _, certInfoBefore, keyInfoBefore := snapshotCertificateDisk(t, patched)

	// Reposting the exact active certificate and key from a retrying webhook
	// is idempotent success: no DB mutation, no materialization rewrite, and
	// no deployer apply.
	env.clock.Advance(time.Minute)
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, newMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent PATCH status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("ETag"); got != newETag {
		t.Fatalf("idempotent PATCH ETag = %q, want %q", got, newETag)
	}
	assertBytesDoNotContain(
		t,
		"idempotent PATCH response",
		body,
		newMaterial.certPEM,
		newMaterial.keyPEM,
	)
	idempotent := decodeCertificateResponse(t, resp.StatusCode, body)
	if idempotent.ID != patched.ID ||
		idempotent.Name != patched.Name ||
		idempotent.CertSHA256 != patched.CertSHA256 ||
		idempotent.FingerprintSHA256 != patched.FingerprintSHA256 ||
		idempotent.NotAfter != patched.NotAfter ||
		idempotent.UpdatedAt != patched.UpdatedAt {
		t.Fatalf("idempotent PATCH response changed certificate: %+v", idempotent)
	}
	assertCertificateRecordUnchanged(t, env, stored)
	assertCertificateDiskBytes(t, patched, diskCert, diskKey)
	_, _, certInfoAfter, keyInfoAfter := snapshotCertificateDisk(t, patched)
	if !certInfoAfter.ModTime().Equal(certInfoBefore.ModTime()) ||
		!keyInfoAfter.ModTime().Equal(keyInfoBefore.ModTime()) {
		t.Fatal("idempotent PATCH rewrote materialized certificate files")
	}
	if env.deployer.requestCount() != 0 {
		t.Fatalf(
			"idempotent PATCH triggered deployer: %d",
			env.deployer.requestCount(),
		)
	}

	idempotentAudits := queryCertificateAuditLogs(t, env.st, "certificate.update")
	foundIdempotent := false
	for _, entry := range idempotentAudits {
		if entry.Actor == "api-key" &&
			entry.Result == store.AuditResultSuccess &&
			entry.BeforeHash == stored.CertSHA256 &&
			entry.AfterHash == stored.CertSHA256 {
			if !strings.Contains(string(entry.Detail), `"unchanged":true`) {
				t.Fatalf("idempotent PATCH audit missing unchanged flag: %s", entry.Detail)
			}
			assertAuditNoPEM(
				t,
				"idempotent PATCH audit",
				entry,
				oldMaterial.certPEM,
				oldMaterial.keyPEM,
				newMaterial.certPEM,
				newMaterial.keyPEM,
			)
			foundIdempotent = true
		}
	}
	if !foundIdempotent {
		t.Fatalf("missing idempotent PATCH success audit: %+v", idempotentAudits)
	}

	wrongNamePayload, err := json.Marshal(map[string]string{
		"name":    "wrong-name",
		"cert":    newMaterial.certPEM,
		"privkey": newMaterial.keyPEM,
	})
	if err != nil {
		t.Fatalf("marshal wrong-name patch: %v", err)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		string(wrongNamePayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)
	assertCertificateRecordUnchanged(t, env, stored)
	assertCertificateDiskBytes(t, patched, diskCert, diskKey)

	entries := queryCertificateAuditLogs(t, env.st, "certificate.update")
	foundSuccess := false
	for _, entry := range entries {
		detail := string(entry.Detail)
		if strings.Contains(detail, testCertificateAPIKey) ||
			strings.Contains(detail, auth.HashAPIToken(testCertificateAPIKey)) {
			t.Fatalf("PATCH audit leaked API key: %+v", entry)
		}
		if entry.Actor == "api-key" &&
			entry.Result == store.AuditResultSuccess &&
			entry.BeforeHash == oldRecord.CertSHA256 &&
			entry.AfterHash == patched.CertSHA256 {
			foundSuccess = true
			assertAuditNoPEM(
				t,
				"PATCH audit",
				entry,
				oldMaterial.certPEM,
				oldMaterial.keyPEM,
				newMaterial.certPEM,
				newMaterial.keyPEM,
			)
		}
	}
	if !foundSuccess {
		t.Fatalf("missing successful PATCH audit: %+v", entries)
	}

	equalMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		newMaterial.cert.NotAfter,
		"equal.example.com",
		[]string{"equal.example.com"},
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, equalMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	earlierMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		newMaterial.cert.NotAfter.Add(-time.Hour),
		"earlier.example.com",
		[]string{"earlier.example.com"},
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, earlierMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)
	assertCertificateRecordUnchanged(t, env, stored)
	assertCertificateDiskBytes(t, patched, diskCert, diskKey)
	if env.deployer.requestCount() != 0 {
		t.Fatalf("unbound certificate expiry failures triggered deployer: %d", env.deployer.requestCount())
	}
}

func TestCertificatePatchAuthAndValidationErrors(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, certificateAuthOptions(t), "")
	configureCertificateAPIKey(t, env, testCertificateAPIKey)
	base := env.clock.Now()
	oldMaterial := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"old.example.com",
		[]string{"old.example.com"},
	)
	laterMaterial := generateTestCertificateChain(
		t,
		base.Add(-time.Minute),
		base.Add(72*time.Hour),
		"later.example.com",
		[]string{"later.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		externalCertificateCreateJSON(t, "auth-patch-cert", oldMaterial),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeCertificateResponse(t, resp.StatusCode, body)
	before, err := env.st.GetCertificate(t.Context(), created.ID)
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	itemURL := env.ts.URL + "/api/v1/certificates/" + created.ID
	patchBody := externalCertificatePatchJSON(t, laterMaterial)

	resp, body = doAPIRequest(t, http.MethodPatch, itemURL, patchBody, nil, "", nil)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		patchBody,
		nil,
		"",
		apiKeyHeader("wrong-key"),
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	cookie, session := loginAs(t, env.ts.URL, "admin", "admin-password")
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		patchBody,
		cookie,
		session.CSRFToken,
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusUnauthorized)

	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		env.ts.URL+"/api/v1/certificates/cert_missing",
		patchBody,
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusNotFound)

	unknownField, _ := json.Marshal(map[string]string{
		"cert":    laterMaterial.certPEM,
		"privkey": laterMaterial.keyPEM,
		"extra":   "field",
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		string(unknownField),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	mismatchPayload, _ := json.Marshal(map[string]string{
		"cert":    oldMaterial.certPEM,
		"privkey": laterMaterial.keyPEM,
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		string(mismatchPayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	nameMismatchPayload, _ := json.Marshal(map[string]string{
		"name":    "different-name",
		"cert":    laterMaterial.certPEM,
		"privkey": laterMaterial.keyPEM,
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		string(nameMismatchPayload),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	assertAPIProblem(t, resp, body, http.StatusBadRequest)

	req, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPatch,
		itemURL,
		bytes.NewBufferString(patchBody),
	)
	if err != nil {
		t.Fatalf("new patch request: %v", err)
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-API-Key", testCertificateAPIKey)
	rawResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PATCH wrong content type: %v", err)
	}
	defer rawResp.Body.Close()
	rawBody, err := io.ReadAll(rawResp.Body)
	if err != nil {
		t.Fatalf("read wrong content type response: %v", err)
	}
	assertAPIProblem(t, rawResp, rawBody, http.StatusUnsupportedMediaType)

	resp, body = doAPIRequest(
		t,
		http.MethodPut,
		itemURL,
		"{}",
		cookie,
		session.CSRFToken,
		nil,
	)
	assertAPIProblem(t, resp, body, http.StatusMethodNotAllowed)
	if got := resp.Header.Get("Allow"); got != "GET, PATCH, DELETE" {
		t.Fatalf("PUT Allow = %q, want GET, PATCH, DELETE", got)
	}

	assertCertificateRecordUnchanged(t, env, before)
}
