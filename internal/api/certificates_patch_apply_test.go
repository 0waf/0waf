package api

import (
	"bytes"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificatePatchBoundSiteAppliesImmediatelyAndRevertsOnFailure(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	configureCertificateAPIKey(t, env, testCertificateAPIKey)
	base := env.clock.Now()
	first := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"first.example.com",
		[]string{"first.example.com"},
	)
	second := generateTestCertificateMaterial(
		t,
		base.Add(-time.Minute),
		base.Add(48*time.Hour),
		"second.example.com",
		[]string{"second.example.com"},
	)
	third := generateTestCertificateMaterial(
		t,
		base.Add(-time.Minute),
		base.Add(72*time.Hour),
		"third.example.com",
		[]string{"third.example.com"},
	)

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		externalCertificateCreateJSON(t, "bound-patch", first),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create certificate = %d, body = %s", resp.StatusCode, body)
	}
	cert := decodeCertificateResponse(t, resp.StatusCode, body)

	listenerPayload := mustMarshalJSON(t, createListenerRequest{
		BindAddress: "127.0.0.1",
		Port:        18443,
		Protocol:    "https",
	})
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		string(listenerPayload),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create listener = %d, body = %s", resp.StatusCode, body)
	}
	listener := decodeJSON[store.Listener](t, body)

	sitePayload := certificateSiteRequestJSON(
		t,
		"patch-bound-site",
		"first.example.com",
		listener.ID,
		cert.ID,
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		sitePayload,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create bound site = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("setup deployer requests = %d, want 2", env.deployer.requestCount())
	}
	itemURL := env.ts.URL + "/api/v1/certificates/" + cert.ID

	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, second),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH bound certificate = %d, body = %s", resp.StatusCode, body)
	}
	patchedETag := resp.Header.Get("ETag")
	patched := decodeCertificateResponse(t, resp.StatusCode, body)
	if patched.CommonName != "second.example.com" {
		t.Fatalf("patched cert = %+v", patched)
	}
	if env.deployer.requestCount() != 3 {
		t.Fatalf("PATCH deployer requests = %d, want 3", env.deployer.requestCount())
	}
	lastReq := env.deployer.lastRequest()
	if len(lastReq.Certificates) != 1 ||
		lastReq.Certificates[0].CertificateID != cert.ID ||
		lastReq.Certificates[0].CertificateSHA256 != "sha256:"+patched.CertSHA256 {
		t.Fatalf("PATCH apply request certificates = %+v", lastReq.Certificates)
	}
	patchedCertBytes, err := os.ReadFile(patched.CertificatePath)
	if err != nil {
		t.Fatalf("read patched fullchain: %v", err)
	}
	patchedKeyBytes, err := os.ReadFile(patched.KeyPath)
	if err != nil {
		t.Fatalf("read patched key: %v", err)
	}
	patchedRecord, err := env.st.GetCertificate(t.Context(), cert.ID)
	if err != nil {
		t.Fatalf("GetCertificate patched: %v", err)
	}

	// Reposting the active certificate from a webhook retry must not trigger
	// another deployer apply or rewrite storage/files.
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, second),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent bound PATCH = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("ETag"); got != patchedETag {
		t.Fatalf("idempotent bound PATCH ETag = %q, want %q", got, patchedETag)
	}
	if env.deployer.requestCount() != 3 {
		t.Fatalf(
			"idempotent bound PATCH deployer requests = %d, want 3",
			env.deployer.requestCount(),
		)
	}
	assertCertificateRecordUnchanged(t, env, patchedRecord)
	assertCertificateDiskBytes(t, patched, patchedCertBytes, patchedKeyBytes)

	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  deployer.ErrorCodeReloadFailed,
			Detail:     "reload failed",
			RolledBack: true,
		}, nil
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		itemURL,
		externalCertificatePatchJSON(t, third),
		nil,
		"",
		apiKeyHeader(testCertificateAPIKey),
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed PATCH = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		itemURL,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET after failed PATCH = %d, body = %s", resp.StatusCode, body)
	}
	afterFailure := decodeCertificateResponse(t, resp.StatusCode, body)
	if afterFailure.CommonName != "second.example.com" ||
		afterFailure.CertSHA256 != patched.CertSHA256 {
		t.Fatalf("certificate changed after failed PATCH: %+v", afterFailure)
	}
	afterCertBytes, err := os.ReadFile(afterFailure.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain after failed PATCH: %v", err)
	}
	afterKeyBytes, err := os.ReadFile(afterFailure.KeyPath)
	if err != nil {
		t.Fatalf("read key after failed PATCH: %v", err)
	}
	if !bytes.Equal(afterCertBytes, patchedCertBytes) || !bytes.Equal(afterKeyBytes, patchedKeyBytes) {
		t.Fatal("materialized files changed after failed PATCH")
	}
}
