package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

func TestCertificateRotateBoundSiteAppliesImmediatelyAndRevertsOnFailure(t *testing.T) {
	t.Parallel()
	env := newCertificateAPIEnv(t, true, AuthOptions{}, "")
	base := env.clock.Now()
	first := generateTestCertificateMaterial(
		t,
		base.Add(-time.Hour),
		base.Add(24*time.Hour),
		"first.example.com",
		[]string{"first.example.com"},
	)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates",
		importCertificateRequestJSON(t, "bound", first),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("import certificate = %d, body = %s", resp.StatusCode, body)
	}
	certETag := resp.Header.Get("ETag")
	cert := decodeCertificateResponse(t, resp.StatusCode, body)

	listenerBody, err := json.Marshal(createListenerRequest{
		BindAddress: "127.0.0.1",
		Port:        18443,
		Protocol:    "https",
	})
	if err != nil {
		t.Fatalf("marshal listener: %v", err)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		string(listenerBody),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create listener = %d, body = %s", resp.StatusCode, body)
	}
	listener := decodeJSON[store.Listener](t, body)
	if env.deployer.requestCount() != 1 {
		t.Fatalf("listener create deployer requests = %d, want 1", env.deployer.requestCount())
	}
	siteBody := certificateSiteRequestJSON(
		t,
		"rotate-site",
		"first.example.com",
		listener.ID,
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
		t.Fatalf("create bound site = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("site create deployer requests = %d, want 2", env.deployer.requestCount())
	}

	// Rotate the site-bound certificate: it is installed and reloaded immediately.
	second := generateTestCertificateMaterial(
		t,
		base.Add(-time.Minute),
		base.Add(48*time.Hour),
		"second.example.com",
		[]string{"second.example.com"},
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+cert.ID+"/rotate",
		rotateCertificateRequestJSON(t, second),
		nil,
		"",
		map[string]string{"If-Match": certETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotate bound certificate = %d, body = %s", resp.StatusCode, body)
	}
	rotated := decodeCertificateResponse(t, resp.StatusCode, body)
	if rotated.CommonName != "second.example.com" {
		t.Fatalf("rotated cert = %+v", rotated)
	}
	if env.deployer.requestCount() != 3 {
		t.Fatalf("rotate deployer requests = %d, want 3", env.deployer.requestCount())
	}
	req := env.deployer.lastRequest()
	if len(req.Certificates) != 1 ||
		req.Certificates[0].CertificateID != cert.ID ||
		req.Certificates[0].CertificateSHA256 == cert.CertSHA256 {
		t.Fatalf("rotate apply request certificates = %+v", req.Certificates)
	}
	rotatedETag := resp.Header.Get("ETag")
	rotatedFiles, err := os.ReadFile(rotated.CertificatePath)
	if err != nil {
		t.Fatalf("read rotated fullchain: %v", err)
	}

	// Rotate failure after deployer rejection must restore DB record and files.
	third := generateTestCertificateMaterial(
		t,
		base.Add(-time.Minute),
		base.Add(72*time.Hour),
		"third.example.com",
		[]string{"third.example.com"},
	)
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
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+cert.ID+"/rotate",
		rotateCertificateRequestJSON(t, third),
		nil,
		"",
		map[string]string{"If-Match": rotatedETag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed rotate = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/certificates/"+cert.ID,
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET certificate after failed rotate = %d", resp.StatusCode)
	}
	afterFailure := decodeCertificateResponse(t, resp.StatusCode, body)
	if afterFailure.CommonName != "second.example.com" ||
		afterFailure.CertSHA256 != rotated.CertSHA256 {
		t.Fatalf("certificate changed after failed rotate: %+v", afterFailure)
	}
	filesAfterFailure, err := os.ReadFile(afterFailure.CertificatePath)
	if err != nil {
		t.Fatalf("read fullchain after failed rotate: %v", err)
	}
	if !bytes.Equal(filesAfterFailure, rotatedFiles) {
		t.Fatal("materialized files changed after failed rotate")
	}

	// Rematerialize repairs missing files and applies immediately because the
	// certificate is bound to an active site.
	env.deployer.response = nil
	if err := os.RemoveAll(filepath.Dir(afterFailure.CertificatePath)); err != nil {
		t.Fatalf("remove materialized files: %v", err)
	}
	beforeRemat := env.deployer.requestCount()
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/certificates/"+cert.ID+"/rematerialize",
		"",
		nil,
		"",
		map[string]string{"If-Match": rotatedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rematerialize bound certificate = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != beforeRemat+1 {
		t.Fatalf("rematerialize deployer requests = %d, want %d",
			env.deployer.requestCount(), beforeRemat+1)
	}
	if _, err := os.Stat(afterFailure.CertificatePath); err != nil {
		t.Fatalf("rematerialize did not restore fullchain: %v", err)
	}
}
