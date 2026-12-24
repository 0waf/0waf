package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

func openHardeningStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func hardeningAPI(
	t *testing.T,
	st *store.Store,
	options Options,
	logs *bytes.Buffer,
) *API {
	t.Helper()
	if options.Now == nil {
		options.Now = func() time.Time {
			return time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		}
	}
	var logger *slog.Logger
	if logs != nil {
		logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	} else {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return NewAPIWithOptions(st, logger, options)
}

func TestSecurityHeadersAndHSTS(t *testing.T) {
	t.Parallel()

	st := openHardeningStore(t)
	api := hardeningAPI(t, st, Options{}, nil)

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("%s = %q, want %q", header, got, want)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, directive) {
			t.Fatalf("CSP %q missing %q", csp, directive)
		}
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP response set HSTS %q", got)
	}

	// Error responses keep the same defensive headers.
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/missing", nil))
	if rec.Code != http.StatusNotFound ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("404 headers = status %d headers %v", rec.Code, rec.Header())
	}

	// Direct TLS enables HSTS.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("HTTPS response is missing Strict-Transport-Security")
	}

	// A trusted TLS-terminating proxy also enables HSTS.
	proxyAPI := hardeningAPI(t, st, Options{
		TrustedProxies: []string{"10.0.0.0/8"},
	}, nil)
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "10.1.2.3:4321"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	proxyAPI.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("trusted-proxy HTTPS response is missing Strict-Transport-Security")
	}
}

func TestTransportRequiresHTTPSForExternallyExposedControl(t *testing.T) {
	t.Parallel()

	st := openHardeningStore(t)
	logs := &bytes.Buffer{}
	api := hardeningAPI(t, st, Options{
		RequireSecureTransport: true,
		TrustedProxies:         []string{"10.0.0.0/8"},
	}, logs)

	cases := []struct {
		name       string
		remote     string
		headers    map[string]string
		wantStatus int
		wantHSTS   bool
	}{
		{
			name:       "untrusted plaintext remote",
			remote:     "203.0.113.10:4321",
			wantStatus: http.StatusUpgradeRequired,
		},
		{
			name:   "untrusted spoofed forwarded proto",
			remote: "203.0.113.10:4321",
			headers: map[string]string{
				"X-Forwarded-Proto": "https",
			},
			wantStatus: http.StatusUpgradeRequired,
		},
		{
			name:   "trusted proxy without HTTPS",
			remote: "10.0.0.5:4321",
			headers: map[string]string{
				"X-Forwarded-Proto": "http",
			},
			wantStatus: http.StatusUpgradeRequired,
		},
		{
			name:   "trusted proxy HTTPS",
			remote: "10.0.0.5:4321",
			headers: map[string]string{
				"X-Forwarded-Proto": "https",
			},
			wantStatus: http.StatusOK,
			wantHSTS:   true,
		},
		{
			name:       "loopback local recovery",
			remote:     "127.0.0.1:4321",
			wantStatus: http.StatusOK,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			req.RemoteAddr = tc.remote
			for key, value := range tc.headers {
				req.Header.Set(key, value)
			}
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusUpgradeRequired {
				if rec.Header().Get("X-Frame-Options") != "DENY" ||
					rec.Header().Get("Content-Security-Policy") == "" {
					t.Fatalf("transport rejection missing security headers: %v", rec.Header())
				}
			}
			if got := rec.Header().Get("Strict-Transport-Security") != ""; got != tc.wantHSTS {
				t.Fatalf("HSTS presence = %v, want %v", got, tc.wantHSTS)
			}
		})
	}

	// The allow-insecure escape hatch disables the runtime requirement: with
	// RequireSecureTransport=false a remote plaintext request is accepted.
	insecureAPI := hardeningAPI(t, st, Options{
		RequireSecureTransport: false,
		TrustedProxies:         []string{"10.0.0.0/8"},
	}, logs)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "203.0.113.10:4321"
	rec := httptest.NewRecorder()
	insecureAPI.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("allow-insecure plaintext remote status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func performLoginRequest(
	api *API,
	remoteAddr, forwardedFor, body string,
) *httptest.ResponseRecorder {
	req := httptest.NewRequest(
		http.MethodPost,
		"/api/v1/auth/login",
		strings.NewReader(body),
	)
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	return rec
}

func TestTrustedProxyClientIPIsolationAndLocalRecovery(t *testing.T) {
	t.Parallel()

	st := openHardeningStore(t)
	clock := &authTestClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	api := hardeningAPI(t, st, Options{
		Now: clock.Now,
		Auth: AuthOptions{
			Enabled:           true,
			AdminUsername:     "admin",
			PasswordHash:      testArgonHash(t, "proxy-login-pass"),
			SessionTTL:        time.Hour,
			MaxFailedAttempts: 2,
			LockoutDuration:   5 * time.Minute,
		},
		TrustedProxies: []string{"10.0.0.0/8"},
	}, nil)

	good := `{"username":"admin","password":"proxy-login-pass"}`
	bad := `{"username":"admin","password":"wrong"}`

	// Trusted proxy: the real client is 198.51.100.77 (skipping the trusted
	// proxy hop 10.1.1.1). Two failures lock that client, not the proxy.
	for i := 0; i < 2; i++ {
		rec := performLoginRequest(api, "10.0.0.5:4321", "198.51.100.77, 10.1.1.1", bad)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("trusted client failure %d status = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := performLoginRequest(api, "10.0.0.5:4321", "198.51.100.77, 10.1.1.1", good)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked real client status = %d, want 429", rec.Code)
	}

	// Another client behind the same proxy is isolated.
	rec = performLoginRequest(api, "10.0.0.5:4321", "198.51.100.78", good)
	if rec.Code != http.StatusOK {
		t.Fatalf("second real client status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Direct loopback access uses its own bucket and remains a recovery path.
	rec = performLoginRequest(api, "127.0.0.1:4321", "", good)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback recovery status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Untrusted peer spoofed XFF must be ignored; lock key follows RemoteAddr.
	for i := 0; i < 2; i++ {
		rec = performLoginRequest(api, "203.0.113.50:4321", "198.51.100.78", bad)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("untrusted failure %d status = %d", i+1, rec.Code)
		}
	}
	rec = performLoginRequest(api, "203.0.113.50:4321", "198.51.100.78", good)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer lock status = %d, want 429", rec.Code)
	}
	rec = performLoginRequest(api, "203.0.113.51:4321", "198.51.100.1", good)
	if rec.Code != http.StatusOK {
		t.Fatalf("different untrusted peer status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	page, err := st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "auth.login",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	var sawLockedRealIP, sawTrustedSuccess, sawLoopbackSuccess bool
	for _, entry := range page.AuditLogs {
		switch {
		case entry.Result == store.AuditResultFailure &&
			entry.ErrorCode == "locked_out" &&
			entry.ClientIP == "198.51.100.77":
			sawLockedRealIP = true
		case entry.Result == store.AuditResultSuccess &&
			entry.ClientIP == "198.51.100.78":
			sawTrustedSuccess = true
		case entry.Result == store.AuditResultSuccess &&
			entry.ClientIP == "127.0.0.1":
			sawLoopbackSuccess = true
		}
	}
	if !sawLockedRealIP || !sawTrustedSuccess || !sawLoopbackSuccess {
		t.Fatalf(
			"audit client IP coverage locked=%v trusted=%v loopback=%v entries=%+v",
			sawLockedRealIP,
			sawTrustedSuccess,
			sawLoopbackSuccess,
			page.AuditLogs,
		)
	}
}

func TestAuditNoiseIsCoalescedWhileAdminAuditStaysComplete(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "audit-noise-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 1,
		LockoutDuration:   5 * time.Minute,
	}, base)

	for i := 0; i < 20; i++ {
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/login",
			`{`,
			nil,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid login %d status = %d, body=%s", i, resp.StatusCode, body)
		}
	}
	for i := 0; i < 20; i++ {
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/logout",
			"",
			nil,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("no-session logout %d status = %d, body=%s", i, resp.StatusCode, body)
		}
	}
	for i := 0; i < 20; i++ {
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/login",
			`{"username":"admin","password":"wrong"}`,
			nil,
			"",
			nil,
		)
		want := http.StatusTooManyRequests
		if i == 0 {
			want = http.StatusUnauthorized
		}
		if resp.StatusCode != want {
			t.Fatalf("bad login %d status = %d, want %d, body=%s", i, resp.StatusCode, want, body)
		}
	}

	countAudits := func(action, result, errorCode, actor string) int {
		page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
			Action: action,
			Limit:  200,
		})
		if err != nil {
			t.Fatalf("QueryAuditLogs(%s): %v", action, err)
		}
		count := 0
		for _, entry := range page.AuditLogs {
			if (result == "" || entry.Result == result) &&
				(errorCode == "" || entry.ErrorCode == errorCode) &&
				(actor == "" || entry.Actor == actor) {
				count++
			}
		}
		return count
	}

	if got := countAudits("auth.login", store.AuditResultFailure, "invalid_request", ""); got != 1 {
		t.Fatalf("invalid_request audit rows = %d, want 1", got)
	}
	if got := countAudits("auth.login", store.AuditResultFailure, "invalid_credentials", ""); got != 1 {
		t.Fatalf("invalid_credentials audit rows = %d, want 1", got)
	}
	if got := countAudits("auth.login", store.AuditResultFailure, "locked_out", ""); got != 1 {
		t.Fatalf("locked_out audit rows = %d, want 1", got)
	}
	if got := countAudits("auth.logout", store.AuditResultSuccess, "", anonymousActor); got != 1 {
		t.Fatalf("no-session logout audit rows = %d, want 1", got)
	}

	// After the global coalescing interval a new sampled row records how many
	// attempts were suppressed since the previous row.
	env.clock.Advance(16 * time.Minute)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("post-window invalid login status = %d, body=%s", resp.StatusCode, body)
	}
	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "auth.login",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs invalid_request: %v", err)
	}
	var sampled map[string]any
	for _, entry := range page.AuditLogs {
		if entry.ErrorCode == "invalid_request" {
			if err := json.Unmarshal(entry.Detail, &sampled); err != nil {
				t.Fatalf("decode audit detail: %v", err)
			}
			break
		}
	}
	if suppressed, _ := sampled["suppressed_since_last"].(float64); suppressed < 19 {
		t.Fatalf("sampled audit suppressed_since_last = %v, want >= 19 (detail=%v)", suppressed, sampled)
	}

	// Successful admin authentications and authenticated logouts are never
	// rate-limited or dropped.
	for i := 0; i < 3; i++ {
		cookie, session := loginAs(t, env.ts.URL, "admin", "audit-noise-pass")
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/logout",
			"",
			cookie,
			session.CSRFToken,
			nil,
		)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("authenticated logout %d status = %d, body=%s", i, resp.StatusCode, body)
		}
	}
	if got := countAudits("auth.login", store.AuditResultSuccess, "", "admin"); got != 3 {
		t.Fatalf("successful login audit rows = %d, want 3", got)
	}
	if got := countAudits("auth.logout", store.AuditResultSuccess, "", "admin"); got != 3 {
		t.Fatalf("authenticated logout audit rows = %d, want 3", got)
	}
}

func TestAuditRetentionMaintenancePrunesAndAlerts(t *testing.T) {
	t.Parallel()

	st := openHardeningStore(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		ts := now.Add(-48 * time.Hour)
		resource := fmt.Sprintf("old_%d", i)
		if i >= 2 {
			ts = now.Add(-time.Duration(5-i) * time.Hour)
			resource = fmt.Sprintf("recent_%d", i)
		}
		if _, err := st.RecordAudit(t.Context(), store.AuditEntry{
			TS:           ts.Format(time.RFC3339Nano),
			Actor:        "admin",
			Action:       "site.create",
			ResourceType: "site",
			ResourceID:   resource,
			Result:       store.AuditResultSuccess,
			Detail:       json.RawMessage(`{}`),
		}); err != nil {
			t.Fatalf("RecordAudit(%d): %v", i, err)
		}
	}

	logs := &bytes.Buffer{}
	api := hardeningAPI(t, st, Options{
		Now: func() time.Time { return now },
		Audit: AuditOptions{
			RetentionDays: 1,
			MaxRows:       2,
		},
	}, logs)
	result, err := api.MaintainAuditLogs(t.Context())
	if err != nil {
		t.Fatalf("MaintainAuditLogs: %v", err)
	}
	if result.DeletedExpired != 2 || result.DeletedOverflow != 1 || result.Remaining != 2 {
		t.Fatalf("maintenance result = %+v", result)
	}
	if !strings.Contains(logs.String(), "audit log retention pruned rows") {
		t.Fatalf("retention warning was not logged: %s", logs.String())
	}
	count, err := st.AuditRowCount(t.Context())
	if err != nil || count != 2 {
		t.Fatalf("AuditRowCount = %d, %v", count, err)
	}
}

func TestCertificateAPIKeyStrengthValidation(t *testing.T) {
	t.Parallel()

	env := newCertificateAPIEnv(t, false, certificateAuthOptions(t), "")
	cookie, session := loginAs(t, env.ts.URL, "admin", "admin-password")
	baseURL := env.ts.URL + "/api/v1/certificates/api-key"

	invalidKeys := []string{
		"",
		"short-key",
		strings.Repeat("a", 31),
		strings.Repeat("a", 32),
		"abcdefgh12345678 ABCDEFGH12345678",
		"abcdefgh12345678\tABCDEFGH12345678",
		"abcdefgh12345678\x01ABCDEFGH12345678",
		strings.Repeat("密", 16),
		strings.Repeat("aB3", 100),
	}
	for _, key := range invalidKeys {
		payload, _ := json.Marshal(map[string]string{"api_key": key})
		resp, body := doAPIRequest(
			t,
			http.MethodPut,
			baseURL,
			string(payload),
			cookie,
			session.CSRFToken,
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("weak key %q status = %d, want 400; body=%s", key, resp.StatusCode, body)
		}
		if _, err := env.st.GetCertificateAPIKey(t.Context()); err == nil {
			t.Fatalf("weak key %q was persisted", key)
		}
	}

	validKey := "waf_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	payload, _ := json.Marshal(map[string]string{"api_key": validKey})
	resp, body := doAPIRequest(
		t,
		http.MethodPut,
		baseURL,
		string(payload),
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid key status = %d, body=%s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), validKey) {
		t.Fatal("valid key response echoed the plaintext key")
	}
	record, err := env.st.GetCertificateAPIKey(t.Context())
	if err != nil || record.KeyHash != auth.HashAPIToken(validKey) {
		t.Fatalf("stored key hash = %+v, %v", record, err)
	}
}

func TestCertificateAPIKeyFailureLockoutIsolationAndAlert(t *testing.T) {
	t.Parallel()

	st := openHardeningStore(t)
	validKey := "waf_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if _, err := st.SetCertificateAPIKey(
		t.Context(),
		auth.HashAPIToken(validKey),
		"2026-12-20T10:00:00Z",
	); err != nil {
		t.Fatalf("SetCertificateAPIKey: %v", err)
	}
	clock := &authTestClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	logs := &bytes.Buffer{}
	api := hardeningAPI(t, st, Options{
		Now:            clock.Now,
		TrustedProxies: []string{"10.0.0.0/8"},
	}, logs)

	request := func(remoteAddr, xff, apiKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(
			http.MethodPost,
			"/api/v1/certificates",
			strings.NewReader(`{}`),
		)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if apiKey != "" {
			req.Header.Set(certificateAPIKeyHeader, apiKey)
		}
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec
	}

	wrongKey := "waf_ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	for i := 0; i < 4; i++ {
		rec := request("10.0.0.5:4321", "198.51.100.10", wrongKey)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong key attempt %d status = %d, want 401", i+1, rec.Code)
		}
	}
	rec := request("10.0.0.5:4321", "198.51.100.10", wrongKey)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("threshold attempt status=%d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	rec = request("10.0.0.5:4321", "198.51.100.10", validKey)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked client with valid key status = %d, want 429", rec.Code)
	}

	// A second real client behind the same proxy is not affected.
	rec = request("10.0.0.5:4321", "198.51.100.11", wrongKey)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("isolated client wrong key status = %d, want 401", rec.Code)
	}
	rec = request("10.0.0.5:4321", "198.51.100.11", validKey)
	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusTooManyRequests {
		t.Fatalf("isolated client valid key was rejected with %d", rec.Code)
	}

	// Untrusted spoofed XFF is ignored: this is a distinct client key.
	rec = request("203.0.113.9:4321", "198.51.100.10", wrongKey)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("untrusted spoofed client status = %d, want 401", rec.Code)
	}
	if !strings.Contains(logs.String(), "certificate API key verification locked out") {
		t.Fatalf("lockout alert was not logged: %s", logs.String())
	}
	for _, secret := range []string{wrongKey, validKey} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("lockout log leaked API key %q", secret)
		}
	}

	clock.Advance(5*time.Minute + time.Second)
	rec = request("10.0.0.5:4321", "198.51.100.10", validKey)
	if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusTooManyRequests {
		t.Fatalf("client remained locked after expiry: %d", rec.Code)
	}
}

func TestRuleFeedQuerySecretRedactedInAPIErrorsStatusAuditAndLogs(t *testing.T) {
	t.Parallel()

	env := newAPIRuleFeedEnv(t, nil)
	secret := "API_QUERY_SECRET_0123456789"
	urlWithSecret := env.feed.server.URL + "/feed?token=" + secret + "&channel=latest"
	payload, _ := json.Marshal(map[string]string{"url": urlWithSecret})
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		string(payload),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rule feed URL = %d, body=%s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), secret) {
		t.Fatalf("PUT response leaked query secret: %s", body)
	}

	// Closing the feed server forces a *url.Error containing the configured
	// URL; the API and stored status must sanitize it.
	env.feed.server.Close()
	code, checkBody := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusBadGateway {
		t.Fatalf("check status = %d, body=%s", code, checkBody)
	}
	if strings.Contains(string(checkBody), secret) ||
		!strings.Contains(string(checkBody), "[REDACTED]") {
		t.Fatalf("check error was not redacted: %s", checkBody)
	}

	resp, statusBody := doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/rule-feed",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rule feed = %d, body=%s", resp.StatusCode, statusBody)
	}
	if strings.Contains(string(statusBody), secret) {
		t.Fatalf("status/error response leaked query secret: %s", statusBody)
	}
	status := decodeJSON[rulefeedStatusForTest](t, statusBody)
	if strings.Contains(status.LastError, secret) ||
		!strings.Contains(status.LastError, "[REDACTED]") ||
		strings.Contains(status.URL, secret) ||
		strings.Contains(status.URLOverride, secret) {
		t.Fatalf("status contains query secret or missing redaction: %+v", status)
	}

	auditPage := queryAuditLogsAPI(t, env.ts.URL, "action=rule_feed.check&limit=20")
	auditJSON, _ := json.Marshal(auditPage)
	if strings.Contains(string(auditJSON), secret) {
		t.Fatalf("audit log leaked query secret: %s", auditJSON)
	}
	if strings.Contains(env.logs.String(), secret) {
		t.Fatalf("server logs leaked query secret: %s", env.logs.String())
	}
}

// rulefeedStatusForTest mirrors the fields asserted in the rule-feed API
// response without exporting implementation details from internal/rulefeed.
type rulefeedStatusForTest struct {
	URL         string `json:"url"`
	URLOverride string `json:"url_override"`
	LastError   string `json:"last_error"`
}
