package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/store"
)

type authTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *authTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *authTestClock) Advance(delta time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(delta)
	c.mu.Unlock()
}

type authTestEnv struct {
	ts    *httptest.Server
	st    *store.Store
	clock *authTestClock
}

func testArgonHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := auth.HashPassword(password, auth.Params{
		Memory:     1024,
		Time:       1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	})
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	return hash
}

func newAuthTestEnv(t *testing.T, authOptions AuthOptions, now time.Time) *authTestEnv {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	clock := &authTestClock{now: now}
	base := t.TempDir()
	fake := &fakeDeployer{}
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Now:  clock.Now,
		Auth: authOptions,
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                fake,
		},
	}))
	t.Cleanup(ts.Close)
	return &authTestEnv{ts: ts, st: st, clock: clock}
}

func doAPIRequest(
	t *testing.T,
	method string,
	url string,
	body string,
	cookie *http.Cookie,
	csrf string,
	headers map[string]string,
) (*http.Response, []byte) {
	t.Helper()
	return doRequest(t, method, url, body, cookie, csrf, headers)
}

func findSessionCookie(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	for _, cookie := range resp.Cookies() {
		if cookie.Name == sessionCookieName {
			return cookie
		}
	}
	t.Fatalf("response has no %s cookie; Set-Cookie=%v", sessionCookieName, resp.Header.Values("Set-Cookie"))
	return nil
}

func decodeProblem(t *testing.T, body []byte) problemResponse {
	t.Helper()
	var problem problemResponse
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("decode problem+json %q: %v", body, err)
	}
	return problem
}

func loginAs(
	t *testing.T,
	baseURL string,
	username string,
	password string,
) (*http.Cookie, sessionResponse) {
	t.Helper()
	payload, err := json.Marshal(loginRequest{Username: username, Password: password})
	if err != nil {
		t.Fatalf("marshal login: %v", err)
	}
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		baseURL+"/api/v1/auth/login",
		string(payload),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", resp.StatusCode, body)
	}
	var session sessionResponse
	if err := json.Unmarshal(body, &session); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	return findSessionCookie(t, resp), session
}

func TestAuthDisabledByDefaultAPIContract(t *testing.T) {
	t.Parallel()

	env := newAuthTestEnv(t, AuthOptions{}, time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC))

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/session", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session status = %d, body = %s", resp.StatusCode, body)
	}
	var session sessionResponse
	if err := json.Unmarshal(body, &session); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if session.AuthEnabled || session.Authenticated || session.Actor != "" ||
		session.ExpiresAt != "" || session.CSRFToken != "" {
		t.Fatalf("session with auth disabled = %+v", session)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/csrf", "", nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("csrf status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("csrf Content-Type = %q", got)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"anything"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled login status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("disabled login Content-Type = %q", got)
	}
	if problem := decodeProblem(t, body); !strings.Contains(problem.Detail, "认证已禁用") {
		t.Fatalf("disabled login problem = %+v", problem)
	}

	resp, body = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/auth/logout", "", nil, "", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d, body = %s", resp.StatusCode, body)
	}
	setCookie := resp.Header.Get("Set-Cookie")
	if !strings.Contains(setCookie, sessionCookieName+"=") || !strings.Contains(setCookie, "Max-Age=0") {
		t.Fatalf("logout Set-Cookie = %q", setCookie)
	}
	resp, _ = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/auth/logout", "", nil, "", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("second logout status = %d", resp.StatusCode)
	}

	// Auth disabled keeps existing unauthenticated read/write behavior.
	seedTestListener(t, env.st, "listener_local", 18080)
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET sites status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "local-site", testSiteConfigJSON("listener_local", "local.example", "origin")),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST sites without auth/CSRF status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/status", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("system status = %d, body = %s", resp.StatusCode, body)
	}
	var status systemStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	if status.Status != "ok" || status.Auth.Enabled || !status.Auth.Available ||
		status.Auth.Status != "disabled" || !status.Audit.Available {
		t.Fatalf("system status = %+v", status)
	}

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Limit: 200})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	var sawDisabledLogin, sawLocalLogout bool
	for _, entry := range page.AuditLogs {
		if entry.Action == "auth.login" && entry.Result == store.AuditResultFailure &&
			entry.Actor == "local" && entry.ErrorCode == "authentication_disabled" {
			sawDisabledLogin = true
		}
		if entry.Action == "auth.logout" && entry.Result == store.AuditResultSuccess &&
			entry.Actor == "local" {
			sawLocalLogout = true
		}
	}
	if !sawDisabledLogin || !sawLocalLogout {
		t.Fatalf("auth-disabled audit entries missing: %+v", page.AuditLogs)
	}
}

func newEnabledAuthTestEnv(t *testing.T) (*authTestEnv, time.Time) {
	t.Helper()
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "s3cret-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 3,
		LockoutDuration:   5 * time.Minute,
	}, base)
	return env, base
}

func requireStatus(
	t *testing.T,
	resp *http.Response,
	body []byte,
	want int,
	label string,
) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("%s status = %d, want %d, body = %s", label, resp.StatusCode, want, body)
	}
}

func TestAuthUnauthenticatedContract(t *testing.T) {
	t.Parallel()

	env, _ := newEnabledAuthTestEnv(t)

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", nil, "", nil)
	requireStatus(t, resp, body, http.StatusUnauthorized, "unauthenticated sites")
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("401 Content-Type = %q", got)
	}

	resp, _ = doAPIRequest(t, http.MethodGet, env.ts.URL+"/healthz", "", nil, "", nil)
	requireStatus(t, resp, nil, http.StatusOK, "healthz")

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/session", "", nil, "", nil)
	requireStatus(t, resp, body, http.StatusOK, "unauthenticated session")
	var unauthSession sessionResponse
	if err := json.Unmarshal(body, &unauthSession); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if !unauthSession.AuthEnabled || unauthSession.Authenticated ||
		unauthSession.Actor != "" || unauthSession.CSRFToken != "" {
		t.Fatalf("unauthenticated session response = %+v", unauthSession)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/csrf", "", nil, "", nil)
	requireStatus(t, resp, body, http.StatusUnauthorized, "unauthenticated csrf")

	// Wrong username and wrong password return the same generic 401.
	for _, credentials := range []string{
		`{"username":"nobody","password":"s3cret-pass"}`,
		`{"username":"admin","password":"wrong-password"}`,
	} {
		resp, body = doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/login",
			credentials,
			nil,
			"",
			nil,
		)
		requireStatus(t, resp, body, http.StatusUnauthorized, "failed login")
		if problem := decodeProblem(t, body); problem.Detail != "用户名或密码错误" {
			t.Fatalf("failed login problem = %+v", problem)
		}
		if len(resp.Cookies()) != 0 {
			t.Fatalf("failed login set cookies: %v", resp.Cookies())
		}
	}
}

func TestAuthLoginSessionContract(t *testing.T) {
	t.Parallel()

	env, base := newEnabledAuthTestEnv(t)

	cookie, session := loginAs(t, env.ts.URL, "admin", "s3cret-pass")
	if !session.AuthEnabled || !session.Authenticated || session.Actor != "admin" ||
		session.CSRFToken == "" ||
		session.ExpiresAt != base.Add(time.Hour).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("login session response = %+v", session)
	}
	if cookie.HttpOnly != true || cookie.Secure || cookie.SameSite != http.SameSiteLaxMode ||
		cookie.Path != "/" || cookie.MaxAge != 3600 || cookie.Value == "" {
		t.Fatalf("session cookie = %+v", cookie)
	}
	if cookie.Value == session.CSRFToken {
		t.Fatal("session cookie token equals CSRF token")
	}

	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/auth/session",
		"",
		cookie,
		"",
		nil,
	)
	requireStatus(t, resp, body, http.StatusOK, "authenticated session")
	var authenticated sessionResponse
	if err := json.Unmarshal(body, &authenticated); err != nil {
		t.Fatalf("decode authenticated session: %v", err)
	}
	if !authenticated.Authenticated || authenticated.Actor != "admin" ||
		authenticated.CSRFToken != session.CSRFToken {
		t.Fatalf("authenticated session = %+v", authenticated)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/auth/csrf",
		"",
		cookie,
		"",
		nil,
	)
	requireStatus(t, resp, body, http.StatusOK, "authenticated csrf")
	var csrf csrfResponse
	if err := json.Unmarshal(body, &csrf); err != nil {
		t.Fatalf("decode csrf: %v", err)
	}
	if csrf.CSRFToken != session.CSRFToken {
		t.Fatalf("csrf token mismatch: %q != %q", csrf.CSRFToken, session.CSRFToken)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	requireStatus(t, resp, body, http.StatusOK, "authenticated GET sites")
}

func TestAuthCSRFAndLogout(t *testing.T) {
	t.Parallel()

	env, _ := newEnabledAuthTestEnv(t)
	cookie, session := loginAs(t, env.ts.URL, "admin", "s3cret-pass")

	// State-changing requests require the matching CSRF token.
	seedTestListener(t, env.st, "listener_csrf", 18080)
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "no-csrf", testSiteConfigJSON("listener_csrf", "no-csrf.example", "origin")),
		cookie,
		"",
		nil,
	)
	requireStatus(t, resp, body, http.StatusForbidden, "POST without CSRF")
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("403 Content-Type = %q", got)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "wrong-csrf", testSiteConfigJSON("listener_csrf", "wrong-csrf.example", "origin")),
		cookie,
		"wrong-token",
		nil,
	)
	requireStatus(t, resp, body, http.StatusForbidden, "POST with wrong CSRF")

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "with-csrf", testSiteConfigJSON("listener_csrf", "with-csrf.example", "origin")),
		cookie,
		session.CSRFToken,
		map[string]string{"X-Request-ID": "req_csrf_ok", "User-Agent": "auth-test-agent"},
	)
	requireStatus(t, resp, body, http.StatusCreated, "POST with CSRF")
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "with-csrf", testSiteConfigJSON("listener_csrf", "with-csrf.example", "origin")),
		cookie,
		session.CSRFToken,
		nil,
	)
	requireStatus(t, resp, body, http.StatusConflict, "duplicate POST with CSRF")

	// Logout requires CSRF while a session is active.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/logout",
		"",
		cookie,
		"",
		nil,
	)
	requireStatus(t, resp, body, http.StatusForbidden, "logout without CSRF")
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	requireStatus(t, resp, body, http.StatusOK, "session after failed logout")

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/logout",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	requireStatus(t, resp, body, http.StatusNoContent, "logout")
	cleared := findSessionCookie(t, resp)
	if cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout did not clear session cookie: %+v", cleared)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	requireStatus(t, resp, body, http.StatusUnauthorized, "revoked cookie")
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/session", "", cookie, "", nil)
	requireStatus(t, resp, body, http.StatusOK, "session after logout")
	var afterLogout sessionResponse
	if err := json.Unmarshal(body, &afterLogout); err != nil {
		t.Fatalf("decode session after logout: %v", err)
	}
	if afterLogout.Authenticated || afterLogout.CSRFToken != "" {
		t.Fatalf("session after logout = %+v", afterLogout)
	}

	// Logout is idempotent without a session.
	resp, body = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/auth/logout", "", nil, "", nil)
	requireStatus(t, resp, body, http.StatusNoContent, "idempotent logout")
}

func TestAuthAuditCoverageAndRedaction(t *testing.T) {
	t.Parallel()

	env, _ := newEnabledAuthTestEnv(t)
	seedTestListener(t, env.st, "listener_csrf", 18080)

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"wrong-password"}`,
		nil,
		"",
		nil,
	)
	requireStatus(t, resp, body, http.StatusUnauthorized, "failed login")

	cookie, session := loginAs(t, env.ts.URL, "admin", "s3cret-pass")
	siteBody := siteCreateBody(
		t,
		"with-csrf",
		testSiteConfigJSON("listener_csrf", "with-csrf.example", "origin"),
	)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteBody,
		cookie,
		session.CSRFToken,
		map[string]string{"X-Request-ID": "req_csrf_ok", "User-Agent": "auth-test-agent"},
	)
	requireStatus(t, resp, body, http.StatusCreated, "POST with CSRF")
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteBody,
		cookie,
		session.CSRFToken,
		nil,
	)
	requireStatus(t, resp, body, http.StatusConflict, "duplicate POST with CSRF")
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/logout",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	requireStatus(t, resp, body, http.StatusNoContent, "logout")

	// Audit coverage and secret redaction.
	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Limit: 200})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	encoded, err := json.Marshal(page)
	if err != nil {
		t.Fatalf("marshal audit page: %v", err)
	}
	for _, secret := range []string{"s3cret-pass", cookie.Value, session.CSRFToken, "wrong-password"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("audit logs leaked secret %q", secret)
		}
	}

	var sawLoginSuccess, sawLoginFailure, sawLogoutSuccess, sawManageSuccess, sawManageFailure bool
	for _, entry := range page.AuditLogs {
		switch {
		case entry.Action == "auth.login" && entry.Result == store.AuditResultSuccess && entry.Actor == "admin":
			sawLoginSuccess = true
		case entry.Action == "auth.login" && entry.Result == store.AuditResultFailure && entry.Actor == "anonymous":
			sawLoginFailure = true
		case entry.Action == "auth.logout" && entry.Result == store.AuditResultSuccess && entry.Actor == "admin":
			sawLogoutSuccess = true
		case entry.Action == "site.create" && entry.Result == store.AuditResultSuccess && entry.Actor == "admin":
			sawManageSuccess = true
			if entry.RequestID != "req_csrf_ok" || entry.UserAgent != "auth-test-agent" ||
				entry.AfterHash == "" || entry.ClientIP == "" {
				t.Fatalf("management audit metadata incomplete: %+v", entry)
			}
		case entry.Action == "site.create" && entry.Result == store.AuditResultFailure && entry.Actor == "admin":
			sawManageFailure = true
		}
	}
	if !sawLoginSuccess || !sawLoginFailure || !sawLogoutSuccess || !sawManageSuccess || !sawManageFailure {
		t.Fatalf("missing expected audit entries: %+v", page.AuditLogs)
	}
}

func TestAuthCookieAttributes(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "cookie-pass"),
		SessionTTL:        10 * time.Minute,
		CookieSecure:      true,
		MaxFailedAttempts: 5,
		LockoutDuration:   5 * time.Minute,
	}, base)

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"cookie-pass"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", resp.StatusCode, body)
	}
	rawSetCookie := resp.Header.Get("Set-Cookie")
	for _, attribute := range []string{"HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=600"} {
		if !strings.Contains(rawSetCookie, attribute) {
			t.Fatalf("Set-Cookie %q missing %s", rawSetCookie, attribute)
		}
	}
	cookie := findSessionCookie(t, resp)
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode ||
		cookie.Path != "/" || cookie.MaxAge != 600 ||
		!cookie.Expires.Equal(base.Add(10*time.Minute)) {
		t.Fatalf("parsed session cookie = %+v", cookie)
	}

	var session sessionResponse
	if err := json.Unmarshal(body, &session); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	resp, _ = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/logout",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d", resp.StatusCode)
	}
	clearHeader := resp.Header.Get("Set-Cookie")
	for _, attribute := range []string{"HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=0"} {
		if !strings.Contains(clearHeader, attribute) {
			t.Fatalf("logout Set-Cookie %q missing %s", clearHeader, attribute)
		}
	}
}

func TestAuthSessionExpiryAndRevocation(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "expiry-pass"),
		SessionTTL:        10 * time.Minute,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   5 * time.Minute,
	}, base)

	cookie, _ := loginAs(t, env.ts.URL, "admin", "expiry-pass")
	resp, _ := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh session status = %d", resp.StatusCode)
	}

	env.clock.Advance(9 * time.Minute)
	resp, _ = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session before expiry status = %d", resp.StatusCode)
	}

	env.clock.Advance(time.Minute)
	resp, _ = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", cookie, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d, want 401", resp.StatusCode)
	}
	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/auth/session", "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expired session endpoint status = %d", resp.StatusCode)
	}
	var session sessionResponse
	if err := json.Unmarshal(body, &session); err != nil {
		t.Fatalf("decode expired session: %v", err)
	}
	if !session.AuthEnabled || session.Authenticated {
		t.Fatalf("expired session response = %+v", session)
	}

	secondCookie, _ := loginAs(t, env.ts.URL, "admin", "expiry-pass")
	if secondCookie.Value == cookie.Value {
		t.Fatal("re-login reused an expired session token")
	}
	revoked, err := env.st.RevokeAdminSession(
		t.Context(),
		auth.HashSessionToken(secondCookie.Value),
		env.clock.Now(),
	)
	if err != nil || !revoked {
		t.Fatalf("RevokeAdminSession = %v, %v", revoked, err)
	}
	resp, _ = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites", "", secondCookie, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session status = %d, want 401", resp.StatusCode)
	}
}

func TestAuthLoginLockoutAndReset(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "lockout-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 3,
		LockoutDuration:   2 * time.Minute,
	}, base)

	for attempt := 1; attempt <= 3; attempt++ {
		resp, body := doAPIRequest(
			t,
			http.MethodPost,
			env.ts.URL+"/api/v1/auth/login",
			`{"username":"admin","password":"wrong"}`,
			nil,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, body = %s", attempt, resp.StatusCode, body)
		}
	}

	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"lockout-pass"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked login status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("429 Content-Type = %q", got)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("429 response is missing Retry-After")
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("locked login set cookies: %v", resp.Cookies())
	}

	env.clock.Advance(time.Minute)
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"lockout-pass"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("still-locked login status = %d, body = %s", resp.StatusCode, body)
	}

	env.clock.Advance(time.Minute)
	cookie, session := loginAs(t, env.ts.URL, "admin", "lockout-pass")
	if !session.Authenticated || cookie.Value == "" {
		t.Fatalf("login after lockout expiry = %+v", session)
	}

	// A successful login clears prior failure state for this client.
	resp, _ = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"wrong-again"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("failure after reset status = %d, want 401", resp.StatusCode)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/auth/login",
		`{"username":"admin","password":"lockout-pass"}`,
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login after single failure status = %d, body = %s", resp.StatusCode, body)
	}

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "auth.login",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	var sawLocked bool
	for _, entry := range page.AuditLogs {
		if entry.Result == store.AuditResultFailure && entry.ErrorCode == "locked_out" {
			sawLocked = true
		}
	}
	if !sawLocked {
		t.Fatalf("locked-out login was not audited: %+v", page.AuditLogs)
	}
}

func TestAuthCSRFRequiredForAllWrites(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "csrf-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   5 * time.Minute,
	}, base)

	cookie, session := loginAs(t, env.ts.URL, "admin", "csrf-pass")

	seedTestListener(t, env.st, "listener_csrf_all", 18079)
	siteBody := siteCreateBody(t, "csrf-site", testSiteConfigJSON("listener_csrf_all", "csrf.example", "origin"))
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteBody,
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create site status = %d, body = %s", resp.StatusCode, body)
	}
	var site store.Site
	if err := json.Unmarshal(body, &site); err != nil {
		t.Fatalf("decode site: %v", err)
	}

	listenerBody := `{"bind_address":"127.0.0.1","port":18080,"protocol":"http"}`
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		listenerBody,
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST listener without CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		listenerBody,
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST listener with CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	var listener store.Listener
	if err := json.Unmarshal(body, &listener); err != nil {
		t.Fatalf("decode listener: %v", err)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPatch,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		`{"http2":true}`,
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PATCH listener without CSRF status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		testSiteConfigJSON("listener_csrf_all", "csrf.example", "origin"),
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT policy without CSRF status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("DELETE listener without CSRF status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doAPIRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE listener with CSRF status = %d, body = %s", resp.StatusCode, body)
	}
}

func TestAuthSystemStatus(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	hash := testArgonHash(t, "status-pass")
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      hash,
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   5 * time.Minute,
	}, base)

	cookie, session := loginAs(t, env.ts.URL, "admin", "status-pass")
	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/system/status",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("system status = %d, body = %s", resp.StatusCode, body)
	}
	var status systemStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	if status.Status != "ok" || !status.Auth.Enabled || !status.Auth.Available ||
		status.Auth.Status != "enabled" || !status.Audit.Available ||
		status.Audit.Status != "ok" {
		t.Fatalf("system status = %+v", status)
	}
	bodyText := string(body)
	for _, secret := range []string{hash, "status-pass", cookie.Value, session.CSRFToken} {
		if strings.Contains(bodyText, secret) {
			t.Fatalf("system status leaked secret %q", secret)
		}
	}
}
