package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

func TestAuditLogsForManagementWritesAndQueryAPI(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_audit", 18080)

	// Listener write is audited with request metadata.
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		`{"bind_address":"127.0.0.1","port":18082,"protocol":"http"}`,
		map[string]string{"X-Request-ID": "req_listener_create"},
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST listener = %d, body = %s", resp.StatusCode, body)
	}
	listener := decodeJSON[store.Listener](t, body)

	// Site create success and conflict failure are both audited.
	configJSON := testSiteConfigJSON("listener_audit", "audit.example", "origin")
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "audit.example", configJSON),
		map[string]string{"X-Request-ID": "req_site_create"},
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	site := decodeJSON[siteResponse](t, body)
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "audit.example", configJSON),
		map[string]string{"X-Request-ID": "req_site_conflict"},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate POST site = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs?limit=50", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs = %d, body = %s", resp.StatusCode, body)
	}
	page := decodeJSON[store.AuditPage](t, body)
	if len(page.AuditLogs) < 3 {
		t.Fatalf("audit logs = %+v", page.AuditLogs)
	}
	if page.Total != int64(len(page.AuditLogs)) {
		t.Fatalf("audit total = %d, want %d", page.Total, len(page.AuditLogs))
	}
	var (
		sawListener bool
		sawSiteOK   bool
		sawSiteFail bool
	)
	for _, entry := range page.AuditLogs {
		switch {
		case entry.Action == "listener.create" && entry.ResourceID == listener.ID:
			sawListener = true
			if entry.RequestID != "req_listener_create" ||
				entry.AfterHash == "" ||
				!strings.Contains(string(entry.Detail), `"http_method":"POST"`) {
				t.Fatalf("listener audit entry = %+v", entry)
			}
		case entry.Action == "site.create" && entry.Result == store.AuditResultSuccess &&
			entry.ResourceID == site.ID:
			sawSiteOK = true
			if entry.RequestID != "req_site_create" || entry.AfterHash == "" {
				t.Fatalf("site create audit entry = %+v", entry)
			}
		case entry.Action == "site.create" && entry.Result == store.AuditResultFailure &&
			entry.ErrorCode == "conflict":
			sawSiteFail = true
			if entry.RequestID != "req_site_conflict" {
				t.Fatalf("site conflict audit entry = %+v", entry)
			}
		}
	}
	if !sawListener || !sawSiteOK || !sawSiteFail {
		t.Fatalf("audit coverage listener=%v siteOK=%v siteFail=%v page=%+v",
			sawListener, sawSiteOK, sawSiteFail, page.AuditLogs)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs?action=site.create&limit=10",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered audit logs = %d, body = %s", resp.StatusCode, body)
	}
	filtered := decodeJSON[store.AuditPage](t, body)
	if filtered.Total != int64(len(filtered.AuditLogs)) || filtered.Total < 2 {
		t.Fatalf("filtered audit total = %d, rows = %d", filtered.Total, len(filtered.AuditLogs))
	}
	for _, entry := range filtered.AuditLogs {
		if entry.Action != "site.create" {
			t.Fatalf("filtered audit entry = %+v", entry)
		}
	}
}

func TestAuditLogsRequireAuthWhenEnabled(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "audit-auth-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 5,
		LockoutDuration:   5 * time.Minute,
	}, base)

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs", "", nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated audit logs status = %d, body = %s", resp.StatusCode, body)
	}

	cookie, _ := loginAs(t, env.ts.URL, "admin", "audit-auth-pass")
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs", "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated audit logs status = %d, body = %s", resp.StatusCode, body)
	}
	var page store.AuditPage
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode audit page: %v", err)
	}
	var sawLogin bool
	for _, entry := range page.AuditLogs {
		if entry.Action == "auth.login" && entry.Result == store.AuditResultSuccess &&
			entry.Actor == "admin" {
			sawLogin = true
		}
	}
	if !sawLogin {
		t.Fatalf("login event missing from audit logs: %+v", page.AuditLogs)
	}
}
