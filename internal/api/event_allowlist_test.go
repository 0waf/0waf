package api

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/policy"
)

func TestEventAllowlistAppliesImmediately(t *testing.T) {
	t.Parallel()
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
	})
	seedTestListener(t, env.st, "listener_events", 18080)
	site, _ := createSiteAPI(t, env, "allowlist.example", "listener_events", "allowlist.example")
	event := apiTestEvent(
		"evt_alw_01", site.ID, env.clock.Now(), "block", "sqli.union", "attack",
	)
	event.TrustedClientIP = "203.0.113.9"
	event.Method = "POST"
	event.Path = "/api/login"
	seedAPIEventStoreAt(t, eventsDB, event)

	path := env.ts.URL + "/api/v1/sites/" + site.ID + "/events/evt_alw_01/allowlist"
	resp, body := doJSONRequest(t, http.MethodPost, path, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST allowlist = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	if updated.ActiveRevision != 2 {
		t.Fatalf("active revision = %d, want 2", updated.ActiveRevision)
	}
	if !updated.Policy.Allowlist.Enabled || len(updated.Policy.Allowlist.Rules) != 1 {
		t.Fatalf("allowlist = %+v", updated.Policy.Allowlist)
	}
	rule := updated.Policy.Allowlist.Rules[0]
	if rule.ID != "alw_evt_evt_alw_01" ||
		rule.CIDR != "203.0.113.9" ||
		rule.Path.Type != policy.PathExact ||
		rule.Path.Value != "/api/login" ||
		len(rule.Methods) != 1 || rule.Methods[0] != "POST" ||
		rule.BypassMask != policy.MaxBypassMask ||
		!rule.Enabled ||
		rule.ExpiresAt == nil {
		t.Fatalf("allowlist rule = %+v", rule)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer requests = %d, want 2", env.deployer.requestCount())
	}
	latest, err := env.st.LatestApplyRecord(t.Context())
	if err != nil {
		t.Fatalf("LatestApplyRecord: %v", err)
	}
	if latest.TriggerKind != store.TriggerKindSite ||
		latest.SiteID != site.ID ||
		latest.SiteRevision != 2 {
		t.Fatalf("latest apply = %+v", latest)
	}
	audits, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "policy.allowlist.add",
		Limit:  20,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(audits.AuditLogs) != 1 ||
		audits.AuditLogs[0].Result != store.AuditResultSuccess ||
		audits.AuditLogs[0].ResourceType != "policy" {
		t.Fatalf("allowlist audit entries = %+v", audits.AuditLogs)
	}

	// Applying the same event again is a conflict and does not add a revision.
	resp, body = doJSONRequest(t, http.MethodPost, path, "", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate POST allowlist = %d, body = %s", resp.StatusCode, body)
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), site.ID)
	if err != nil || len(revisions) != 2 {
		t.Fatalf("revisions = %+v, %v", revisions, err)
	}
}

func TestEventAllowlistRequiresClientIPAndEventDatabase(t *testing.T) {
	t.Parallel()
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
	})
	seedTestListener(t, env.st, "listener_events", 18080)
	site, _ := createSiteAPI(t, env, "allowlist-error.example", "listener_events", "allowlist-error.example")
	noIP := apiTestEvent(
		"evt_alw_no_ip", site.ID, env.clock.Now(), "block", "sqli.union", "attack",
	)
	noIP.TrustedClientIP = ""
	seedAPIEventStoreAt(t, eventsDB, noIP)

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+site.ID+"/events/evt_alw_no_ip/allowlist",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("POST allowlist without IP = %d, body = %s", resp.StatusCode, body)
	}

	missingEnv := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = filepath.Join(t.TempDir(), "missing.db")
	})
	seedTestListener(t, missingEnv.st, "listener_events", 18080)
	missingSite, _ := createSiteAPI(
		t, missingEnv, "allowlist-missing.example", "listener_events", "allowlist-missing.example",
	)
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		missingEnv.ts.URL+"/api/v1/sites/"+missingSite.ID+"/events/evt_missing/allowlist",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST allowlist without event DB = %d, body = %s", resp.StatusCode, body)
	}
}

func TestEventAllowlistRuleUsesAnyPathForQueryAndFutureExpiry(t *testing.T) {
	t.Parallel()
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
	})
	seedTestListener(t, env.st, "listener_events", 18080)
	site, _ := createSiteAPI(t, env, "allowlist-path.example", "listener_events", "allowlist-path.example")
	event := logd.Event{
		SchemaVersion:   logd.SchemaVersion,
		EventID:         "evt_alw_query",
		Timestamp:       env.clock.Now().UTC().Format(time.RFC3339Nano),
		EventType:       "attack",
		RequestID:       "req_alw_query",
		SiteID:          site.ID,
		Action:          "block",
		TrustedClientIP: "2001:db8::1",
		Method:          "get",
		Path:            "/search?q=1",
	}
	seedAPIEventStoreAt(t, eventsDB, event)

	expiry := env.clock.Now().UTC().Add(72 * time.Hour).Format(time.RFC3339)
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+site.ID+"/events/evt_alw_query/allowlist",
		`{"expires_at":"`+expiry+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST allowlist = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	rule := updated.Policy.Allowlist.Rules[0]
	if rule.Path.Type != policy.PathAny ||
		len(rule.Methods) != 0 ||
		rule.CIDR != "2001:db8::1" ||
		rule.ExpiresAt == nil || *rule.ExpiresAt != expiry {
		t.Fatalf("allowlist rule = %+v", rule)
	}
}
