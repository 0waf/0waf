package api

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/ban"
	"github.com/0waf/0waf/pkg/banadmin"
)

func TestBanRuleAPICRUDAndAudit(t *testing.T) {
	t.Parallel()
	env, module, _, statePath := newBanAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_ban", 18080)
	siteA, _ := createSiteAPI(t, env, "ban-a", "listener_ban", "a.example")
	createSiteAPI(t, env, "ban-b", "listener_ban", "b.example")

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/ban-policy", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET ban-policy = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("GET ban-policy missing ETag")
	}
	policy := decodeJSON[ban.Policy](t, body)
	if policy.Enabled || policy.Threshold != 10 || policy.WindowSeconds != 120 ||
		policy.BanScope != ban.ScopeSite {
		t.Fatalf("default ban policy = %+v", policy)
	}
	if len(policy.TiersSeconds) != 3 || policy.TiersSeconds[0] != 300 ||
		policy.TiersSeconds[1] != 3600 || policy.TiersSeconds[2] != 14400 {
		t.Fatalf("default ban tiers = %v", policy.TiersSeconds)
	}

	// Invalid create requests are rejected without touching the data plane.
	manualCallsBefore := len(module.callsFor(banadmin.OpReplaceManualRules))
	invalidCreateBodies := []string{
		fmt.Sprintf(`{"scope":"site","site_id":%q,"cidr":"203.0.113.1/24"}`, siteA.ID),
		fmt.Sprintf(`{"scope":"site","site_id":"site_missing","cidr":"203.0.113.0/24"}`),
		`{"scope":"bad","cidr":"203.0.113.0/24"}`,
		`{"scope":"global","cidr":"not-a-cidr"}`,
		`{"scope":"global","cidr":"203.0.113.0/24","extra":true}`,
	}
	for _, invalidBody := range invalidCreateBodies {
		resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/bans", invalidBody, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid POST bans %s = %d, body = %s", invalidBody, resp.StatusCode, body)
		}
	}
	if got := len(module.callsFor(banadmin.OpReplaceManualRules)); got != manualCallsBefore {
		t.Fatalf("invalid requests pushed manual rules: %d -> %d", manualCallsBefore, got)
	}

	siteBanBody := fmt.Sprintf(
		`{"scope":"site","site_id":%q,"cidr":"203.0.113.0/24","note":"manual site","expires_at":"2026-12-20T00:00:00Z"}`,
		siteA.ID,
	)
	resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/bans", siteBanBody, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site ban = %d, body = %s", resp.StatusCode, body)
	}
	siteRule := decodeJSON[ban.Rule](t, body)
	if !strings.HasPrefix(siteRule.ID, "ban_") ||
		siteRule.Scope != ban.ScopeSite || siteRule.SiteID != siteA.ID ||
		siteRule.CIDR != "203.0.113.0/24" || siteRule.Note != "manual site" ||
		!siteRule.Enabled || siteRule.Expired || siteRule.ExpiresAt == nil ||
		*siteRule.ExpiresAt != "2026-12-20T00:00:00Z" {
		t.Fatalf("created site rule = %+v", siteRule)
	}
	if loc := resp.Header.Get("Location"); loc != "/api/v1/bans/"+siteRule.ID {
		t.Fatalf("Location = %q", loc)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("POST ban missing ETag")
	}
	if got := len(module.callsFor(banadmin.OpReplaceManualRules)); got != manualCallsBefore+1 {
		t.Fatalf("manual pushes after create = %d, want %d", got, manualCallsBefore+1)
	}
	if data, err := os.ReadFile(statePath); err != nil {
		t.Fatalf("read state file: %v", err)
	} else if !strings.Contains(string(data), siteRule.ID) {
		t.Fatalf("state file does not contain created rule id %q", siteRule.ID)
	}

	// A global rule may reuse the same CIDR; duplicate scope+site is 409 and
	// compensates the optimistic data-plane push.
	globalBody := `{"scope":"global","cidr":"192.0.2.0/24","note":"manual global"}`
	resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/bans", globalBody, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST global ban = %d, body = %s", resp.StatusCode, body)
	}
	globalRule := decodeJSON[ban.Rule](t, body)
	if globalRule.Scope != ban.ScopeGlobal || globalRule.SiteID != "" {
		t.Fatalf("created global rule = %+v", globalRule)
	}

	manualCallsBefore = len(module.callsFor(banadmin.OpReplaceManualRules))
	resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/bans", siteBanBody, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate POST ban = %d, body = %s", resp.StatusCode, body)
	}
	manualCalls := module.callsFor(banadmin.OpReplaceManualRules)
	if len(manualCalls) != manualCallsBefore+2 {
		t.Fatalf("duplicate create manual pushes = %d, want %d",
			len(manualCalls), manualCallsBefore+2)
	}
	if count := binary.LittleEndian.Uint32(manualCalls[len(manualCalls)-1].body[:4]); count != 2 {
		t.Fatalf("compensating manual snapshot count = %d, want 2", count)
	}
	if rules, err := env.st.ListBanRules(t.Context()); err != nil || len(rules) != 2 {
		t.Fatalf("stored rules after duplicate = %+v, %v", rules, err)
	}

	// Data-plane push failure leaves SQLite unchanged.
	module.failNext(banadmin.OpReplaceManualRules, banadmin.StatusUnavailable)
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans",
		`{"scope":"global","cidr":"198.51.100.0/24"}`, nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failed push POST ban = %d, body = %s", resp.StatusCode, body)
	}
	if rules, err := env.st.ListBanRules(t.Context()); err != nil || len(rules) != 2 {
		t.Fatalf("stored rules after push failure = %+v, %v", rules, err)
	}

	// List and filters.
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET bans = %d, body = %s", resp.StatusCode, body)
	}
	rules := decodeJSON[[]ban.Rule](t, body)
	if len(rules) != 2 {
		t.Fatalf("GET bans len = %d, want 2: %+v", len(rules), rules)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans?scope=global", "", nil)
	if resp.StatusCode != http.StatusOK || len(decodeJSON[[]ban.Rule](t, body)) != 1 {
		t.Fatalf("GET bans scope=global = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodGet,
		env.ts.URL+"/api/v1/bans?site_id="+siteA.ID, "", nil,
	)
	if resp.StatusCode != http.StatusOK || len(decodeJSON[[]ban.Rule](t, body)) != 1 {
		t.Fatalf("GET bans site filter = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(
		t, http.MethodGet, env.ts.URL+"/api/v1/bans/"+siteRule.ID, "", nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET ban detail = %d, body = %s", resp.StatusCode, body)
	}
	detailETag := resp.Header.Get("ETag")
	if detailETag == "" {
		t.Fatal("GET ban detail missing ETag")
	}
	if resp, _ = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/ban_missing", "", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET missing ban = %d, want 404", resp.StatusCode)
	}

	// PATCH ETag semantics, strict decode, and field updates.
	patchURL := env.ts.URL + "/api/v1/bans/" + siteRule.ID
	resp, body = doJSONRequest(
		t, http.MethodPatch, patchURL, `{"note":"stale"}`,
		map[string]string{"If-Match": `"stale-etag"`},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale PATCH ban = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("412 PATCH ban missing current ETag")
	}
	resp, body = doJSONRequest(
		t, http.MethodPatch, patchURL, `{"note":"weak"}`,
		map[string]string{"If-Match": `W/"` + strings.Trim(detailETag, `"`) + `"`},
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("weak If-Match PATCH ban = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPatch, patchURL, `{"unknown":true}`,
		map[string]string{"If-Match": detailETag},
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown PATCH ban field = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPatch, patchURL,
		`{"note":"updated","enabled":false,"expires_at":null}`,
		map[string]string{"If-Match": detailETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH ban = %d, body = %s", resp.StatusCode, body)
	}
	patched := decodeJSON[ban.Rule](t, body)
	if patched.Note != "updated" || patched.Enabled || patched.ExpiresAt != nil || patched.Expired {
		t.Fatalf("patched rule = %+v", patched)
	}
	patchedETag := resp.Header.Get("ETag")
	if patchedETag == "" || patchedETag == detailETag {
		t.Fatalf("PATCH ban ETag = %q, previous = %q", patchedETag, detailETag)
	}

	// Scope change to global clears site_id.
	resp, body = doJSONRequest(
		t, http.MethodPatch, patchURL, `{"scope":"global"}`,
		map[string]string{"If-Match": patchedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH ban to global = %d, body = %s", resp.StatusCode, body)
	}
	globalized := decodeJSON[ban.Rule](t, body)
	if globalized.Scope != ban.ScopeGlobal || globalized.SiteID != "" {
		t.Fatalf("globalized rule = %+v", globalized)
	}
	globalizedETag := resp.Header.Get("ETag")

	// DELETE requires the current ETag and removes the rule.
	resp, body = doJSONRequest(
		t, http.MethodDelete, patchURL, "",
		map[string]string{"If-Match": patchedETag},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale DELETE ban = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodDelete, patchURL, "",
		map[string]string{"If-Match": globalizedETag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE ban = %d, body = %s", resp.StatusCode, body)
	}
	if resp, _ = doJSONRequest(t, http.MethodGet, patchURL, "", nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET deleted ban = %d, want 404", resp.StatusCode)
	}
	// Audit entries cover create/update/delete and include sanitized detail.
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs?limit=200", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs = %d, body = %s", resp.StatusCode, body)
	}
	page := decodeJSON[store.AuditPage](t, body)
	var (
		createdOK   bool
		createdFail bool
		updatedOK   bool
		deletedOK   bool
	)
	for _, entry := range page.AuditLogs {
		switch {
		case entry.Action == "ban.create" && entry.Result == store.AuditResultSuccess &&
			strings.Contains(string(entry.Detail), `"cidr":"203.0.113.0/24"`):
			createdOK = true
			if entry.AfterHash == "" {
				t.Fatalf("ban.create audit missing after hash: %+v", entry)
			}
		case entry.Action == "ban.create" && entry.Result == store.AuditResultFailure &&
			entry.ErrorCode == "conflict":
			createdFail = true
		case entry.Action == "ban.update" && entry.Result == store.AuditResultSuccess &&
			entry.BeforeHash != "" && entry.AfterHash != "":
			updatedOK = true
		case entry.Action == "ban.delete" && entry.Result == store.AuditResultSuccess &&
			entry.BeforeHash != "":
			deletedOK = true
		}
	}
	if !createdOK || !createdFail || !updatedOK || !deletedOK {
		t.Fatalf("ban audit coverage create=%v createFail=%v update=%v delete=%v",
			createdOK, createdFail, updatedOK, deletedOK)
	}
}

func TestBanPolicyAPI(t *testing.T) {
	t.Parallel()
	env, module, _, statePath := newBanAPIEnv(t, nil)
	ctx := t.Context()

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/ban-policy", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET ban-policy = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")

	invalidBodies := []string{
		`{"threshold":0}`,
		`{"threshold":100001}`,
		`{"window_seconds":0}`,
		`{"tiers_seconds":[]}`,
		`{"tiers_seconds":[1,2,3,4,5,6,7,8,9]}`,
		`{"tiers_seconds":[0]}`,
		`{"ban_scope":"bad"}`,
		`{"tiers_seconds":["x"]}`,
		`{"unknown":true}`,
	}
	for _, invalidBody := range invalidBodies {
		resp, body = doJSONRequest(
			t, http.MethodPut, env.ts.URL+"/api/v1/ban-policy", invalidBody,
			map[string]string{"If-Match": etag},
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid PUT ban-policy %s = %d, body = %s", invalidBody, resp.StatusCode, body)
		}
	}
	if got := len(module.callsFor(banadmin.OpReplaceAutoPolicy)); got != 0 {
		t.Fatalf("invalid policy updates pushed policy %d times", got)
	}

	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/ban-policy",
		`{"enabled":true,"threshold":3,"window_seconds":30,"tiers_seconds":[60,120],"ban_scope":"global"}`,
		map[string]string{"If-Match": `"stale-etag"`},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale PUT ban-policy = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("412 PUT ban-policy missing current ETag")
	}

	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/ban-policy",
		`{"enabled":true,"threshold":3,"window_seconds":30,"tiers_seconds":[60,120],"ban_scope":"global"}`,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT ban-policy = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[ban.Policy](t, body)
	if !updated.Enabled || updated.Threshold != 3 || updated.WindowSeconds != 30 ||
		updated.BanScope != ban.ScopeGlobal ||
		len(updated.TiersSeconds) != 2 || updated.TiersSeconds[0] != 60 ||
		updated.TiersSeconds[1] != 120 {
		t.Fatalf("updated policy = %+v", updated)
	}
	updatedETag := resp.Header.Get("ETag")
	if updatedETag == "" || updatedETag == etag {
		t.Fatalf("updated policy ETag = %q, previous = %q", updatedETag, etag)
	}
	policyCalls := module.callsFor(banadmin.OpReplaceAutoPolicy)
	if len(policyCalls) != 1 {
		t.Fatalf("policy pushes = %d, want 1", len(policyCalls))
	}
	if got := policyCalls[0].body; len(got) != banadmin.PolicyWireBytes ||
		got[0] != 1 || got[1] != 1 ||
		binary.LittleEndian.Uint32(got[4:8]) != 3 ||
		binary.LittleEndian.Uint32(got[8:12]) != 30 ||
		binary.LittleEndian.Uint32(got[12:16]) != 2 ||
		binary.LittleEndian.Uint32(got[20:24]) != 60 ||
		binary.LittleEndian.Uint32(got[24:28]) != 120 {
		t.Fatalf("policy wire body = %x", got)
	}
	if data, err := os.ReadFile(statePath); err != nil {
		t.Fatalf("read state file: %v", err)
	} else if len(data) == 0 {
		t.Fatal("state file is empty after policy update")
	}

	// Partial update preserves untouched fields and clears auto runtime state
	// when disabling automatic bans.
	if err := env.st.ReplaceBanRuntimeStates(ctx, []ban.RuntimeState{{
		Scope: ban.ScopeGlobal, IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19",
		DailyBanCount: 1, BanUntilSec: 2000,
	}}); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates: %v", err)
	}
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/ban-policy",
		`{"enabled":false}`,
		map[string]string{"If-Match": updatedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable PUT ban-policy = %d, body = %s", resp.StatusCode, body)
	}
	disabled := decodeJSON[ban.Policy](t, body)
	if disabled.Enabled || disabled.Threshold != 3 || disabled.WindowSeconds != 30 ||
		disabled.BanScope != ban.ScopeGlobal || len(disabled.TiersSeconds) != 2 {
		t.Fatalf("disabled policy = %+v", disabled)
	}
	if states, err := env.st.ListBanRuntimeStates(ctx); err != nil || len(states) != 0 {
		t.Fatalf("runtime states after disable = %+v, %v", states, err)
	}
	policyCalls = module.callsFor(banadmin.OpReplaceAutoPolicy)
	if len(policyCalls) != 2 || policyCalls[1].body[0] != 0 {
		t.Fatalf("disable policy pushes = %+v", policyCalls)
	}

	// Audit entries include policy updates.
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs?limit=50", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs = %d, body = %s", resp.StatusCode, body)
	}
	page := decodeJSON[store.AuditPage](t, body)
	hasPolicyUpdate := false
	for _, entry := range page.AuditLogs {
		if entry.Action == "ban_policy.update" && entry.Result == store.AuditResultSuccess {
			hasPolicyUpdate = true
			if entry.BeforeHash == "" || entry.AfterHash == "" {
				t.Fatalf("ban_policy.update audit hashes = %+v", entry)
			}
		}
	}
	if !hasPolicyUpdate {
		t.Fatalf("ban_policy.update audit missing: %+v", page.AuditLogs)
	}
}

func TestActiveBansAPIAndAutoUnban(t *testing.T) {
	t.Parallel()
	env, module, _, _ := newBanAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_active", 18080)
	siteA, _ := createSiteAPI(t, env, "active-a", "listener_active", "active-a.example")

	resp, body := doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans",
		fmt.Sprintf(`{"scope":"site","site_id":%q,"cidr":"203.0.113.10"}`, siteA.ID),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST manual ban = %d, body = %s", resp.StatusCode, body)
	}
	if _, err := env.st.CreateBanRule(t.Context(), ban.Rule{
		ID: "ban_expired", Scope: ban.ScopeSite, SiteID: siteA.ID,
		CIDR: "203.0.113.11", Enabled: true, ExpiresAt: ptrString("2020-01-01T00:00:00Z"),
	}); err != nil {
		t.Fatalf("CreateBanRule(expired): %v", err)
	}
	if _, err := env.st.CreateBanRule(t.Context(), ban.Rule{
		ID: "ban_disabled", Scope: ban.ScopeSite, SiteID: siteA.ID,
		CIDR: "203.0.113.12", Enabled: false,
	}); err != nil {
		t.Fatalf("CreateBanRule(disabled): %v", err)
	}

	now := env.clock.now
	activeUntil := now.Add(10 * time.Minute).Unix()
	expiredUntil := now.Add(-time.Minute).Unix()
	activeStarted := now.Unix()
	expiredStarted := now.Add(-2 * time.Minute).Unix()
	module.setStates([]ban.RuntimeState{
		{
			Scope: ban.ScopeSite, SiteID: siteA.ID, IP: "198.51.100.5", Family: 4,
			DayKey: "2026-12-19", DailyBanCount: 2, TierIndex: 1,
			BanUntilSec: activeUntil, OffenseWindowStartSec: now.Add(-time.Minute).Unix(),
			OffenseCount: 1, LastTriggerSec: activeStarted,
		},
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::5", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0,
			BanUntilSec: expiredUntil, LastTriggerSec: expiredStarted,
		},
		{
			Scope: ban.ScopeSite, SiteID: siteA.ID, IP: "198.51.100.99", Family: 4,
			DayKey: "2026-12-19", OffenseWindowStartSec: now.Add(-30 * time.Second).Unix(),
			OffenseCount: 1,
		},
	})
	if err := env.st.ReplaceBanRuntimeStates(t.Context(), []ban.RuntimeState{
		{
			Scope: ban.ScopeSite, SiteID: siteA.ID, IP: "198.51.100.5", Family: 4,
			DayKey: "2026-12-19", DailyBanCount: 2, TierIndex: 1, BanUntilSec: activeUntil,
		},
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::5", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0, BanUntilSec: expiredUntil,
		},
	}); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates: %v", err)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/active?status=all", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET active status=all = %d, body = %s", resp.StatusCode, body)
	}
	all := decodeJSON[activeBanListResponse](t, body)
	if len(all.Manual) != 3 || len(all.Auto) != 3 {
		t.Fatalf("status=all response = %+v", all)
	}
	if all.AutoTotal != 3 || all.NextCursor != 0 {
		t.Fatalf("status=all totals = %+v", all)
	}
	if strings.Contains(string(body), "1970-01-01") {
		t.Fatalf("status=all response formatted an empty ban timestamp as epoch: %s", body)
	}
	var sawActive, sawExpired, sawTracking bool
	for _, entry := range all.Auto {
		switch {
		case entry.Scope == ban.ScopeSite && entry.SiteID == siteA.ID &&
			entry.IP == "198.51.100.5" && entry.Family == 4:
			sawActive = true
			if !entry.Active || entry.RemainingSec != 600 || entry.DailyBanCount != 2 ||
				entry.TierIndex != 1 || entry.BanUntilUnix != activeUntil ||
				entry.BanStartedUnix != activeStarted ||
				entry.BanUntil == nil ||
				*entry.BanUntil != time.Unix(activeUntil, 0).UTC().Format(time.RFC3339) ||
				entry.BanStartedAt == nil ||
				*entry.BanStartedAt != time.Unix(activeStarted, 0).UTC().Format(time.RFC3339) {
				t.Fatalf("active auto entry = %+v", entry)
			}
		case entry.Scope == ban.ScopeGlobal && entry.SiteID == "" &&
			entry.IP == "2001:db8::5" && entry.Family == 6:
			sawExpired = true
			if entry.Active || entry.RemainingSec != 0 || entry.BanUntilUnix != expiredUntil ||
				entry.BanStartedUnix != expiredStarted ||
				entry.BanUntil == nil ||
				*entry.BanUntil != time.Unix(expiredUntil, 0).UTC().Format(time.RFC3339) ||
				entry.BanStartedAt == nil ||
				*entry.BanStartedAt != time.Unix(expiredStarted, 0).UTC().Format(time.RFC3339) {
				t.Fatalf("expired auto entry = %+v", entry)
			}
		case entry.Scope == ban.ScopeSite && entry.SiteID == siteA.ID &&
			entry.IP == "198.51.100.99" && entry.Family == 4:
			sawTracking = true
			if entry.Active || entry.RemainingSec != 0 ||
				entry.BanUntil != nil || entry.BanUntilUnix != 0 ||
				entry.BanStartedAt != nil || entry.BanStartedUnix != 0 {
				t.Fatalf("tracking-only auto entry = %+v", entry)
			}
		}
	}
	if !sawActive || !sawExpired || !sawTracking {
		t.Fatalf("status=all auto entries active=%v expired=%v tracking=%v: %+v",
			sawActive, sawExpired, sawTracking, all.Auto)
	}
	listCalls := module.callsFor(banadmin.OpListActive)
	if len(listCalls) == 0 || listCalls[len(listCalls)-1].body[8] != 0 {
		t.Fatalf("status=all activeOnly flag = %v", listCalls)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/active", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET active default = %d, body = %s", resp.StatusCode, body)
	}
	active := decodeJSON[activeBanListResponse](t, body)
	if len(active.Manual) != 1 || len(active.Auto) != 1 ||
		active.Auto[0].IP != "198.51.100.5" || !active.Auto[0].Active {
		t.Fatalf("default active response = %+v", active)
	}
	listCalls = module.callsFor(banadmin.OpListActive)
	if listCalls[len(listCalls)-1].body[8] != 1 {
		t.Fatalf("default activeOnly flag = %d, want 1", listCalls[len(listCalls)-1].body[8])
	}

	cases := []struct {
		query        string
		wantManual   int
		wantAuto     int
		wantAutoCall bool
	}{
		{"?scope=global&kind=auto&status=all", 0, 1, true},
		{"?kind=manual&status=all", 3, 0, false},
		{"?kind=auto&status=active", 0, 1, true},
	}
	for _, tc := range cases {
		beforeCalls := len(module.callsFor(banadmin.OpListActive))
		resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/active"+tc.query, "", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET active%s = %d, body = %s", tc.query, resp.StatusCode, body)
		}
		got := decodeJSON[activeBanListResponse](t, body)
		if len(got.Manual) != tc.wantManual || len(got.Auto) != tc.wantAuto {
			t.Fatalf("GET active%s = %+v", tc.query, got)
		}
		afterCalls := len(module.callsFor(banadmin.OpListActive))
		if tc.wantAutoCall != (afterCalls > beforeCalls) {
			t.Fatalf("GET active%s module calls %d -> %d", tc.query, beforeCalls, afterCalls)
		}
	}
	for _, query := range []string{
		"?scope=bad", "?kind=bad", "?status=bad", "?cursor=x", "?limit=0", "?limit=501",
	} {
		resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/active"+query, "", nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET active%s = %d, body = %s", query, resp.StatusCode, body)
		}
	}

	// Auto unban normalizes IPv4-mapped input, updates SQLite, and is audited.
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans/active/unban",
		fmt.Sprintf(`{"scope":"site","site_id":%q,"ip":"::ffff:198.51.100.5"}`, siteA.ID),
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST active unban = %d, body = %s", resp.StatusCode, body)
	}
	states, err := env.st.ListBanRuntimeStates(t.Context())
	if err != nil {
		t.Fatalf("ListBanRuntimeStates: %v", err)
	}
	if len(states) != 1 || states[0].Scope != ban.ScopeGlobal {
		t.Fatalf("runtime states after unban = %+v, want only global", states)
	}
	removeCalls := module.callsFor(banadmin.OpRemoveAutoBan)
	if len(removeCalls) != 1 || removeCalls[0].body[0] != 0 || removeCalls[0].body[1] != 4 ||
		binary.LittleEndian.Uint64(removeCalls[0].body[4:12]) != banadmin.SiteHash(siteA.ID) {
		t.Fatalf("REMOVE_AUTO_BAN calls = %+v", removeCalls)
	}
	resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/bans/active/unban", `{}`, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid unban = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans/active/unban",
		`{"scope":"site","ip":"192.0.2.1"}`, nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("site unban without site_id = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans/active/unban",
		`{"scope":"global","ip":"bad"}`, nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid unban IP = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs?limit=50", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs = %d, body = %s", resp.StatusCode, body)
	}
	audit := decodeJSON[store.AuditPage](t, body)
	foundUnban := false
	for _, entry := range audit.AuditLogs {
		if entry.Action == "ban.unban" && entry.Result == store.AuditResultSuccess &&
			strings.Contains(string(entry.Detail), `"ip":"198.51.100.5"`) &&
			strings.Contains(string(entry.Detail), `"scope":"site"`) {
			foundUnban = true
		}
	}
	if !foundUnban {
		t.Fatalf("ban.unban audit entry missing: %+v", audit.AuditLogs)
	}
}

func TestBanAPIsUnavailableWithoutSocket(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	resp, body := doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans",
		`{"scope":"global","cidr":"192.0.2.1"}`, nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST ban without service = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/ban-policy",
		`{"enabled":true}`, nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("PUT ban-policy without service = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/bans/active", "", nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET active without service = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodGet, env.ts.URL+"/api/v1/bans/active?kind=manual", "", nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET manual active without service = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/bans/active/unban",
		`{"scope":"global","ip":"192.0.2.1"}`, nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unban without service = %d, body = %s", resp.StatusCode, body)
	}
}

func TestEventOneClickBanAPI(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	const siteAID = "site_event_ban_a"
	const siteBID = "site_event_ban_b"
	good := apiTestEvent("evt_ban_good", siteAID, base, "block", "r1", "attack")
	good.TrustedClientIP = "::ffff:203.0.113.44"
	noIP := apiTestEvent("evt_ban_no_ip", siteAID, base.Add(time.Minute), "block", "r1", "attack")
	eventDB := seedAPIEventStore(t, good, noIP)

	env, module, _, _ := newBanAPIEnv(t, func(options *Options) {
		options.Events.Database = eventDB
	})
	for _, site := range []struct{ id, name string }{
		{siteAID, "event-ban-a"},
		{siteBID, "event-ban-b"},
	} {
		if _, _, err := env.st.CreateSiteWithRevision(
			t.Context(),
			store.Site{ID: site.id, Name: site.name},
			`{"schema_version":1}`,
			"",
			"2026-12-19T00:00:00Z",
			nil,
		); err != nil {
			t.Fatalf("CreateSiteWithRevision(%s): %v", site.id, err)
		}
	}

	resp, body := doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_good/ban", `{}`, nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("event one-click ban = %d, body = %s", resp.StatusCode, body)
	}
	siteRule := decodeJSON[ban.Rule](t, body)
	if siteRule.Scope != ban.ScopeSite || siteRule.SiteID != siteAID ||
		siteRule.CIDR != "203.0.113.44" || !siteRule.Enabled ||
		siteRule.ExpiresAt == nil || *siteRule.ExpiresAt != "2026-12-20T04:00:00Z" {
		t.Fatalf("event site rule = %+v", siteRule)
	}
	if loc := resp.Header.Get("Location"); loc != "/api/v1/bans/"+siteRule.ID {
		t.Fatalf("event ban Location = %q", loc)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("event ban missing ETag")
	}

	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_good/ban", `{}`, nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate event ban = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_good/ban",
		`{"scope":"global","note":"global from event"}`, nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("global event ban = %d, body = %s", resp.StatusCode, body)
	}
	globalRule := decodeJSON[ban.Rule](t, body)
	if globalRule.Scope != ban.ScopeGlobal || globalRule.SiteID != "" ||
		globalRule.CIDR != "203.0.113.44" || globalRule.Note != "global from event" {
		t.Fatalf("global event rule = %+v", globalRule)
	}

	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_good/ban",
		fmt.Sprintf(
			`{"scope":"site","site_id":%q,"expires_at":"2026-12-25T08:00:00+08:00"}`,
			siteBID,
		),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("site override event ban = %d, body = %s", resp.StatusCode, body)
	}
	overrideRule := decodeJSON[ban.Rule](t, body)
	if overrideRule.SiteID != siteBID || overrideRule.ExpiresAt == nil ||
		*overrideRule.ExpiresAt != "2026-12-25T00:00:00Z" {
		t.Fatalf("site override event rule = %+v", overrideRule)
	}

	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_no_ip/ban", `{}`, nil,
	)
	if resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(body), "可信客户端 IP") {
		t.Fatalf("event without trusted IP = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_missing_01/ban", `{}`, nil,
	)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing event ban = %d, body = %s", resp.StatusCode, body)
	}
	for _, invalidBody := range []string{
		`{"scope":"bad"}`,
		`{"scope":"site","site_id":"site_missing"}`,
		`{"expires_at":"tomorrow"}`,
		`{"unknown":true}`,
	} {
		resp, body = doJSONRequest(
			t, http.MethodPost, env.ts.URL+"/api/v1/events/evt_ban_good/ban",
			invalidBody, nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid event ban %s = %d, body = %s", invalidBody, resp.StatusCode, body)
		}
	}

	if calls := module.callsFor(banadmin.OpReplaceManualRules); len(calls) < 3 {
		t.Fatalf("manual rule pushes after event bans = %d, want >= 3", len(calls))
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/audit-logs?limit=100", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit logs = %d, body = %s", resp.StatusCode, body)
	}
	page := decodeJSON[store.AuditPage](t, body)
	foundEventAudit := false
	for _, entry := range page.AuditLogs {
		if entry.Action == "ban.create" && entry.Result == store.AuditResultSuccess &&
			strings.Contains(string(entry.Detail), `"event_id":"evt_ban_good"`) &&
			strings.Contains(string(entry.Detail), `"cidr":"203.0.113.44"`) {
			foundEventAudit = true
		}
	}
	if !foundEventAudit {
		t.Fatalf("event ban audit detail missing: %+v", page.AuditLogs)
	}
}

func ptrString(value string) *string { return &value }
