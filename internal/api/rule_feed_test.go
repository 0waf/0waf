package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/store"
)

func fetchRuleFeedStatus(t *testing.T, baseURL string) rulefeed.Status {
	t.Helper()
	resp, body := doJSONRequest(t, http.MethodGet, baseURL+"/api/v1/rule-feed", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rule-feed = %d, body = %s", resp.StatusCode, body)
	}
	return decodeJSON[rulefeed.Status](t, body)
}

func checkRuleFeed(t *testing.T, baseURL string) (int, []byte) {
	t.Helper()
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		baseURL+"/api/v1/rule-feed/check",
		"",
		nil,
	)
	return resp.StatusCode, body
}

func queryAuditLogsAPI(t *testing.T, baseURL, query string) store.AuditPage {
	t.Helper()
	resp, body := doJSONRequest(
		t,
		http.MethodGet,
		baseURL+"/api/v1/audit-logs?"+query,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit-logs?%s = %d, body = %s", query, resp.StatusCode, body)
	}
	return decodeJSON[store.AuditPage](t, body)
}

func TestRuleFeedAPIStatusConfigTokenAndAudit(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	const token = "wrm_live_api_secret_token_1234wxyz"
	const replacement = "wrm_live_replacement_token_5678abcd"

	status := fetchRuleFeedStatus(t, env.ts.URL)
	if !status.Configured || status.URL != env.feed.server.URL ||
		status.HasToken || status.TokenMasked != "" ||
		!status.PublicKeyConfigured || len(status.KeyIDs) != 1 ||
		status.CurrentSequence != 0 || len(status.History) != 0 {
		t.Fatalf("initial status = %+v", status)
	}

	// Invalid and empty updates are rejected.
	for _, body := range []string{
		`{}`,
		`{"url":"http://rules.example.com/feed"}`,
		`{"url":"https://user:pass@rules.example.com/feed"}`,
		`{"url":"ftp://rules.example.com/feed"}`,
		`{"token":"bad token with spaces"}`,
	} {
		resp, response := doJSONRequest(
			t,
			http.MethodPut,
			env.ts.URL+"/api/v1/rule-feed",
			body,
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("PUT rule-feed %s = %d, body = %s", body, resp.StatusCode, response)
		}
	}

	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"token":"`+token+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT token = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), token) {
		t.Fatal("PUT token response contains plaintext token")
	}
	status = decodeJSON[rulefeed.Status](t, body)
	if !status.HasToken || !status.TokenAvailable ||
		status.TokenMasked != "****wxyz" || status.TokenError != "" {
		t.Fatalf("status after token = %+v", status)
	}
	if bytes.Contains(body, []byte(token)) {
		t.Fatal("response body contains token")
	}
	_, getBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-feed", "", nil)
	if strings.Contains(string(getBody), token) {
		t.Fatal("GET rule-feed contains token")
	}
	config, err := env.st.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	if len(config.TokenCiphertext) == 0 ||
		bytes.Contains(config.TokenCiphertext, []byte(token)) ||
		len(config.TokenNonce) != 12 ||
		config.TokenMasked != "****wxyz" {
		t.Fatalf("stored token config = %+v", config)
	}

	page := queryAuditLogsAPI(t, env.ts.URL, "action=rule_feed.configure&limit=20")
	sawTokenUpdate := false
	for _, entry := range page.AuditLogs {
		encoded, _ := json.Marshal(entry)
		if strings.Contains(string(encoded), token) {
			t.Fatalf("audit entry leaked token: %s", encoded)
		}
		if entry.Result == store.AuditResultSuccess &&
			(strings.Contains(string(entry.Detail), `"token_updated"`) ||
				strings.Contains(string(entry.Detail), `"url_updated"`)) {
			sawTokenUpdate = true
		}
	}
	if !sawTokenUpdate {
		t.Fatalf("configure audit entries = %+v", page.AuditLogs)
	}

	// Replacement, empty-string clear, explicit URL override/clear, and DELETE.
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"token":"`+replacement+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), replacement) {
		t.Fatalf("replace token = %d, body = %s", resp.StatusCode, body)
	}
	status = decodeJSON[rulefeed.Status](t, body)
	if status.TokenMasked != "****abcd" {
		t.Fatalf("replacement mask = %q", status.TokenMasked)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"url":"https://rules.example.com/api/v1/feed/latest","token":""}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT URL + clear token = %d, body = %s", resp.StatusCode, body)
	}
	status = decodeJSON[rulefeed.Status](t, body)
	if status.HasToken || status.URL != "https://rules.example.com/api/v1/feed/latest" ||
		status.URLOverride != "https://rules.example.com/api/v1/feed/latest" {
		t.Fatalf("status after URL override and clear = %+v", status)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"url":""}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT clear URL = %d, body = %s", resp.StatusCode, body)
	}
	status = decodeJSON[rulefeed.Status](t, body)
	if status.URL != env.feed.server.URL || status.URLOverride != "" || !status.Configured {
		t.Fatalf("status after URL clear = %+v", status)
	}

	env.putToken(token)
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/rule-feed/token",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), token) {
		t.Fatalf("DELETE token = %d, body = %s", resp.StatusCode, body)
	}
	status = decodeJSON[rulefeed.Status](t, body)
	if status.HasToken || status.TokenMasked != "" {
		t.Fatalf("status after DELETE token = %+v", status)
	}
	if strings.Contains(env.logs.String(), token) || strings.Contains(env.logs.String(), replacement) {
		t.Fatal("logs contain plaintext token")
	}
}

func TestRuleFeedAPIManualCheckApplyIdempotentAndFailure(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	const token = "wrm_live_check_token_1234efgh"
	env.putToken(token)

	ruleA := apiFeedTestRule("test.rule.a", 1, true)
	ruleB := apiFeedTestRule("test.rule.b", 1, true)
	env.setFeed(1, ruleA, ruleB)

	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("POST check = %d, body = %s", code, body)
	}
	result := decodeJSON[rulefeed.CheckResult](t, body)
	if !result.Changed || result.Sequence != 1 ||
		result.Channel != store.RuleFeedChannelSubscription ||
		result.RuleCount != 2 || result.HistoryID == "" {
		t.Fatalf("check result = %+v", result)
	}
	if env.feed.lastAuth() != "Bearer "+token {
		t.Fatalf("feed Authorization = %q", env.feed.lastAuth())
	}
	if env.deployer.requestCount() != 1 {
		t.Fatalf("deployer requests = %d, want 1", env.deployer.requestCount())
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 1 || status.ActiveSequence != 1 ||
		status.CurrentRulesetVersion != result.RulesetVersion ||
		status.Source != store.RuleFeedSourceFeed ||
		status.Channel != store.RuleFeedChannelSubscription ||
		status.LastStatus != store.RuleFeedCheckOK ||
		len(status.History) != 1 || !status.History[0].Active {
		t.Fatalf("status after check = %+v", status)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 2 || !catalog.Imported {
		t.Fatalf("rule catalog after feed = %+v", catalog)
	}

	// Same content is idempotent and does not re-run the deployer.
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("idempotent check = %d, body = %s", code, body)
	}
	result = decodeJSON[rulefeed.CheckResult](t, body)
	if result.Changed || env.deployer.requestCount() != 1 {
		t.Fatalf("idempotent result = %+v, deployer requests = %d", result, env.deployer.requestCount())
	}

	// New sequence applies and appends history.
	ruleAV2 := apiFeedTestRule("test.rule.a", 2, true)
	ruleC := apiFeedTestRule("test.rule.c", 1, true)
	env.setFeed(2, ruleAV2, ruleC)
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("update check = %d, body = %s", code, body)
	}
	result = decodeJSON[rulefeed.CheckResult](t, body)
	if !result.Changed || result.Sequence != 2 || env.deployer.requestCount() != 2 {
		t.Fatalf("update result = %+v, deployer=%d", result, env.deployer.requestCount())
	}
	status = fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 2 || len(status.History) != 2 ||
		status.History[0].Sequence != 2 || status.History[1].Sequence != 1 {
		t.Fatalf("status after update = %+v", status)
	}

	// Tampered feed fails with 422, keeps old catalog/state, and audits.
	tampered := env.signer.envelope(t, 3, []apiFeedRule{ruleAV2, ruleC})
	tampered = bytes.Replace(tampered, []byte(`"test.rule.c"`), []byte(`"test.rule.X"`), 1)
	env.feed.set(tampered, http.StatusOK)
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered check = %d, body = %s", code, body)
	}
	if strings.Contains(string(body), token) {
		t.Fatal("failure response contains token")
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("tampered check triggered deployer: %d", env.deployer.requestCount())
	}
	status = fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 2 || len(status.History) != 2 ||
		status.LastStatus != store.RuleFeedCheckFailed || status.LastError == "" {
		t.Fatalf("status after tampered feed = %+v", status)
	}
	_, catalogBody = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog = decodeJSON[ruleCatalogResponse](t, catalogBody)
	ruleIDs := map[string]bool{}
	for _, rule := range catalog.Package.Rules {
		ruleIDs[rule.ID] = true
	}
	if !ruleIDs["test.rule.a"] || !ruleIDs["test.rule.c"] || ruleIDs["test.rule.X"] {
		t.Fatalf("catalog changed after tampered feed: %+v", ruleIDs)
	}
	audit := queryAuditLogsAPI(t, env.ts.URL, "action=rule_feed.check&limit=20")
	sawFailure := false
	for _, entry := range audit.AuditLogs {
		if entry.Result == store.AuditResultFailure &&
			entry.ErrorCode == "rule_feed_invalid" {
			sawFailure = true
		}
		encoded, _ := json.Marshal(entry)
		if strings.Contains(string(encoded), token) {
			t.Fatalf("audit leaked token: %s", encoded)
		}
	}
	if !sawFailure {
		t.Fatalf("missing feed failure audit: %+v", audit.AuditLogs)
	}

	// Upstream error maps to 502 and audits.
	env.feed.set([]byte("unavailable"), http.StatusServiceUnavailable)
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusBadGateway {
		t.Fatalf("upstream error check = %d, body = %s", code, body)
	}
	if strings.Contains(env.logs.String(), token) {
		t.Fatal("logs contain token")
	}
}

func TestRuleFeedAPIRollbackAndAudit(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	ruleA1 := apiFeedTestRule("test.rule.a", 1, true)
	env.setFeed(1, ruleA1)
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("check seq1 = %d, body = %s", code, body)
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if len(status.History) != 1 {
		t.Fatalf("history after seq1 = %+v", status.History)
	}
	history1 := status.History[0].ID

	ruleA2 := apiFeedTestRule("test.rule.a", 2, true)
	ruleB1 := apiFeedTestRule("test.rule.b", 1, true)
	env.setFeed(2, ruleA2, ruleB1)
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("check seq2 = %d, body = %s", code, body)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer requests = %d, want 2", env.deployer.requestCount())
	}

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{"history_id":"`+history1+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback = %d, body = %s", resp.StatusCode, body)
	}
	rolled := decodeJSON[rulefeed.RollbackResult](t, body)
	if rolled.Restored.ID != history1 || rolled.Restored.Sequence != 1 ||
		rolled.Status.ActiveSequence != 1 || rolled.Status.CurrentSequence != 2 ||
		rolled.Status.Source != store.RuleFeedSourceFeed {
		t.Fatalf("rollback result = %+v", rolled)
	}
	if env.deployer.requestCount() != 3 {
		t.Fatalf("deployer requests after rollback = %d, want 3", env.deployer.requestCount())
	}
	latestApply, err := env.st.LatestApplyRecord(t.Context())
	if err != nil || latestApply.TriggerKind != store.TriggerKindRuleFeedRollback {
		t.Fatalf("latest apply = %+v, err=%v", latestApply, err)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 1 || len(catalog.Package.Rules) != 1 ||
		catalog.Package.Rules[0].ID != "test.rule.a" {
		t.Fatalf("catalog after rollback = %+v", catalog)
	}

	// Invalid rollback targets are rejected.
	resp, _ = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{"history_id":"`+history1+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("rollback active status = %d, want 409", resp.StatusCode)
	}
	resp, _ = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{"history_id":"rfh_missing"}`,
		nil,
	)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("rollback missing status = %d, want 404", resp.StatusCode)
	}
	resp, _ = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty rollback status = %d, want 400", resp.StatusCode)
	}

	// Rollback never lowers the accepted anti-rollback sequence.
	env.setFeed(1, ruleA1)
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "sequence") {
		t.Fatalf("replay after rollback = %d, body = %s", code, body)
	}

	audit := queryAuditLogsAPI(t, env.ts.URL, "action=rule_feed.rollback&limit=20")
	sawSuccess := false
	sawFailure := false
	for _, entry := range audit.AuditLogs {
		if entry.Result == store.AuditResultSuccess && entry.ResourceID == history1 {
			sawSuccess = true
		}
		if entry.Result == store.AuditResultFailure {
			sawFailure = true
		}
	}
	if !sawSuccess || !sawFailure {
		t.Fatalf("rollback audit entries = %+v", audit.AuditLogs)
	}
}

func TestRuleFeedAPISiteReferenceConflictRejected(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	ruleA := apiFeedTestRule("test.rule.a", 1, true)
	env.setFeed(1, ruleA)
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("check seq1 = %d, body = %s", code, body)
	}

	listener, _ := createListenerAPI(t, &testAPIEnv{
		ts:            env.ts,
		st:            env.st,
		deployer:      env.deployer,
		clock:         env.clock,
		artifactsRoot: filepath.Join(env.base, "artifacts"),
		installRoot:   filepath.Join(env.base, "install"),
	}, 18080)
	configJSON := fmt.Sprintf(`{
	  "schema_version": 1,
	  "listener_ids": [%q],
	  "host": "feed-ref.example",
	  "upstream": {
	    "algorithm": "round_robin",
	    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
	  },
	  "policy": {
	    "mode": "observe",
	    "fail_mode": "open",
	    "waf": {
	      "common": {"enabled": true, "block_level": "medium"},
	      "vuln": {"enabled": true, "rule_overrides": {"test.rule.a": false}}
	    }
	  }
	}`, listener.ID)
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "feed-ref.example", configJSON),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	deploysBeforeConflict := env.deployer.requestCount()

	env.setFeed(2, apiFeedTestRule("test.rule.other", 1, true))
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusConflict {
		t.Fatalf("conflicting feed check = %d, body = %s", code, body)
	}
	if !strings.Contains(string(body), "test.rule.a") {
		t.Fatalf("conflict response does not mention referenced rule: %s", body)
	}
	if env.deployer.requestCount() != deploysBeforeConflict {
		t.Fatalf("conflict triggered deployer: %d -> %d",
			deploysBeforeConflict, env.deployer.requestCount())
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 1 || len(status.History) != 1 ||
		status.LastStatus != store.RuleFeedCheckFailed || status.LastError == "" {
		t.Fatalf("status after conflict = %+v", status)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 1 || catalog.Package.Rules[0].ID != "test.rule.a" {
		t.Fatalf("catalog after conflict = %+v", catalog)
	}

	// Deprecated rules remain in the catalog so existing references still
	// compile.
	deprecatedA := ruleA
	deprecatedA.Deprecated = true
	env.setFeed(2, deprecatedA, apiFeedTestRule("test.rule.other", 1, true))
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("deprecated-rule feed check = %d, body = %s", code, body)
	}
	status = fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 2 || len(status.History) != 2 {
		t.Fatalf("status after deprecated feed = %+v", status)
	}
}

func TestRuleFeedAPIOfflineImportCoordination(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	env.setFeed(5, apiFeedTestRule("feed.rule", 2, true))
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("check seq5 = %d, body = %s", code, body)
	}
	deploysAfterFeed := env.deployer.requestCount()

	offlinePackage := `{
	  "schema_version": 1,
	  "rules": [{
	    "id": "offline.rule",
	    "family": "sqli",
	    "confidence": "high",
	    "matcher": "literal",
	    "patterns": ["offline"],
	    "requires": null,
	    "keys": [],
	    "fields": ["query"],
	    "default_enabled": true
	  }]
	}`
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		offlinePackage,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	imported := decodeJSON[ruleCatalogResponse](t, body)
	if !imported.Imported || imported.RuleCount != 1 ||
		imported.Package.Rules[0].ID != "offline.rule" {
		t.Fatalf("offline import response = %+v", imported)
	}
	if env.deployer.requestCount() != deploysAfterFeed+1 {
		t.Fatalf("offline import deployer count = %d, want %d",
			env.deployer.requestCount(), deploysAfterFeed+1)
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 5 || status.ActiveSequence != 0 ||
		status.Source != store.RuleFeedSourceOffline ||
		status.Channel != store.RuleFeedChannelOffline ||
		len(status.History) != 2 || !status.History[0].Active ||
		status.History[0].Source != store.RuleFeedSourceOffline {
		t.Fatalf("status after offline import = %+v", status)
	}
	offlineHistoryID := status.History[0].ID
	importAudit := queryAuditLogsAPI(t, env.ts.URL, "action=rule_catalog.import&limit=10")
	if len(importAudit.AuditLogs) == 0 || importAudit.AuditLogs[0].Result != store.AuditResultSuccess {
		t.Fatalf("offline import audit = %+v", importAudit.AuditLogs)
	}

	// Anti-rollback sequence survives the offline import.
	env.setFeed(4, apiFeedTestRule("feed.rule", 2, true))
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "sequence") {
		t.Fatalf("feed replay after offline import = %d, body = %s", code, body)
	}

	// A free snapshot at the accepted sequence merges and keeps the offline
	// rule.
	env.setFeed(5, apiFeedTestRule("feed.rule", 3, true))
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("free feed after offline import = %d, body = %s", code, body)
	}
	result := decodeJSON[rulefeed.CheckResult](t, body)
	if !result.Changed || result.Channel != store.RuleFeedChannelFree {
		t.Fatalf("free result after offline import = %+v", result)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	ids := map[string]bool{}
	for _, rule := range catalog.Package.Rules {
		ids[rule.ID] = true
	}
	if !ids["feed.rule"] || !ids["offline.rule"] || len(ids) != 2 {
		t.Fatalf("merged catalog IDs = %v", ids)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{"history_id":"`+offlineHistoryID+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback to offline = %d, body = %s", resp.StatusCode, body)
	}
	rolled := decodeJSON[rulefeed.RollbackResult](t, body)
	if rolled.Status.Source != store.RuleFeedSourceOffline ||
		rolled.Status.ActiveSequence != 0 || rolled.Status.CurrentSequence != 5 {
		t.Fatalf("rollback to offline status = %+v", rolled.Status)
	}
	_, catalogBody = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog = decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 1 || catalog.Package.Rules[0].ID != "offline.rule" {
		t.Fatalf("catalog after offline rollback = %+v", catalog)
	}
}

func TestRuleFeedAPIMasterKeyUnavailableAndDegrade(t *testing.T) {
	t.Parallel()
	noKeyEnv := newAPIRuleFeedEnv(t, func(options *Options) {
		options.Certificates.MasterKey = nil
	})
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		noKeyEnv.ts.URL+"/api/v1/rule-feed",
		`{"token":"wrm_live_no_key_token_1234"}`,
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable ||
		!strings.Contains(string(body), "主密钥") {
		t.Fatalf("PUT token without master key = %d, body = %s", resp.StatusCode, body)
	}
	audit := queryAuditLogsAPI(t, noKeyEnv.ts.URL, "action=rule_feed.configure&limit=10")
	sawKeyFailure := false
	for _, entry := range audit.AuditLogs {
		if entry.Result == store.AuditResultFailure &&
			entry.ErrorCode == "rule_feed_token_key_unavailable" {
			sawKeyFailure = true
		}
	}
	if !sawKeyFailure {
		t.Fatalf("missing token key failure audit: %+v", audit.AuditLogs)
	}
	if strings.Contains(noKeyEnv.logs.String(), "wrm_live_no_key_token_1234") {
		t.Fatal("logs contain rejected token")
	}

	env := newAPIRuleFeedEnv(t, nil)
	const token = "wrm_live_degrade_token_abcd9876"
	env.putToken(token)
	options := Options{
		Now: env.clock.Now,
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(env.base, "artifacts"),
			InstallRoot:             filepath.Join(env.base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                env.deployer,
		},
		RuleFeed: RuleFeedOptions{
			DefaultURL:    env.feed.server.URL,
			PublicKeys:    env.signer.publicKeys(),
			AllowInsecure: true,
		},
	}
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	apiWithoutKey := NewAPIWithOptions(
		env.st,
		logger,
		options,
	)
	tsWithoutKey := httptest.NewServer(apiWithoutKey)
	t.Cleanup(tsWithoutKey.Close)
	status := fetchRuleFeedStatus(t, tsWithoutKey.URL)
	if !status.HasToken || status.TokenAvailable ||
		status.TokenMasked != "****9876" || status.TokenError == "" {
		t.Fatalf("status without master key = %+v", status)
	}
	env.setFeed(1, apiFeedTestRule("test.rule.a", 1, true))
	code, checkBody := checkRuleFeed(t, tsWithoutKey.URL)
	if code != http.StatusOK {
		t.Fatalf("degraded check = %d, body = %s", code, checkBody)
	}
	result := decodeJSON[rulefeed.CheckResult](t, checkBody)
	if result.Channel != store.RuleFeedChannelFree ||
		!strings.Contains(result.SubscriptionHint, "token 无法使用") {
		t.Fatalf("degraded result = %+v", result)
	}
	if env.feed.lastAuth() != "" {
		t.Fatalf("degraded check sent Authorization %q", env.feed.lastAuth())
	}
	if strings.Contains(string(checkBody), token) || strings.Contains(logs.String(), token) {
		t.Fatal("degraded response or logs contain token")
	}
}

func TestRuleFeedAPIPublicKeyUnavailable(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, func(options *Options) {
		options.RuleFeed.PublicKeys = nil
	})
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "公钥") {
		t.Fatalf("check without public key = %d, body = %s", code, body)
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.PublicKeyConfigured || status.LastStatus != store.RuleFeedCheckFailed ||
		!strings.Contains(status.LastError, "公钥") {
		t.Fatalf("status without public key = %+v", status)
	}
	audit := queryAuditLogsAPI(t, env.ts.URL, "action=rule_feed.check&limit=10")
	if len(audit.AuditLogs) == 0 ||
		audit.AuditLogs[0].ErrorCode != "rule_feed_public_key_unavailable" {
		t.Fatalf("public key audit = %+v", audit.AuditLogs)
	}
}

func TestRuleFeedAPITokenExpiryKeepsInstalledPaidRules(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	const token = "wrm_live_subscription_token_1234wxyz"
	env.putToken(token)

	paid := apiFeedTestRule("test.rule.paid", 2, false)
	freeV1 := apiFeedTestRule("test.rule.free", 1, true)
	env.setFeed(1, paid, freeV1)
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("initial subscription check = %d, body = %s", code, body)
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.Channel != store.RuleFeedChannelSubscription || status.CurrentSequence != 1 {
		t.Fatalf("status after subscription check = %+v", status)
	}

	// The token suddenly yields a free-only snapshot (expired/revoked token).
	// The locally installed paid rule must remain active and the free rule is
	// upgraded.
	freeV2 := apiFeedTestRule("test.rule.free", 2, true)
	env.setFeed(2, freeV2)
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("fallback free check = %d, body = %s", code, body)
	}
	result := decodeJSON[rulefeed.CheckResult](t, body)
	if result.Channel != store.RuleFeedChannelFree ||
		!strings.Contains(result.SubscriptionHint, "订阅 token 可能无效或已过期") {
		t.Fatalf("fallback result = %+v", result)
	}
	if env.feed.lastAuth() != "Bearer "+token {
		t.Fatalf("fallback request lost Authorization header: %q", env.feed.lastAuth())
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	ids := map[string]bool{}
	for _, rule := range catalog.Package.Rules {
		ids[rule.ID] = true
	}
	if !ids["test.rule.paid"] || !ids["test.rule.free"] || len(ids) != 2 {
		t.Fatalf("catalog after token fallback = %v", ids)
	}

	// Clearing the token also keeps installed paid rules during free updates.
	resp, _ := doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/rule-feed/token",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE token = %d", resp.StatusCode)
	}
	freeV3 := apiFeedTestRule("test.rule.free", 3, true)
	env.setFeed(3, freeV3)
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("anonymous free check = %d, body = %s", code, body)
	}
	result = decodeJSON[rulefeed.CheckResult](t, body)
	if result.Channel != store.RuleFeedChannelFree ||
		!strings.Contains(result.SubscriptionHint, "未使用订阅 token") ||
		!strings.Contains(result.SubscriptionHint, "未到期订阅规则") {
		t.Fatalf("anonymous free result = %+v", result)
	}
	if env.feed.lastAuth() != "" {
		t.Fatalf("anonymous check sent Authorization: %q", env.feed.lastAuth())
	}
	_, catalogBody = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog = decodeJSON[ruleCatalogResponse](t, catalogBody)
	foundPaid, foundFree := false, false
	for _, rule := range catalog.Package.Rules {
		switch rule.ID {
		case "test.rule.paid":
			foundPaid = true
		case "test.rule.free":
			foundFree = true
		}
	}
	if !foundPaid || !foundFree || catalog.RuleCount != 2 {
		t.Fatalf("catalog after cleared token = %+v", catalog)
	}
}

func TestRuleFeedAPIDeployerFailurePreservesCatalog(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	ruleA := apiFeedTestRule("test.rule.a", 1, true)
	env.setFeed(1, ruleA)
	if code, body := checkRuleFeed(t, env.ts.URL); code != http.StatusOK {
		t.Fatalf("initial check = %d, body = %s", code, body)
	}
	env.deployer.response = func(req deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  "reload_failed",
			Error:      "nginx reload rejected candidate",
			RolledBack: true,
		}, nil
	}
	env.setFeed(2, apiFeedTestRule("test.rule.b", 1, true))
	code, body := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusConflict {
		t.Fatalf("deployer failure check = %d, body = %s", code, body)
	}
	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 1 || status.ActiveSequence != 1 ||
		len(status.History) != 1 ||
		status.LastStatus != store.RuleFeedCheckFailed || status.LastError == "" {
		t.Fatalf("status after deployer failure = %+v", status)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 1 || catalog.Package.Rules[0].ID != "test.rule.a" {
		t.Fatalf("catalog changed after deployer failure = %+v", catalog)
	}

	env.deployer.response = nil
	code, body = checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("retry after deployer recovery = %d, body = %s", code, body)
	}
	status = fetchRuleFeedStatus(t, env.ts.URL)
	if status.CurrentSequence != 2 || len(status.History) != 2 ||
		status.LastStatus != store.RuleFeedCheckOK {
		t.Fatalf("status after retry = %+v", status)
	}
}

func TestRuleFeedAPIAuthAndCSRF(t *testing.T) {
	t.Parallel()
	password := "feed-auth-password"
	env := newAPIRuleFeedEnv(t, func(options *Options) {
		options.Auth = AuthOptions{
			Enabled:           true,
			AdminUsername:     "admin",
			PasswordHash:      testArgonHash(t, password),
			SessionTTL:        time.Hour,
			CookieSecure:      false,
			MaxFailedAttempts: 3,
			LockoutDuration:   time.Minute,
		}
	})
	resp, _ := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/rule-feed",
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET rule-feed = %d", resp.StatusCode)
	}
	cookie, session := loginAs(t, env.ts.URL, "admin", password)
	resp, _ = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/rule-feed",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET rule-feed = %d", resp.StatusCode)
	}
	resp, _ = doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"token":"wrm_live_csrf_token_1234"}`,
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT rule-feed without CSRF = %d, want 403", resp.StatusCode)
	}
	resp, _ = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/check",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST check without CSRF = %d, want 403", resp.StatusCode)
	}
	resp, body := doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-feed",
		`{"token":"wrm_live_csrf_token_1234"}`,
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rule-feed with CSRF = %d, body = %s", resp.StatusCode, body)
	}
	env.setFeed(1, apiFeedTestRule("test.rule.a", 1, true))
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/check",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST check with CSRF = %d, body = %s", resp.StatusCode, body)
	}
}
