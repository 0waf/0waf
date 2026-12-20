package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/store"
)

func TestRuleCatalogImportSignedFeedEnvelope(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)

	rule := apiFeedTestRule("signed.offline.rule", 2, true)
	envelope := env.signer.envelope(t, 4, []apiFeedRule{rule})
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		string(envelope),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT signed rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	imported := decodeJSON[ruleCatalogResponse](t, body)
	if !imported.Imported || imported.RuleCount != 1 ||
		len(imported.Package.Rules) != 1 ||
		imported.Package.Rules[0].ID != rule.ID ||
		len(imported.SHA256) != 64 || resp.Header.Get("ETag") == "" {
		t.Fatalf("signed rule-catalog response = %+v headers=%v", imported, resp.Header)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET signed rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	current := decodeJSON[ruleCatalogResponse](t, body)
	if current.SHA256 != imported.SHA256 || current.RuleCount != 1 {
		t.Fatalf("signed catalog after import = %+v", current)
	}

	status := fetchRuleFeedStatus(t, env.ts.URL)
	if status.ActiveSequence != 4 || status.CurrentSequence != 4 ||
		status.Source != store.RuleFeedSourceOffline ||
		status.Channel != store.RuleFeedChannelOffline ||
		len(status.History) != 1 || status.History[0].Sequence != 4 {
		t.Fatalf("status after signed offline import = %+v", status)
	}
	historyID := status.History[0].ID
	entry, err := env.st.GetRuleFeedHistory(t.Context(), historyID)
	if err != nil {
		t.Fatalf("GetRuleFeedHistory: %v", err)
	}
	if entry.SignedEnvelope != string(envelope) || entry.Sequence != 4 {
		t.Fatalf("signed offline history entry = %+v", entry)
	}
	audits := queryAuditLogsAPI(t, env.ts.URL, "action=rule_catalog.import&limit=10")
	if len(audits.AuditLogs) == 0 || audits.AuditLogs[0].Result != store.AuditResultSuccess {
		t.Fatalf("signed offline import audit = %+v", audits.AuditLogs)
	}

	// Lower signed sequences and tampered signatures are rejected without
	// changing the catalog or triggering a deployment.
	deploysBefore := env.deployer.requestCount()
	older := env.signer.envelope(t, 3, []apiFeedRule{rule})
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		string(older),
		nil,
	)
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "sequence") {
		t.Fatalf("older signed rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	tampered := []byte(strings.Replace(string(envelope), rule.ID, "signed.offline.rulX", 1))
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		string(tampered),
		nil,
	)
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "signature") {
		t.Fatalf("tampered signed rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != deploysBefore {
		t.Fatalf("failed signed imports changed deployer count: got %d want %d",
			env.deployer.requestCount(), deploysBefore)
	}

	// Signed offline import without a configured public key fails closed.
	noKeyEnv := newAPIRuleFeedEnv(t, func(options *Options) {
		options.RuleFeed.PublicKeys = nil
	})
	noKeyEnvelope := noKeyEnv.signer.envelope(t, 1, []apiFeedRule{rule})
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		noKeyEnv.ts.URL+"/api/v1/rule-catalog",
		string(noKeyEnvelope),
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable ||
		!strings.Contains(string(body), "公钥") {
		t.Fatalf("signed import without public key = %d, body = %s", resp.StatusCode, body)
	}

	// A newer online feed can be rolled back to the retained signed offline
	// snapshot; the stored envelope is re-verified and the accepted sequence
	// watermark is preserved.
	env.setFeed(5, apiFeedTestRule("feed.online.rule", 1, true))
	code, checkBody := checkRuleFeed(t, env.ts.URL)
	if code != http.StatusOK {
		t.Fatalf("online check after signed import = %d, body = %s", code, checkBody)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rule-feed/rollback",
		`{"history_id":"`+historyID+`"}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback to signed offline history = %d, body = %s", resp.StatusCode, body)
	}
	rolled := decodeJSON[struct {
		Status struct {
			CurrentSequence int64 `json:"current_sequence"`
			ActiveSequence  int64 `json:"active_sequence"`
		} `json:"status"`
	}](t, body)
	if rolled.Status.CurrentSequence != 5 || rolled.Status.ActiveSequence != 4 {
		t.Fatalf("rolled status after signed rollback = %+v", rolled.Status)
	}
	_, catalogBody := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	catalog := decodeJSON[ruleCatalogResponse](t, catalogBody)
	if catalog.RuleCount != 1 || catalog.Package.Rules[0].ID != rule.ID {
		t.Fatalf("catalog after signed offline rollback = %+v", catalog)
	}
}

func TestRuleCatalogSignedShapeDetectionKeepsLegacyErrors(t *testing.T) {
	t.Parallel()
	env := newAPIRuleFeedEnv(t, nil)
	body, err := json.Marshal(map[string]any{
		"schema_version": 2,
		"rules":          []any{},
	})
	if err != nil {
		t.Fatalf("marshal invalid package: %v", err)
	}
	resp, response := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		string(body),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid minimal package = %d, body = %s", resp.StatusCode, response)
	}
}
