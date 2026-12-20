package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	rules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

func TestRulePolicyDefaultAndCustomRuleLifecycle(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	fixture := importRuleFixture(t, env.ts.URL)

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-policy", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rule-policy = %d, body = %s", resp.StatusCode, body)
	}
	current := decodeJSON[rulePolicyResponse](t, body)
	if current.SchemaVersion != ruleconfig.SchemaVersion ||
		!current.DefaultPolicy.WAF.Common.Enabled ||
		current.DefaultPolicy.WAF.Common.BlockLevel != "medium" ||
		!current.DefaultPolicy.WAF.Vuln.Enabled ||
		len(current.CustomRules) != 0 {
		t.Fatalf("initial rule policy = %+v", current)
	}

	defaultPolicyJSON := `{
	  "waf": {
	    "common": {"enabled": true, "block_level": "high", "family_overrides": {"sqli": false}},
	    "vuln": {"enabled": true, "family_overrides": {"scanner": false}, "rule_overrides": {}}
	  }
	}`
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		defaultPolicyJSON,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT default policy = %d, body = %s", resp.StatusCode, body)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("PUT default policy missing ETag")
	}
	updated := decodeJSON[ruleconfig.DefaultPolicy](t, body)
	if updated.WAF.Common.BlockLevel != "high" ||
		updated.WAF.Common.FamilyOverrides["sqli"] != false ||
		updated.WAF.Vuln.FamilyOverrides["scanner"] != false {
		t.Fatalf("updated default policy = %+v", updated)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer request count = %d, want 2", env.deployer.requestCount())
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		`{"waf":{"vuln":{"rule_overrides":{"not.a.rule":false}}}}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "not.a.rule") {
		t.Fatalf("invalid default policy = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatal("invalid default policy triggered a deployer request")
	}

	ruleJSON := `{
	  "name": "Custom SQL",
	  "family": "sqli",
	  "confidence": "high",
	  "matcher": "regex",
	  "patterns": ["union\\s+select"],
	  "requires": null,
	  "keys": [],
	  "fields": ["path", "query"],
	  "status": 418,
	  "default_enabled": true,
	  "default_mode": "observe"
	}`
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		ruleJSON,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST custom rule = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeJSON[rules.CustomRule](t, body)
	if !strings.HasPrefix(created.ID, "custom_") ||
		created.Status != 418 ||
		created.DefaultMode != rules.RuleModeObserve ||
		!created.DefaultEnabled {
		t.Fatalf("created custom rule = %+v", created)
	}
	if resp.Header.Get("Location") != "/api/v1/custom-rules/"+created.ID {
		t.Fatalf("Location = %q", resp.Header.Get("Location"))
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/custom-rules",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET custom-rules = %d, body = %s", resp.StatusCode, body)
	}
	listed := decodeJSON[[]rules.CustomRule](t, body)
	if len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("listed custom rules = %+v", listed)
	}

	created.Status = 451
	created.DefaultMode = rules.RuleModeBlock
	updateBody := mustMarshalJSON(t, created)
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/custom-rules/"+created.ID,
		string(updateBody),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT custom rule = %d, body = %s", resp.StatusCode, body)
	}
	updatedRule := decodeJSON[rules.CustomRule](t, body)
	if updatedRule.Status != 451 || updatedRule.DefaultMode != rules.RuleModeBlock {
		t.Fatalf("updated custom rule = %+v", updatedRule)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		`{"id":`+fmt.Sprintf("%q", fixture.SortedRules()[0].ID)+`,"family":"sqli","confidence":"high","matcher":"regex","patterns":["x"],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"observe"}`,
		nil,
	)
	if resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(body), fixture.SortedRules()[0].ID) {
		t.Fatalf("catalog collision status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		`{"family":"sqli","confidence":"high","matcher":"regex","patterns":["["],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"observe"}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid regex status = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/custom-rules/"+created.ID,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE custom rule = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-policy", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rule-policy after delete = %d, body = %s", resp.StatusCode, body)
	}
	afterDelete := decodeJSON[rulePolicyResponse](t, body)
	if len(afterDelete.CustomRules) != 0 {
		t.Fatalf("custom rules after delete = %+v", afterDelete.CustomRules)
	}
}

func TestCustomRuleIDAllowedWhenRuntimeCatalogEmpty(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		`{"id":"custom.empty.catalog","family":"sqli","confidence":"high","matcher":"regex","patterns":["union\\s+select"],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"observe"}`,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("custom rule with empty runtime catalog = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeJSON[rules.CustomRule](t, body)
	if created.ID != "custom.empty.catalog" {
		t.Fatalf("created custom rule = %+v", created)
	}
}

func TestCustomRuleEngineValidationAndOnlineTest(t *testing.T) {
	t.Parallel()

	rejecting := newTestAPIEnv(t, func(options *Options) {
		options.WAFEvalPath = writeFailingTestWAFEval(t, "vendor pattern rejected by Vectorscan")
	})
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		rejecting.ts.URL+"/api/v1/custom-rules",
		`{"id":"custom.rejected","family":"sqli","confidence":"high","matcher":"regex","patterns":["union\\s+select"],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"block"}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(body), "vendor pattern rejected by Vectorscan") {
		t.Fatalf("engine-rejected custom rule = %d, body = %s", resp.StatusCode, body)
	}
	if rejecting.deployer.requestCount() != 0 {
		t.Fatal("engine-rejected custom rule reached the deployer")
	}

	accepting := newTestAPIEnv(t, func(options *Options) {
		options.WAFEvalPath = writeTestWAFEval(t, `{"ok":true,"action":"block","status":429,"stage":7,"would_block":1,"internal_error":0,"allowlisted":0,"bypass_mask":0,"rule_id":"custom.testable","family":"sqli","field":"query","confidence":2,"confidence_name":"high","offset":4,"bytes_inspected":20,"bytes_forwarded_before_block":0,"decode_path":["url"]}`)
	})
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		accepting.ts.URL+"/api/v1/custom-rule-test",
		`{
		  "rule": {
		    "id": "custom.testable",
		    "family": "sqli",
		    "confidence": "high",
		    "matcher": "regex",
		    "patterns": ["union\\s+select"],
		    "requires": null,
		    "keys": [],
		    "fields": ["query"],
		    "status": 429,
		    "default_enabled": true,
		    "default_mode": "block"
		  },
		  "test_request": "GET /?q=union%20select HTTP/1.1\r\nHost: example.com\r\n\r\n"
		}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST custom-rule test = %d, body = %s", resp.StatusCode, body)
	}
	result := decodeJSON[struct {
		RuleID   string `json:"rule_id"`
		Matched  bool   `json:"matched"`
		Decision struct {
			Action string `json:"action"`
			Status int    `json:"status"`
		} `json:"decision"`
	}](t, body)
	if result.RuleID != "custom.testable" || !result.Matched ||
		result.Decision.Action != "block" || result.Decision.Status != 429 {
		t.Fatalf("custom-rule test result = %+v", result)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		accepting.ts.URL+"/api/v1/custom-rule-test",
		`{"rule":{"family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"block"},"test_request":"not-http"}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid custom-rule test request = %d, body = %s", resp.StatusCode, body)
	}

	unavailable := newTestAPIEnv(t, func(options *Options) {
		options.WAFEvalPath = ""
	})
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		unavailable.ts.URL+"/api/v1/custom-rules",
		`{"id":"custom.no-eval","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"requires":null,"keys":[],"fields":["query"],"status":403,"default_enabled":true,"default_mode":"block"}`,
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("custom rule without waf-eval = %d, body = %s", resp.StatusCode, body)
	}
}

func TestSiteCustomRuleReferenceValidationAndDeleteGuard(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	unknownSiteConfig := `{
	  "listener_ids": ["listener_web"],
	  "host": "ref.example",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]},
	  "policy": {
	    "waf": {"vuln": {"custom_rules": [{"rule_id": "custom.missing"}]}}
	  }
	}`
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "ref.example", unknownSiteConfig),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(body), "custom.missing") {
		t.Fatalf("unknown custom ref = %d, body = %s", resp.StatusCode, body)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		`{"id":"custom.ref","family":"sqli","confidence":"high","matcher":"regex","patterns":["union"],"requires":null,"keys":[],"fields":["query"],"status":429,"default_enabled":true,"default_mode":"observe"}`,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST custom rule = %d, body = %s", resp.StatusCode, body)
	}

	siteConfig := `{
	  "listener_ids": ["listener_web"],
	  "host": "ref.example",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]},
	  "policy": {
	    "mode": "enforce",
	    "waf": {
	      "vuln": {
	        "custom_rules": [{"rule_id": "custom.ref", "enabled": true, "mode": "block"}]
	      }
	    }
	  }
	}`
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "ref.example", siteConfig),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site with custom ref = %d, body = %s", resp.StatusCode, body)
	}
	createdSite := decodeJSON[siteResponse](t, body)
	siteETag := resp.Header.Get("ETag")
	if len(createdSite.Policy.WAF.Vuln.CustomRules) != 1 ||
		createdSite.Policy.WAF.Vuln.CustomRules[0].RuleID != "custom.ref" ||
		createdSite.Policy.WAF.Vuln.CustomRules[0].Mode == nil ||
		*createdSite.Policy.WAF.Vuln.CustomRules[0].Mode != "block" {
		t.Fatalf("site custom refs = %+v", createdSite.Policy.WAF.Vuln.CustomRules)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/custom-rules/custom.ref",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(body), "ref.example") {
		t.Fatalf("DELETE referenced custom rule = %d, body = %s", resp.StatusCode, body)
	}

	withoutRefs := strings.Replace(siteConfig, `"custom_rules": [{"rule_id": "custom.ref", "enabled": true, "mode": "block"}]`, `"custom_rules": []`, 1)
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+createdSite.ID,
		withoutRefs,
		map[string]string{"If-Match": siteETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site removing custom ref = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/custom-rules/custom.ref",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE unreferenced custom rule = %d, body = %s", resp.StatusCode, body)
	}
}

func TestRulePolicyFullDefaultPolicySections(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	defaultPolicy := sitepolicy.Default()
	defaultPolicy.Mode = sitepolicy.ModeEnforce
	defaultPolicy.FailMode = sitepolicy.FailModeClosed
	defaultPolicy.HTTP.Enabled = true
	defaultPolicy.HTTP.MaxURLBytes = 4096
	defaultPolicy.HTTP.AllowedMethods = []string{"GET", "POST"}
	defaultPolicy.Allowlist.Enabled = true
	defaultPolicy.Allowlist.Rules = []sitepolicy.AllowlistRule{{
		ID:         "allow-1",
		CIDR:       "10.0.0.0/8",
		Path:       sitepolicy.PathSelector{Type: "any"},
		Methods:    []string{},
		ExpiresAt:  nil,
		BypassMask: 0,
		Enabled:    true,
	}}
	defaultPolicy.Geo.Enabled = true
	defaultPolicy.Geo.Countries = []string{"CN"}
	defaultPolicy.CC.Enabled = true
	defaultPolicy.CC.Rules = []sitepolicy.CCRule{{
		ID:            "cc-1",
		Path:          sitepolicy.PathSelector{Type: "any"},
		Key:           "ip",
		Threshold:     100,
		WindowSeconds: 60,
		Action:        "block",
		Status:        429,
		ExpiresAt:     nil,
		Enabled:       true,
	}}
	defaultPolicy.WAF.Body.Mode = sitepolicy.BodyModeHeaderOnly
	defaultPolicy.WAF.Body.StreamForward = false
	payload, err := json.Marshal(defaultPolicy)
	if err != nil {
		t.Fatalf("marshal default policy: %v", err)
	}
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		string(payload),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT full default policy = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[ruleconfig.DefaultPolicy](t, body)
	if updated.Mode != sitepolicy.ModeEnforce ||
		updated.FailMode != sitepolicy.FailModeClosed ||
		!updated.HTTP.Enabled ||
		updated.HTTP.MaxURLBytes != 4096 ||
		!updated.Allowlist.Enabled ||
		len(updated.Allowlist.Rules) != 1 ||
		!updated.Geo.Enabled ||
		len(updated.Geo.Countries) != 1 ||
		!updated.CC.Enabled ||
		len(updated.CC.Rules) != 1 ||
		updated.WAF.Body.Mode != sitepolicy.BodyModeHeaderOnly {
		t.Fatalf("updated full default policy = %+v", updated)
	}
	if env.deployer.requestCount() != 1 {
		t.Fatalf("deployer request count = %d, want 1", env.deployer.requestCount())
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-policy", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rule-policy = %d, body = %s", resp.StatusCode, body)
	}
	stored := decodeJSON[rulePolicyResponse](t, body)
	if stored.DefaultPolicy.Mode != sitepolicy.ModeEnforce ||
		!stored.DefaultPolicy.Allowlist.Enabled ||
		len(stored.DefaultPolicy.CC.Rules) != 1 {
		t.Fatalf("stored full default policy = %+v", stored.DefaultPolicy)
	}

	invalid := sitepolicy.Default()
	invalid.Allowlist.Enabled = true
	invalid.Allowlist.Rules = []sitepolicy.AllowlistRule{{
		ID:      "bad",
		CIDR:    "not-a-cidr",
		Path:    sitepolicy.PathSelector{Type: "any"},
		Methods: []string{},
		Enabled: true,
	}}
	invalidPayload, err := json.Marshal(invalid)
	if err != nil {
		t.Fatalf("marshal invalid policy: %v", err)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		string(invalidPayload),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT invalid allowlist = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 1 {
		t.Fatal("invalid default policy triggered a deployer request")
	}
}
