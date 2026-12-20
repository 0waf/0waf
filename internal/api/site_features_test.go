package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestSiteCustomConfigAndNginxConfigEndpoints(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	catalog := importRuleFixture(t, env.ts.URL)
	ruleID := ""
	for _, rule := range catalog.Rules {
		if rule.ID == "test.rule.scanner.ua" {
			ruleID = rule.ID
			break
		}
	}
	if ruleID == "" {
		t.Fatal("fixture scanner rule is missing")
	}
	configJSON := fmt.Sprintf(`{
	  "schema_version": 1,
	  "listener_ids": ["listener_web"],
	  "host": "features.example",
	  "custom_config": "add_header X-Feature yes always;\nlocation /health { return 200; }",
	  "upstream": {
	    "algorithm": "round_robin",
	    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
	  },
	  "policy": {
	    "mode": "enforce",
	    "waf": {
	      "common": {
	        "enabled": true,
	        "block_level": "medium",
	        "family_overrides": {"sqli": false}
	      },
	      "vuln": {
	        "enabled": true,
	        "family_overrides": {"scanner": false},
	        "rule_overrides": {%q: false}
	      }
	    }
	  }
	}`, ruleID)

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "features.example", configJSON),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeJSON[siteResponse](t, body)
	etag := resp.Header.Get("ETag")
	if created.CustomConfig != "add_header X-Feature yes always;\nlocation /health { return 200; }" {
		t.Fatalf("created custom_config = %q", created.CustomConfig)
	}
	if created.Policy.WAF.Common.FamilyOverrides["sqli"] != false ||
		created.Policy.WAF.Vuln.FamilyOverrides["scanner"] != false ||
		created.Policy.WAF.Vuln.RuleOverrides[ruleID] != false {
		t.Fatalf("created policy overrides = %+v", created.Policy.WAF)
	}
	applied := readAppliedConfig(t, env)
	for _, want := range []string{
		"server_name features.example;",
		"# Custom site configuration",
		"add_header X-Feature yes always;",
		"location /health { return 200; }",
	} {
		if !strings.Contains(applied, want) {
			t.Fatalf("applied site config missing %q:\n%s", want, applied)
		}
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+created.ID+"/nginx-config",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET active nginx config = %d, body = %s", resp.StatusCode, body)
	}
	active := decodeJSON[siteNginxConfigResponse](t, body)
	if active.SiteID != created.ID || active.Revision != 1 ||
		active.Filename != created.ID+".conf" ||
		!strings.HasPrefix(active.SHA256, "sha256:") {
		t.Fatalf("active nginx config metadata = %+v", active)
	}
	for _, want := range []string{
		"server_name features.example;",
		"proxy_set_header Host $host;",
		"waf_policy_revision 1;",
		"add_header X-Feature yes always;",
	} {
		if !strings.Contains(active.Content, want) {
			t.Fatalf("active nginx config missing %q:\n%s", want, active.Content)
		}
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		t.Fatalf("decode config JSON: %v", err)
	}
	raw["custom_config"] = "add_header X-Updated yes always;"
	policy := raw["policy"].(map[string]any)
	waf := policy["waf"].(map[string]any)
	waf["common"].(map[string]any)["family_overrides"] = map[string]any{}
	waf["vuln"].(map[string]any)["family_overrides"] = map[string]any{}
	waf["vuln"].(map[string]any)["rule_overrides"] = map[string]any{}
	updatedJSON, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("marshal update: %v", err)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+created.ID,
		string(updatedJSON),
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	if updated.ActiveRevision != 2 || updated.CustomConfig != "add_header X-Updated yes always;" {
		t.Fatalf("updated site = %+v", updated)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+created.ID+"/nginx-config",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET updated nginx config = %d, body = %s", resp.StatusCode, body)
	}
	currentConfig := decodeJSON[siteNginxConfigResponse](t, body)
	if currentConfig.Revision != 2 ||
		!strings.Contains(currentConfig.Content, "add_header X-Updated yes always;") ||
		strings.Contains(currentConfig.Content, "X-Feature") ||
		!strings.Contains(currentConfig.Content, "waf_policy_revision 2;") {
		t.Fatalf("updated nginx config = %+v", currentConfig)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+created.ID+"/revisions/1/nginx-config",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET revision 1 nginx config = %d, body = %s", resp.StatusCode, body)
	}
	oldConfig := decodeJSON[siteNginxConfigResponse](t, body)
	if oldConfig.Revision != 1 ||
		!strings.Contains(oldConfig.Content, "add_header X-Feature yes always;") ||
		!strings.Contains(oldConfig.Content, "waf_policy_revision 1;") {
		t.Fatalf("revision 1 nginx config = %+v", oldConfig)
	}

	resp, _ = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/site_missing/nginx-config",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing site nginx config status = %d, want 404", resp.StatusCode)
	}
	resp, _ = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+created.ID+"/revisions/bad/nginx-config",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad revision nginx config status = %d, want 400", resp.StatusCode)
	}
}

func TestSitePolicyRejectsUnknownFamilyAndRuleOverrides(t *testing.T) {
	t.Parallel()

	base := `{
	  "listener_ids": [],
	  "host": "overrides.example",
	  "upstream": {
	    "servers": [{"address": "127.0.0.1:9000"}]
	  },
	  "policy": {
	    "waf": %s
	  }
	}`
	tests := []struct {
		name string
		waf  string
		want []string
	}{
		{
			name: "unknown common family",
			waf:  `{"common":{"family_overrides":{"not_a_family":false}}}`,
			want: []string{"waf.common.family_overrides", "not_a_family"},
		},
		{
			name: "vuln-only common family",
			waf:  `{"common":{"family_overrides":{"xxe":false}}}`,
			want: []string{"waf.common.family_overrides", "xxe"},
		},
		{
			name: "unknown vuln family",
			waf:  `{"vuln":{"family_overrides":{"not_a_family":false}}}`,
			want: []string{"waf.vuln.family_overrides", "not_a_family"},
		},
		{
			name: "unknown vuln rule",
			waf:  `{"vuln":{"rule_overrides":{"not.a.rule":false}}}`,
			want: []string{"waf.vuln.rule_overrides", "not.a.rule"},
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := newTestAPIEnv(t, nil)
			resp, body := doJSONRequest(
				t,
				http.MethodPost,
				env.ts.URL+"/api/v1/sites",
				siteCreateBody(t, "overrides.example", fmt.Sprintf(base, tt.waf)),
				nil,
			)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
			}
			for _, want := range tt.want {
				if !strings.Contains(string(body), want) {
					t.Fatalf("error body %s missing %q", body, want)
				}
			}
			if env.deployer.requestCount() != 0 {
				t.Fatalf("invalid site triggered deployer requests: %d", env.deployer.requestCount())
			}
		})
	}
}

func TestSiteCustomConfigValidationAtAPI(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		value string
		want  string
	}{
		{name: "unbalanced braces", value: "location /x { return 200;", want: "unbalanced braces"},
		{name: "unterminated quote", value: `add_header X "bad;`, want: "unterminated quote"},
		{name: "control byte", value: "add_header X 1\x00;", want: "control byte"},
	}
	for _, tt := range cases {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := newTestAPIEnv(t, nil)
			encoded, err := json.Marshal(tt.value)
			if err != nil {
				t.Fatalf("marshal custom_config: %v", err)
			}
			configJSON := fmt.Sprintf(`{
			  "listener_ids": [],
			  "host": "invalid-config.example",
			  "custom_config": %s,
			  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
			}`, encoded)
			resp, body := doJSONRequest(
				t,
				http.MethodPost,
				env.ts.URL+"/api/v1/sites",
				siteCreateBody(t, "invalid-config.example", configJSON),
				nil,
			)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), "custom_config") ||
				!strings.Contains(string(body), tt.want) {
				t.Fatalf("error body %s missing custom_config/%s", body, tt.want)
			}
		})
	}
}
