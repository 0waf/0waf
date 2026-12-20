package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

func TestRuleCatalogImportReplacesRuntimeCatalog(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial GET rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	var initial ruleCatalogResponse
	if err := json.Unmarshal(body, &initial); err != nil {
		t.Fatalf("decode initial rule catalog: %v", err)
	}
	if initial.Imported ||
		initial.SchemaVersion != ruledata.SchemaVersion ||
		initial.RuleCount != 0 ||
		len(initial.Package.Rules) != 0 ||
		initial.RulesetVersion != ruledata.EmptyCatalog().RulesetVersion ||
		len(initial.SHA256) != 64 ||
		resp.Header.Get("ETag") == "" {
		t.Fatalf("initial rule catalog = %+v headers=%v", initial, resp.Header)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rules with empty catalog = %d, body = %s", resp.StatusCode, body)
	}
	var emptyContract ruleCatalogTestContract
	if err := json.Unmarshal(body, &emptyContract); err != nil {
		t.Fatalf("decode empty rules contract: %v", err)
	}
	if len(emptyContract.Vuln) != 0 ||
		len(emptyContract.Common) == 0 ||
		len(emptyContract.Families) == 0 {
		t.Fatalf("empty rules contract = %+v", emptyContract)
	}

	for _, invalid := range []string{
		`{"schema_version":2,"rules":[]}`,
		`{"schema_version":1,"rules":[` +
			`{"id":"dup.rule","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"]},` +
			`{"id":"dup.rule","family":"xss","confidence":"low","matcher":"literal","patterns":["y"],"fields":["body"]}]}`,
	} {
		resp, body = doJSONRequest(
			t,
			http.MethodPut,
			env.ts.URL+"/api/v1/rule-catalog",
			invalid,
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid rule catalog import = %d, body = %s", resp.StatusCode, body)
		}
	}
	if env.deployer.requestCount() != 0 {
		t.Fatalf("invalid catalog import triggered %d deployer requests", env.deployer.requestCount())
	}

	packageJSON, fixture := readRuleFixturePackage(t)
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		string(packageJSON),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	var imported ruleCatalogResponse
	if err := json.Unmarshal(body, &imported); err != nil {
		t.Fatalf("decode imported rule catalog: %v", err)
	}
	if !imported.Imported ||
		imported.RuleCount != len(fixture.Rules) ||
		len(imported.Package.Rules) != len(fixture.Rules) ||
		len(imported.SHA256) != 64 ||
		resp.Header.Get("ETag") == "" {
		t.Fatalf("imported rule catalog = %+v headers=%v", imported, resp.Header)
	}
	record, err := env.st.GetRuntimeRuleCatalog(t.Context())
	if err != nil || record.SHA256 != imported.SHA256 {
		t.Fatalf("stored runtime catalog = %+v err=%v", record, err)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET rules after import = %d, body = %s", resp.StatusCode, body)
	}
	var contract ruleCatalogTestContract
	if err := json.Unmarshal(body, &contract); err != nil {
		t.Fatalf("decode rules contract: %v", err)
	}
	if len(contract.Vuln) != len(fixture.Rules) {
		t.Fatalf("rules contract vuln = %+v", contract.Vuln)
	}
	for i, rule := range fixture.SortedRules() {
		if contract.Vuln[i].ID != rule.ID {
			t.Fatalf("vuln rule %d = %q, want %q", i, contract.Vuln[i].ID, rule.ID)
		}
	}

	// Default policy validation now uses the imported runtime catalog.
	firstID := fixture.SortedRules()[0].ID
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		fmt.Sprintf(
			`{"waf":{"vuln":{"enabled":true,"family_overrides":{},"rule_overrides":{%q:false}}}}`,
			firstID,
		),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT default policy referencing imported rule = %d, body = %s", resp.StatusCode, body)
	}

	// Replacing the catalog with one that invalidates the active default
	// policy must fail without persisting the new catalog.
	deploysBefore := env.deployer.requestCount()
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		`{"schema_version":1,"rules":[{"id":"other.rule","family":"xss","confidence":"high","matcher":"literal","patterns":["x"],"fields":["body"]}]}`,
		nil,
	)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), firstID) {
		t.Fatalf("incompatible catalog import = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != deploysBefore {
		t.Fatal("failed catalog import triggered a deployer apply")
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil)
	if err := json.Unmarshal(body, &imported); err != nil {
		t.Fatalf("decode rule catalog after failed import: %v", err)
	}
	if !imported.Imported ||
		imported.RuleCount != len(fixture.Rules) ||
		len(imported.Package.Rules) == 0 ||
		imported.Package.Rules[0].ID != firstID {
		t.Fatalf("runtime catalog changed after failed import: %+v", imported)
	}

	// Imported custom rule selection must also conflict with runtime catalog IDs.
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/custom-rules",
		fmt.Sprintf(
			`{"id":%q,"family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"],"keys":[]}`,
			firstID,
		),
		nil,
	)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), firstID) {
		t.Fatalf("custom rule colliding with imported catalog = %d, body = %s", resp.StatusCode, body)
	}

	// Clearing runtime overrides allows importing an empty catalog again.
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-policy/default",
		`{"waf":{"vuln":{"enabled":true,"family_overrides":{},"rule_overrides":{}}}}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT default policy with empty overrides = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/rule-catalog",
		`{"schema_version":1,"rules":[]}`,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT empty rule-catalog = %d, body = %s", resp.StatusCode, body)
	}
	var cleared ruleCatalogResponse
	if err := json.Unmarshal(body, &cleared); err != nil {
		t.Fatalf("decode cleared rule catalog: %v", err)
	}
	if !cleared.Imported || cleared.RuleCount != 0 || len(cleared.Package.Rules) != 0 {
		t.Fatalf("cleared rule catalog = %+v", cleared)
	}
}
