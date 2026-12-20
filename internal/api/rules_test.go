package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

type ruleCatalogTestCommon struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Family      string `json:"family"`
	FamilyName  string `json:"family_name"`
	Description string `json:"description"`
}

type ruleCatalogTestVuln struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Family         string   `json:"family"`
	FamilyName     string   `json:"family_name"`
	Confidence     string   `json:"confidence"`
	Matcher        string   `json:"matcher"`
	Fields         []string `json:"fields"`
	DefaultEnabled bool     `json:"default_enabled"`
	PatternPreview string   `json:"pattern_preview"`
}

type ruleCatalogTestFamily struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type ruleCatalogTestContract struct {
	Common   []ruleCatalogTestCommon `json:"common"`
	Vuln     []ruleCatalogTestVuln   `json:"vuln"`
	Families []ruleCatalogTestFamily `json:"families"`
}

func TestRulesAPIContract(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	fixture := importRuleFixture(t, env.ts.URL)
	expected := ruledata.BuildRuleCatalog(fixture)

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", nil, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/rules status = %d, body = %s", resp.StatusCode, body)
	}
	if contentType := resp.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", contentType)
	}
	if len(body) > 512<<10 {
		t.Fatalf("rule catalog response is unexpectedly large: %d bytes", len(body))
	}

	var contract ruleCatalogTestContract
	if err := json.Unmarshal(body, &contract); err != nil {
		t.Fatalf("decode rule catalog: %v", err)
	}

	if len(contract.Common) == 0 {
		t.Fatal("common rules must not be empty")
	}
	if len(contract.Common) != len(expected.Common) {
		t.Fatalf("common rules = %d, want %d", len(contract.Common), len(expected.Common))
	}
	commonByID := make(map[string]ruleCatalogTestCommon, len(contract.Common))
	for i, rule := range contract.Common {
		if i > 0 && contract.Common[i-1].ID >= rule.ID {
			t.Fatalf("common rules not sorted by ID: %q then %q", contract.Common[i-1].ID, rule.ID)
		}
		if rule.ID == "" || rule.Name == "" || rule.Name == rule.ID {
			t.Fatalf("invalid common rule entry: %+v", rule)
		}
		if len(rule.Name) > ruledata.MaxRuleDisplayNameBytes || !utf8.ValidString(rule.Name) {
			t.Fatalf("common rule %q name is invalid or too long: %q", rule.ID, rule.Name)
		}
		if !containsHanRune(rule.Name) {
			t.Errorf("common rule %q name %q has no Chinese text", rule.ID, rule.Name)
		}
		if rule.Family == "" || rule.FamilyName == "" ||
			rule.FamilyName == rule.Family || !containsHanRune(rule.FamilyName) {
			t.Errorf("common rule %q has invalid family fields: %+v", rule.ID, rule)
		}
		if rule.Description == "" || !containsHanRune(rule.Description) {
			t.Errorf("common rule %q has unreadable description %q", rule.ID, rule.Description)
		}
		if _, ok := commonByID[rule.ID]; ok {
			t.Fatalf("duplicate common rule ID %q", rule.ID)
		}
		commonByID[rule.ID] = rule
	}
	for _, rule := range expected.Common {
		if _, ok := commonByID[rule.ID]; !ok {
			t.Errorf("common rule %q missing from API response", rule.ID)
		}
	}
	union := commonByID["sqli.union"]
	if union.Name != "SQL 注入（UNION 查询）" ||
		union.Family != "sqli" ||
		union.FamilyName != "SQL 注入" {
		t.Errorf("sqli.union = %+v", union)
	}

	if len(contract.Vuln) != len(expected.Vuln) || len(contract.Vuln) != 8 {
		t.Fatalf("vuln rules = %d, want %d", len(contract.Vuln), len(expected.Vuln))
	}

	familyNames := make(map[string]string, len(contract.Families))
	for i, family := range contract.Families {
		if i > 0 && contract.Families[i-1].ID >= family.ID {
			t.Fatalf("families not sorted by ID: %q then %q", contract.Families[i-1].ID, family.ID)
		}
		if family.ID == "" || family.Name == "" || family.Name == family.ID {
			t.Fatalf("invalid family entry: %+v", family)
		}
		if !containsHanRune(family.Name) {
			t.Errorf("family %q name %q has no Chinese text", family.ID, family.Name)
		}
		if _, ok := familyNames[family.ID]; ok {
			t.Fatalf("duplicate family ID %q", family.ID)
		}
		familyNames[family.ID] = family.Name
	}
	requiredFamilies := []string{
		"sqli", "xss", "cmd_injection", "code_injection", "path_traversal",
		"file_include", "file_upload", "ssrf", "ssti", "serialization",
		"xxe", "protocol", "scanner", "ldap_injection",
	}
	for _, id := range requiredFamilies {
		if _, ok := familyNames[id]; !ok {
			t.Errorf("required family %q missing from families list", id)
		}
	}

	vulnByID := make(map[string]ruleCatalogTestVuln, len(contract.Vuln))
	for i, rule := range contract.Vuln {
		if i > 0 && contract.Vuln[i-1].ID >= rule.ID {
			t.Fatalf("vuln rules not sorted by ID: %q then %q", contract.Vuln[i-1].ID, rule.ID)
		}
		if rule.ID == "" || rule.Name == "" || rule.Name == rule.ID {
			t.Fatalf("invalid vuln rule entry: %+v", rule)
		}
		if len(rule.Name) > ruledata.MaxRuleDisplayNameBytes || !utf8.ValidString(rule.Name) {
			t.Fatalf("vuln rule %q name is invalid or too long: %q", rule.ID, rule.Name)
		}
		if !containsHanRune(rule.Name) {
			t.Errorf("vuln rule %q name %q has no Chinese text", rule.ID, rule.Name)
		}
		if rule.Family == "" || rule.FamilyName == "" ||
			rule.FamilyName == rule.Family || !containsHanRune(rule.FamilyName) {
			t.Errorf("vuln rule %q has invalid family fields: %+v", rule.ID, rule)
		}
		if familyNames[rule.Family] != rule.FamilyName {
			t.Errorf("vuln rule %q family_name = %q, families[%q] = %q",
				rule.ID, rule.FamilyName, rule.Family, familyNames[rule.Family])
		}
		if rule.Confidence == "" || rule.Matcher == "" {
			t.Errorf("vuln rule %q missing catalog metadata: %+v", rule.ID, rule)
		}
		if len(rule.Fields) == 0 {
			t.Errorf("vuln rule %q has empty fields", rule.ID)
		}
		if rule.PatternPreview == "" ||
			len(rule.PatternPreview) > ruledata.MaxPatternPreviewBytes ||
			!utf8.ValidString(rule.PatternPreview) {
			t.Errorf("vuln rule %q has invalid pattern_preview %q", rule.ID, rule.PatternPreview)
		}
		for _, r := range rule.PatternPreview {
			if unicode.IsControl(r) {
				t.Errorf("vuln rule %q pattern_preview contains control rune %U", rule.ID, r)
				break
			}
		}
		if _, ok := vulnByID[rule.ID]; ok {
			t.Fatalf("duplicate vuln rule ID %q", rule.ID)
		}
		vulnByID[rule.ID] = rule
	}

	example, ok := vulnByID["test.rule.scanner.ua"]
	if !ok {
		t.Fatal("expected fixture scanner rule is missing")
	}
	if example.Name != "扫描器规则 · User-Agent · testscanner" ||
		example.Family != "scanner" ||
		example.FamilyName != "扫描器" ||
		example.Confidence != "medium" ||
		example.Matcher != "literal_insensitive" ||
		!slices.Equal(example.Fields, []string{"user_agent"}) ||
		!example.DefaultEnabled ||
		example.PatternPreview != "testscanner" {
		t.Errorf("scanner example rule = %+v", example)
	}
	codeInjection, ok := vulnByID["test.rule.code.exec"]
	if !ok {
		t.Fatal("expected fixture code injection rule is missing")
	}
	if codeInjection.Family != "code_injection" ||
		codeInjection.FamilyName != "代码注入" ||
		!slices.Equal(codeInjection.Fields, []string{"query", "body"}) {
		t.Errorf("code injection example rule = %+v", codeInjection)
	}

	var rawTop map[string]json.RawMessage
	if err := json.Unmarshal(body, &rawTop); err != nil {
		t.Fatalf("decode raw rule catalog: %v", err)
	}
	if len(rawTop) != 3 {
		t.Fatalf("top-level JSON keys = %d, want 3", len(rawTop))
	}
	for _, key := range []string{"common", "vuln", "families"} {
		if _, ok := rawTop[key]; !ok {
			t.Errorf("missing top-level JSON key %q", key)
		}
	}
	var rawCommon []map[string]json.RawMessage
	if err := json.Unmarshal(rawTop["common"], &rawCommon); err != nil {
		t.Fatalf("decode raw common: %v", err)
	}
	assertRulesJSONKeys(t, "common[0]", rawCommon[0], []string{
		"id", "name", "family", "family_name", "description",
	})
	var rawVuln []map[string]json.RawMessage
	if err := json.Unmarshal(rawTop["vuln"], &rawVuln); err != nil {
		t.Fatalf("decode raw vuln: %v", err)
	}
	assertRulesJSONKeys(t, "vuln[0]", rawVuln[0], []string{
		"id", "name", "family", "family_name", "confidence", "matcher",
		"fields", "default_enabled", "pattern_preview",
	})
	var rawFamilies []map[string]json.RawMessage
	if err := json.Unmarshal(rawTop["families"], &rawFamilies); err != nil {
		t.Fatalf("decode raw families: %v", err)
	}
	assertRulesJSONKeys(t, "families[0]", rawFamilies[0], []string{"id", "name"})
}

func TestRulesAPIMethodNotAllowed(t *testing.T) {
	t.Parallel()

	ts := newTestServer(t)
	for _, method := range []string{
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
	} {
		resp, body := doAPIRequest(t, method, ts.URL+"/api/v1/rules", "", nil, "", nil)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/v1/rules status = %d, want 405, body = %s",
				method, resp.StatusCode, body)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			t.Errorf("%s /api/v1/rules Allow = %q, want GET", method, allow)
		}
		if contentType := resp.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/problem+json") {
			t.Errorf("%s /api/v1/rules Content-Type = %q", method, contentType)
		}
		problem := decodeProblem(t, body)
		if problem.Status != http.StatusMethodNotAllowed || problem.Instance != "/api/v1/rules" {
			t.Errorf("%s /api/v1/rules problem = %+v", method, problem)
		}
	}
}

func TestRulesAPIAuthBehavior(t *testing.T) {
	t.Parallel()

	env := newAuthTestEnv(t, AuthOptions{
		Enabled:       true,
		AdminUsername: "admin",
		PasswordHash:  testArgonHash(t, "correct-horse"),
	}, time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC))

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/rules status = %d, want 401, body = %s",
			resp.StatusCode, body)
	}
	resp, body = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/rules", "", nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /api/v1/rules status = %d, want 401, body = %s",
			resp.StatusCode, body)
	}

	cookie, session := loginAs(t, env.ts.URL, "admin", "correct-horse")
	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", cookie, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /api/v1/rules status = %d, body = %s", resp.StatusCode, body)
	}
	var contract ruleCatalogTestContract
	if err := json.Unmarshal(body, &contract); err != nil {
		t.Fatalf("decode authenticated rule catalog: %v", err)
	}
	if len(contract.Vuln) != 0 ||
		len(contract.Common) == 0 ||
		len(contract.Families) == 0 {
		t.Fatalf("authenticated rule catalog counts: common=%d vuln=%d families=%d",
			len(contract.Common), len(contract.Vuln), len(contract.Families))
	}

	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/rules",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("authenticated POST /api/v1/rules status = %d, want 405, body = %s",
			resp.StatusCode, body)
	}
}

func TestRulesAPICatalogLoadFailure(t *testing.T) {
	env := newTestAPIEnv(t, nil)
	broken := "{"
	if _, err := env.st.SaveRuntimeRuleCatalog(
		t.Context(),
		broken,
		sha256Hex([]byte(broken)),
		"",
		nil,
	); err != nil {
		t.Fatalf("SaveRuntimeRuleCatalog: %v", err)
	}

	resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rules", "", nil, "", nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("catalog failure status = %d, want 500, body = %s", resp.StatusCode, body)
	}
	if contentType := resp.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "application/problem+json") {
		t.Fatalf("catalog failure Content-Type = %q", contentType)
	}
	problem := decodeProblem(t, body)
	if problem.Status != http.StatusInternalServerError ||
		!strings.Contains(problem.Detail, "规则展示目录") {
		t.Fatalf("catalog failure problem = %+v", problem)
	}

	resp, body = doAPIRequest(t, http.MethodGet, env.ts.URL+"/api/v1/rule-catalog", "", nil, "", nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("rule-catalog failure status = %d, want 500, body = %s", resp.StatusCode, body)
	}
	problem = decodeProblem(t, body)
	if problem.Status != http.StatusInternalServerError ||
		!strings.Contains(problem.Detail, "规则目录") {
		t.Fatalf("rule-catalog failure problem = %+v", problem)
	}
}

func assertRulesJSONKeys(
	t *testing.T,
	label string,
	object map[string]json.RawMessage,
	want []string,
) {
	t.Helper()
	if len(object) != len(want) {
		t.Fatalf("%s keys = %d, want %d (%v)", label, len(object), len(want), want)
	}
	for _, key := range want {
		if _, ok := object[key]; !ok {
			t.Errorf("%s missing key %q", label, key)
		}
	}
}

func containsHanRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}
