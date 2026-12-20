package rulecatalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const validRulePackageJSON = `{
  "schema_version": 1,
  "rules": [
    {
      "id": "custom.pkg",
      "family": "sqli",
      "confidence": "high",
      "matcher": "regex",
      "patterns": ["union\\s+select"],
      "requires": null,
      "keys": [],
      "fields": ["query", "body"],
      "default_enabled": true
    }
  ]
}`

func TestParseAndMarshalRulePackage(t *testing.T) {
	t.Parallel()

	catalog, err := ParseRulePackageJSON([]byte(validRulePackageJSON))
	if err != nil {
		t.Fatalf("ParseRulePackageJSON: %v", err)
	}
	if catalog.RuleCount != 1 || len(catalog.Rules) != 1 {
		t.Fatalf("catalog count = %+v", catalog)
	}
	rule := catalog.Rules[0]
	if rule.ID != "custom.pkg" || !rule.DefaultEnabled {
		t.Fatalf("parsed rule = %+v", rule)
	}

	encoded, err := MarshalRulePackage(catalog)
	if err != nil {
		t.Fatalf("MarshalRulePackage: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode marshaled package: %v", err)
	}
	if decoded["schema_version"] != float64(1) {
		t.Fatalf("schema_version = %v", decoded["schema_version"])
	}
	rulesList, ok := decoded["rules"].([]any)
	if !ok || len(rulesList) != 1 {
		t.Fatalf("marshaled rules = %#v", decoded["rules"])
	}
	ruleObj := rulesList[0].(map[string]any)
	for _, forbidden := range []string{"source", "origin", "test_request", "builtin", "published"} {
		if _, exists := ruleObj[forbidden]; exists {
			t.Fatalf("minimal package contains %q: %s", forbidden, encoded)
		}
	}
	for _, wanted := range []string{"id", "family", "confidence", "matcher", "patterns", "requires", "keys", "fields", "default_enabled"} {
		if _, exists := ruleObj[wanted]; !exists {
			t.Fatalf("minimal package missing %q: %s", wanted, encoded)
		}
	}
	again, err := ParseRulePackageJSON(encoded)
	if err != nil {
		t.Fatalf("ParseRulePackageJSON round trip: %v", err)
	}
	againEncoded, err := MarshalRulePackage(again)
	if err != nil {
		t.Fatalf("MarshalRulePackage round trip: %v", err)
	}
	if !bytes.Equal(encoded, againEncoded) {
		t.Fatalf("rule package is not deterministic:\n%s\n%s", encoded, againEncoded)
	}
}

func TestParseRulePackageDefaultsAndSorting(t *testing.T) {
	t.Parallel()

	catalog, err := ParseRulePackageJSON([]byte(`{
	  "rules": [
	    {"id": "z.rule", "family": "xss", "confidence": "low", "matcher": "literal", "patterns": ["<script>"], "fields": ["body"]},
	    {"id": "a.rule", "family": "sqli", "confidence": "high", "matcher": "literal", "patterns": ["union"], "fields": ["query"], "default_enabled": false}
	  ]
	}`))
	if err != nil {
		t.Fatalf("ParseRulePackageJSON defaults: %v", err)
	}
	if len(catalog.Rules) != 2 || catalog.Rules[0].ID != "a.rule" || catalog.Rules[1].ID != "z.rule" {
		t.Fatalf("sorted rules = %+v", catalog.Rules)
	}
	if catalog.Rules[0].DefaultEnabled || !catalog.Rules[1].DefaultEnabled {
		t.Fatalf("default enabled values = %+v", catalog.Rules)
	}
	if catalog.Rules[0].Keys == nil || catalog.Rules[0].Requires != nil {
		t.Fatalf("optional field defaults = %+v", catalog.Rules[0])
	}
	if !strings.HasPrefix(catalog.RulesetVersion, "sha256:") || len(catalog.RulesetVersion) != 7+64 {
		t.Fatalf("ruleset version = %q", catalog.RulesetVersion)
	}
}

func TestParseRulePackageRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
		want string
	}{
		{name: "missing rules", body: `{"schema_version":1}`, want: "rules is required"},
		{name: "bad schema", body: `{"schema_version":2,"rules":[{"id":"a","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"]}]}`, want: "schema_version"},
		{name: "unknown field", body: `{"rules":[{"id":"a","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"],"source":"x"}]}`, want: "unknown field"},
		{name: "duplicate id", body: `{"rules":[{"id":"a","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"]},{"id":"a","family":"sqli","confidence":"high","matcher":"literal","patterns":["y"],"fields":["query"]}]}`, want: "duplicates rule ID"},
		{name: "bad regex", body: `{"rules":[{"id":"a","family":"sqli","confidence":"high","matcher":"regex","patterns":["["],"fields":["query"]}]}`, want: "not a valid regex"},
		{name: "missing fields", body: `{"rules":[{"id":"a","family":"sqli","confidence":"high","matcher":"literal","patterns":["x"]}]}`, want: "fields is required"},
		{name: "unknown family", body: `{"rules":[{"id":"a","family":"bogus","confidence":"high","matcher":"literal","patterns":["x"],"fields":["query"]}]}`, want: "unrecognized family"},
	}
	for _, test := range cases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseRulePackageJSON([]byte(test.body))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ParseRulePackageJSON error = %v, want substring %q", err, test.want)
			}
		})
	}
}

func TestParseRulePackageAcceptsEmptyAndFixture(t *testing.T) {
	t.Parallel()

	emptyData, err := os.ReadFile(
		filepath.Join("..", "..", "rules", "testdata", "empty-rule-package.json"),
	)
	if err != nil {
		t.Fatalf("read empty rule package fixture: %v", err)
	}
	empty, err := ParseRulePackageJSON(emptyData)
	if err != nil {
		t.Fatalf("ParseRulePackageJSON(empty fixture): %v", err)
	}
	if empty.RuleCount != 0 || len(empty.Rules) != 0 ||
		empty.RulesetVersion != ComputeRulesetVersion(nil) {
		t.Fatalf("empty package catalog = %+v", empty)
	}
	encoded, err := MarshalRulePackage(empty)
	if err != nil {
		t.Fatalf("MarshalRulePackage(empty): %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("decode marshaled empty package: %v", err)
	}
	if string(bytes.TrimSpace(raw["rules"])) != "[]" {
		t.Fatalf("marshaled empty rules = %s, want []", raw["rules"])
	}

	fixtureData, err := os.ReadFile(
		filepath.Join("..", "..", "rules", "testdata", "rule-package.json"),
	)
	if err != nil {
		t.Fatalf("read rule package fixture: %v", err)
	}
	fixture, err := ParseRulePackageJSON(fixtureData)
	if err != nil {
		t.Fatalf("ParseRulePackageJSON(fixture): %v", err)
	}
	if fixture.RuleCount != 8 || len(fixture.Rules) != 8 {
		t.Fatalf("fixture package count = %+v", fixture)
	}
	if !slices.IsSortedFunc(fixture.Rules, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	}) {
		t.Fatal("fixture rule package is not sorted by ID")
	}
	again, err := MarshalRulePackage(fixture)
	if err != nil {
		t.Fatalf("MarshalRulePackage(fixture): %v", err)
	}
	reparsed, err := ParseRulePackageJSON(again)
	if err != nil {
		t.Fatalf("ParseRulePackageJSON(fixture round trip): %v", err)
	}
	if reparsed.RulesetVersion != fixture.RulesetVersion ||
		reparsed.RuleCount != fixture.RuleCount {
		t.Fatalf("fixture package round trip = %+v", reparsed)
	}
}
