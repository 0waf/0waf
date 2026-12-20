package publish_test

import (
	"reflect"
	"testing"

	"github.com/0waf/0waf/pkg/pack"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

func TestPreviewUsesProvidedRuntimeRuleCatalog(t *testing.T) {
	t.Parallel()

	catalog, err := ruledata.ParseRulePackageJSON([]byte(`{
	  "schema_version": 1,
	  "rules": [{
	    "id": "imported.catalog-rule",
	    "family": "sqli",
	    "confidence": "high",
	    "matcher": "literal",
	    "patterns": ["imported-token"],
	    "requires": null,
	    "keys": [],
	    "fields": ["query"],
	    "default_enabled": true
	  }]
	}`))
	if err != nil {
		t.Fatalf("ParseRulePackageJSON: %v", err)
	}
	input := validInput(t)
	input.Policy.WAF.Vuln.Enabled = true
	input.RuleCatalog = &catalog
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview with provided catalog: %v", err)
	}
	sections := decodePublishV2Sections(t, plan.PackBytes)
	rulesSection, _ := findPublishSection(t, sections, pack.SectionTypeVulnRules)
	got := decodePublishVulnRuleIDs(t, rulesSection.payload)
	want := []string{"imported.catalog-rule"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("emitted vuln rule IDs = %v, want %v", got, want)
	}
}
