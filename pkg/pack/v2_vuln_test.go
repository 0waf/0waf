package pack

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
)

const goldenVulnPolicyJSON = `{
  "sites": [
    {
      "id": "site_b",
      "rules": [],
      "policy": {
        "http": {"enabled": false},
        "waf": {
          "vuln": {"enabled": false, "rule_overrides": {"vendor.alpha": false}}
        }
      }
    },
    {
      "id": "site_a",
      "rules": [],
      "policy": {
        "http": {"enabled": false},
        "waf": {
          "vuln": {
            "enabled": true,
            "rule_overrides": {
              "vendor.gamma": true,
              "vendor.beta": true,
              "vendor.alpha": false
            }
          }
        }
      }
    }
  ]
}`

const (
	goldenVulnRulesPayloadHex     = "030000000c0076656e646f722e616c7068610e00636f64655f696e6a656374696f6e0203010193010510000002000500616c70686104006265746105006775617264020002006b3102006b320b0076656e646f722e6265746107007363616e6e65720102000193010802000001000e00686561646c6573736368726f6d650800283f69295e75612400000c0076656e646f722e67616d6d61040073716c69000101019301020000000100080027206f7220313d310000010002006964"
	goldenVulnOverridesPayloadHex = "010000000600736974655f61020000000c0076656e646f722e616c706861000000000b0076656e646f722e6265746101000000"
)

type decodedVulnRule struct {
	id         string
	family     string
	confidence uint8
	matcher    uint8
	flags      uint8
	mode       uint8
	status     uint16
	fieldMask  uint32
	patterns   []string
	requires   string
	keys       []string
}

type decodedVulnOverride struct {
	ruleID   string
	enabled  uint8
	mode     uint8
	reserved [2]byte
}

type decodedVulnOverrideSite struct {
	siteID    string
	overrides []decodedVulnOverride
}

func TestVulnFieldMaskMapping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		field vulnrules.Field
		want  uint32
	}{
		{vulnrules.FieldMethod, 1},
		{vulnrules.FieldTarget, 2},
		{vulnrules.FieldPath, 4},
		{vulnrules.FieldQuery, 8},
		{vulnrules.FieldQueryPair, 16},
		{vulnrules.FieldHeaderName, 32},
		{vulnrules.FieldHeaderValue, 64},
		{vulnrules.FieldCookieName, 128},
		{vulnrules.FieldCookieValue, 256},
		{vulnrules.FieldUserAgent, 512},
		{vulnrules.FieldReferer, 1024},
		{vulnrules.FieldContentType, 2048},
		{vulnrules.FieldBody, 4096},
		{vulnrules.FieldFormPair, 8192},
	}
	for _, tt := range tests {
		mask, err := vulnFieldMask([]vulnrules.Field{tt.field})
		if err != nil {
			t.Fatalf("field %q: %v", tt.field, err)
		}
		if mask != tt.want {
			t.Fatalf("field %q mask = 0x%x, want 0x%x", tt.field, mask, tt.want)
		}
	}

	all := make([]vulnrules.Field, 0, len(tests))
	var want uint32
	for _, tt := range tests {
		all = append(all, tt.field)
		want |= tt.want
	}
	mask, err := vulnFieldMask(all)
	if err != nil {
		t.Fatalf("all fields: %v", err)
	}
	if mask != want || mask != (1<<14)-1 {
		t.Fatalf("all fields mask = 0x%x, want 0x%x", mask, want)
	}

	if _, err := vulnFieldMask([]vulnrules.Field{"unknown"}); err == nil {
		t.Fatal("unknown field did not fail")
	}
}

func TestCompileV2VulnFamilyOverridesAndCommonFamilyMask(t *testing.T) {
	t.Parallel()

	doc := sitepolicy.Default()
	doc.WAF.Common.Enabled = true
	doc.WAF.Common.FamilyOverrides = map[string]bool{"sqli": false}
	doc.WAF.Vuln.Enabled = true
	doc.WAF.Vuln.FamilyOverrides = map[string]bool{"code_injection": false}
	doc.WAF.Vuln.RuleOverrides = map[string]bool{}
	policy := Policy{Sites: []Site{{ID: "site_a", Policy: &doc}}}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	artifact, stats, err := CompileV2VulnAt(policy, testVulnCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	wantStats := VulnStats{Rules: 3, Sites: 1, Overrides: 1}
	if stats != wantStats {
		t.Fatalf("vuln stats = %+v, want %+v", stats, wantStats)
	}

	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	sqliBit, ok := vulnrules.FamilyBit(vulnrules.FamilySQLi)
	if !ok {
		t.Fatal("supported sqli family has no bit")
	}
	wantMask := vulnrules.FamilyMaskAll &^ sqliBit
	if len(sites) != 1 || sites[0].commonFamilyMask != wantMask {
		t.Fatalf("site common family mask = %+v, want 0x%08x", sites, wantMask)
	}
	if len(sections) != 2 ||
		sections[0].sectionType != SectionTypeVulnRules ||
		sections[1].sectionType != SectionTypeVulnOverrides {
		t.Fatalf("sections = %+v, want vuln rules then overrides", sections)
	}
	overrideSites := decodeVulnOverridesSection(t, sections[1].payload)
	if len(overrideSites) != 1 ||
		overrideSites[0].siteID != "site_a" ||
		len(overrideSites[0].overrides) != 1 ||
		overrideSites[0].overrides[0].ruleID != "vendor.alpha" ||
		overrideSites[0].overrides[0].enabled != 0 {
		t.Fatalf("family override expansion = %+v", overrideSites)
	}

	invalidCommon := sitepolicy.Default()
	invalidCommon.WAF.Common.FamilyOverrides = map[string]bool{"not_a_family": false}
	_, err = CompileV2At(Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &invalidCommon,
	}}}, now)
	if err == nil || !strings.Contains(err.Error(), "unknown common family") {
		t.Fatalf("unknown common family error = %v", err)
	}

	invalidVulnFamily := sitepolicy.Default()
	invalidVulnFamily.WAF.Vuln.FamilyOverrides = map[string]bool{"not_a_family": false}
	_, _, err = CompileV2VulnAt(Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &invalidVulnFamily,
	}}}, testVulnCatalog(), now)
	if err == nil || !strings.Contains(err.Error(), "unknown family") {
		t.Fatalf("unknown vuln family error = %v", err)
	}
}

func TestCompileV2VulnGoldenAndDeterministic(t *testing.T) {
	t.Parallel()

	policy, err := LoadPolicy(strings.NewReader(goldenVulnPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	catalog := testVulnCatalog()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	artifact, stats, err := CompileV2VulnAt(policy, catalog, now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	wantStats := VulnStats{Rules: 3, Sites: 1, Overrides: 2}
	if stats != wantStats {
		t.Fatalf("vuln stats = %+v, want %+v", stats, wantStats)
	}

	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sites) != 2 || sites[0].id != "site_a" || sites[1].id != "site_b" {
		t.Fatalf("sites = %+v", sites)
	}
	if len(sections) != 2 {
		t.Fatalf("section count = %d, want 2", len(sections))
	}
	if sections[0].sectionType != SectionTypeVulnRules ||
		sections[1].sectionType != SectionTypeVulnOverrides {
		t.Fatalf(
			"section types = %d, %d, want %d, %d",
			sections[0].sectionType,
			sections[1].sectionType,
			SectionTypeVulnRules,
			SectionTypeVulnOverrides,
		)
	}

	rules := decodeVulnRulesSection(t, sections[0].payload)
	wantRules := []decodedVulnRule{
		{
			id:         "vendor.alpha",
			family:     "code_injection",
			confidence: vulnConfidenceHigh,
			matcher:    vulnMatcherRegex,
			flags:      vulnRuleFlagDefaultEnabled,
			mode:       vulnRuleModeBlock,
			status:     vulnBuiltinStatus,
			fieldMask:  VulnFieldMethod | VulnFieldPath | VulnFieldBody,
			patterns:   []string{"alpha", "beta"},
			requires:   "guard",
			keys:       []string{"k1", "k2"},
		},
		{
			id:         "vendor.beta",
			family:     "scanner",
			confidence: vulnConfidenceMedium,
			matcher:    vulnMatcherLiteralInsensitive,
			mode:       vulnRuleModeBlock,
			status:     vulnBuiltinStatus,
			fieldMask:  VulnFieldUserAgent | VulnFieldQuery,
			patterns:   []string{"headlesschrome"},
			requires:   "(?i)^ua$",
			keys:       []string{},
		},
		{
			id:         "vendor.gamma",
			family:     "sqli",
			confidence: vulnConfidenceLow,
			matcher:    vulnMatcherLiteral,
			flags:      vulnRuleFlagDefaultEnabled,
			mode:       vulnRuleModeBlock,
			status:     vulnBuiltinStatus,
			fieldMask:  VulnFieldTarget,
			patterns:   []string{"' or 1=1"},
			requires:   "",
			keys:       []string{"id"},
		},
	}
	if !reflect.DeepEqual(rules, wantRules) {
		t.Fatalf("vuln rules = %+v, want %+v", rules, wantRules)
	}
	if got, want := hex.EncodeToString(sections[0].payload), goldenVulnRulesPayloadHex; got != want {
		t.Fatalf("vuln rules payload = %s, want %s", got, want)
	}

	overrideSites := decodeVulnOverridesSection(t, sections[1].payload)
	wantOverrideSites := []decodedVulnOverrideSite{
		{
			siteID: "site_a",
			overrides: []decodedVulnOverride{
				{ruleID: "vendor.alpha", enabled: 0},
				{ruleID: "vendor.beta", enabled: 1},
			},
		},
	}
	if !reflect.DeepEqual(overrideSites, wantOverrideSites) {
		t.Fatalf("vuln override sites = %+v, want %+v", overrideSites, wantOverrideSites)
	}
	if got, want := hex.EncodeToString(sections[1].payload), goldenVulnOverridesPayloadHex; got != want {
		t.Fatalf("vuln overrides payload = %s, want %s", got, want)
	}

	// Catalog and site order are semantically irrelevant; the pack is sorted
	// by rule ID and is deterministic across repeated compiles.
	reversedCatalog := catalog
	reversedCatalog.Rules = append([]vulnrules.Rule(nil), catalog.Rules...)
	slices.Reverse(reversedCatalog.Rules)
	reversedPolicy := policy
	reversedPolicy.Sites = append([]Site(nil), policy.Sites...)
	slices.Reverse(reversedPolicy.Sites)
	second, secondStats, err := CompileV2VulnAt(reversedPolicy, reversedCatalog, now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt reversed: %v", err)
	}
	if secondStats != wantStats {
		t.Fatalf("reversed vuln stats = %+v, want %+v", secondStats, wantStats)
	}
	if !bytes.Equal(artifact.Bytes, second.Bytes) {
		t.Fatal("reordered catalog/policy produced different vuln pack bytes")
	}

	third, _, err := CompileV2VulnAt(policy, catalog, now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt repeat: %v", err)
	}
	if !bytes.Equal(artifact.Bytes, third.Bytes) {
		t.Fatal("repeated vuln compile produced different pack bytes")
	}
}

func TestCompileV2VulnCustomRulesAndGlobalDefaults(t *testing.T) {
	t.Parallel()

	doc := sitepolicy.Default()
	doc.Mode = sitepolicy.ModeEnforce
	doc.HTTP.Enabled = false
	// Site leaves block_level at the default medium, so the global default low
	// applies; site-level overrides win over global defaults.
	doc.WAF.Common.FamilyOverrides = map[string]bool{"xss": true}
	doc.WAF.Vuln.FamilyOverrides = map[string]bool{}
	doc.WAF.Vuln.RuleOverrides = map[string]bool{}
	modeObserve := sitepolicy.RuleModeObserve
	doc.WAF.Vuln.CustomRules = []sitepolicy.CustomRuleRef{
		{RuleID: "custom.regex", Mode: &modeObserve},
	}

	defaults := sitepolicy.Default()
	defaults.WAF.Common = sitepolicy.Common{
		Enabled:         true,
		BlockLevel:      "low",
		FamilyOverrides: map[string]bool{"sqli": false, "xss": false},
	}
	defaults.WAF.Vuln = sitepolicy.Vuln{
		Enabled:         true,
		FamilyOverrides: map[string]bool{"code_injection": false},
		RuleOverrides:   map[string]bool{"vendor.gamma": false},
	}
	customRules := []vulnrules.CustomRule{{
		ID:             "custom.regex",
		Name:           "Custom SQL",
		Family:         vulnrules.FamilySQLi,
		Confidence:     vulnrules.ConfidenceHigh,
		Matcher:        vulnrules.MatcherRegex,
		Patterns:       []string{`union\s+select`},
		Keys:           []string{},
		Fields:         []vulnrules.Field{vulnrules.FieldQuery},
		Status:         451,
		DefaultEnabled: true,
		DefaultMode:    vulnrules.RuleModeBlock,
	}}
	policy := Policy{
		Sites:              []Site{{ID: "site_a", Policy: &doc}},
		ProtectionDefaults: &defaults,
		CustomRules:        customRules,
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	artifact, stats, err := CompileV2VulnAt(policy, testVulnCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	if stats.Rules != 4 || stats.Sites != 1 || stats.Overrides != 3 {
		t.Fatalf("vuln stats = %+v, want rules=4 sites=1 overrides=3", stats)
	}
	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	sqliBit, _ := vulnrules.FamilyBit(vulnrules.FamilySQLi)
	xssBit, _ := vulnrules.FamilyBit(vulnrules.FamilyXSS)
	if sites[0].blockLevel != blockLow {
		t.Fatalf("effective block_level = %d, want low", sites[0].blockLevel)
	}
	if sites[0].commonFamilyMask&sqliBit != 0 {
		t.Fatalf("site sqli family mask = 0x%x, want disabled", sites[0].commonFamilyMask)
	}
	if sites[0].commonFamilyMask&xssBit == 0 {
		t.Fatalf("site xss family mask = 0x%x, want site override re-enabled", sites[0].commonFamilyMask)
	}

	rules := decodeVulnRulesSection(t, sections[0].payload)
	byID := make(map[string]decodedVulnRule, len(rules))
	for _, rule := range rules {
		byID[rule.id] = rule
	}
	custom := byID["custom.regex"]
	if custom.status != 451 || custom.mode != vulnRuleModeBlock ||
		custom.flags != vulnRuleFlagDefaultEnabled ||
		!reflect.DeepEqual(custom.patterns, []string{`union\s+select`}) {
		t.Fatalf("custom rule = %+v", custom)
	}

	overrideSites := decodeVulnOverridesSection(t, sections[1].payload)
	if len(overrideSites) != 1 {
		t.Fatalf("override sites = %+v", overrideSites)
	}
	overrides := make(map[string]decodedVulnOverride)
	for _, override := range overrideSites[0].overrides {
		overrides[override.ruleID] = override
	}
	if overrides["vendor.alpha"].enabled != 0 ||
		overrides["vendor.gamma"].enabled != 0 {
		t.Fatalf("built-in overrides = %+v", overrides)
	}
	customOverride, ok := overrides["custom.regex"]
	if !ok || customOverride.enabled != 1 ||
		customOverride.mode != vulnOverrideModeObserve {
		t.Fatalf("custom override = %+v, all = %+v", customOverride, overrides)
	}

	// An unreferenced default-enabled custom rule is explicitly disabled for
	// every site; site observe mode forces observe even without a mode ref.
	observeDoc := sitepolicy.Default()
	observeDoc.Mode = sitepolicy.ModeObserve
	observeDoc.HTTP.Enabled = false
	observeDoc.WAF.Vuln.CustomRules = []sitepolicy.CustomRuleRef{}
	observePolicy := Policy{
		Sites:       []Site{{ID: "site_a", Policy: &observeDoc}},
		CustomRules: customRules,
	}
	observeArtifact, observeStats, err := CompileV2VulnAt(observePolicy, testVulnCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt observe: %v", err)
	}
	if observeStats.Overrides != 1 {
		t.Fatalf("observe stats = %+v, want one disabled override", observeStats)
	}
	_, observeSections := decodeV2PayloadSections(t, observeArtifact.Payload)
	observeOverrides := decodeVulnOverridesSection(t, observeSections[1].payload)
	if len(observeOverrides) != 1 || len(observeOverrides[0].overrides) != 1 ||
		observeOverrides[0].overrides[0].ruleID != "custom.regex" ||
		observeOverrides[0].overrides[0].enabled != 0 {
		t.Fatalf("observe overrides = %+v", observeOverrides)
	}

	referencedObserve := sitepolicy.Default()
	referencedObserve.Mode = sitepolicy.ModeObserve
	referencedObserve.HTTP.Enabled = false
	referencedObserve.WAF.Vuln.CustomRules = []sitepolicy.CustomRuleRef{{RuleID: "custom.regex"}}
	refArtifact, _, err := CompileV2VulnAt(Policy{
		Sites:       []Site{{ID: "site_a", Policy: &referencedObserve}},
		CustomRules: customRules,
	}, testVulnCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt referenced observe: %v", err)
	}
	_, refSections := decodeV2PayloadSections(t, refArtifact.Payload)
	refOverrides := decodeVulnOverridesSection(t, refSections[1].payload)
	if len(refOverrides) != 1 || len(refOverrides[0].overrides) != 1 ||
		refOverrides[0].overrides[0].ruleID != "custom.regex" ||
		refOverrides[0].overrides[0].enabled != 1 ||
		refOverrides[0].overrides[0].mode != vulnOverrideModeObserve {
		t.Fatalf("referenced observe overrides = %+v", refOverrides)
	}
}

func TestCompileV2VulnOmitsUnusedSections(t *testing.T) {
	t.Parallel()

	catalog := testVulnCatalog()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	t.Run("all sites disabled", func(t *testing.T) {
		t.Parallel()
		policy := vulnPolicy(false, nil, map[string]bool{
			"vendor.alpha": false,
		})
		artifact, stats, err := CompileV2VulnAt(policy, catalog, now)
		if err != nil {
			t.Fatalf("CompileV2VulnAt: %v", err)
		}
		if stats != (VulnStats{}) {
			t.Fatalf("vuln stats = %+v, want zero", stats)
		}
		_, sections := decodeV2PayloadSections(t, artifact.Payload)
		if len(sections) != 0 {
			t.Fatalf("sections = %d, want 0", len(sections))
		}
		baseline, err := CompileV2At(policy, now)
		if err != nil {
			t.Fatalf("CompileV2At: %v", err)
		}
		if !bytes.Equal(artifact.Bytes, baseline.Bytes) {
			t.Fatal("vuln-disabled pack differs from the vuln-less pack")
		}
	})

	t.Run("no overrides deviating from defaults", func(t *testing.T) {
		t.Parallel()
		policy := vulnPolicy(true, nil, map[string]bool{
			"vendor.alpha": true,
			"vendor.beta":  false,
			"vendor.gamma": true,
		})
		artifact, stats, err := CompileV2VulnAt(policy, catalog, now)
		if err != nil {
			t.Fatalf("CompileV2VulnAt: %v", err)
		}
		wantStats := VulnStats{Rules: 3}
		if stats != wantStats {
			t.Fatalf("vuln stats = %+v, want %+v", stats, wantStats)
		}
		_, sections := decodeV2PayloadSections(t, artifact.Payload)
		if len(sections) != 1 || sections[0].sectionType != SectionTypeVulnRules {
			t.Fatalf("sections = %+v, want only vuln rules", sections)
		}
	})

	t.Run("enabled site without overrides", func(t *testing.T) {
		t.Parallel()
		policy := vulnPolicy(true, nil, map[string]bool{})
		artifact, stats, err := CompileV2VulnAt(policy, catalog, now)
		if err != nil {
			t.Fatalf("CompileV2VulnAt: %v", err)
		}
		if stats != (VulnStats{Rules: 3}) {
			t.Fatalf("vuln stats = %+v", stats)
		}
		_, sections := decodeV2PayloadSections(t, artifact.Payload)
		if len(sections) != 1 || sections[0].sectionType != SectionTypeVulnRules {
			t.Fatalf("sections = %+v, want only vuln rules", sections)
		}
	})

	t.Run("empty catalog", func(t *testing.T) {
		t.Parallel()
		policy := vulnPolicy(true, nil, map[string]bool{})
		artifact, stats, err := CompileV2VulnAt(policy, vulnrules.EmptyCatalog(), now)
		if err != nil {
			t.Fatalf("CompileV2VulnAt: %v", err)
		}
		if stats != (VulnStats{}) {
			t.Fatalf("vuln stats = %+v, want zero", stats)
		}
		_, sections := decodeV2PayloadSections(t, artifact.Payload)
		if len(sections) != 0 {
			t.Fatalf("sections = %d, want 0", len(sections))
		}
		baseline, err := CompileV2At(policy, now)
		if err != nil {
			t.Fatalf("CompileV2At: %v", err)
		}
		if !bytes.Equal(artifact.Bytes, baseline.Bytes) {
			t.Fatal("empty-catalog pack differs from the vuln-less pack")
		}
	})
}

func TestCompileV2VulnRejectsUnknownOverrideAndCatalogErrors(t *testing.T) {
	t.Parallel()

	catalog := testVulnCatalog()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	policy := vulnPolicy(true, nil, map[string]bool{"vendor.missing": true})
	_, _, err := CompileV2VulnAt(policy, catalog, now)
	if err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
		t.Fatalf("unknown override error = %v", err)
	}
	if !strings.Contains(err.Error(), "vendor.missing") || !strings.Contains(err.Error(), "site_a") {
		t.Fatalf("unknown override error lacks context: %v", err)
	}

	disabled := vulnPolicy(false, nil, map[string]bool{"vendor.missing": false})
	_, _, err = CompileV2VulnAt(disabled, catalog, now)
	if err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
		t.Fatalf("disabled-site unknown override error = %v", err)
	}

	emptyOverride := vulnPolicy(true, nil, map[string]bool{"vendor.alpha": false})
	_, _, err = CompileV2VulnAt(emptyOverride, vulnrules.EmptyCatalog(), now)
	if err == nil || !strings.Contains(err.Error(), "unknown rule ID") {
		t.Fatalf("empty-catalog unknown override error = %v", err)
	}

	malformed := catalog
	malformed.Rules = append([]vulnrules.Rule(nil), catalog.Rules...)
	malformed.Rules[0].Matcher = "glob"
	_, _, err = CompileV2VulnAt(vulnPolicy(true, nil, nil), malformed, now)
	if err == nil || !strings.Contains(err.Error(), "vulnerability catalog") {
		t.Fatalf("malformed catalog error = %v", err)
	}
}

func TestCompileV2VulnSectionsOrder(t *testing.T) {
	t.Parallel()

	policy, err := LoadPolicy(strings.NewReader(goldenCCGeoPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	for i := range policy.Sites {
		if policy.Sites[i].Policy == nil {
			continue
		}
		doc := *policy.Sites[i].Policy
		if policy.Sites[i].ID != "site_a" {
			policy.Sites[i].Policy = &doc
			continue
		}
		doc.Allowlist.Enabled = true
		doc.Allowlist.Rules = []sitepolicy.AllowlistRule{{
			ID:         "allow_a",
			CIDR:       "192.0.2.0/24",
			Path:       sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Methods:    []string{"GET"},
			BypassMask: sitepolicy.BypassVuln,
			Enabled:    true,
		}}
		doc.HTTP.Enabled = true
		doc.Exceptions.Enabled = true
		doc.Exceptions.Rules = []sitepolicy.ExceptionRule{{
			ID: "exc_a",
			Target: sitepolicy.ExceptionTarget{
				Kind:  sitepolicy.ExceptionTargetFamily,
				Value: "vuln",
			},
			Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Methods: []string{"GET"},
			CIDRs:   []string{"10.0.0.0/8"},
			Enabled: true,
		}}
		doc.WAF.Vuln.Enabled = true
		doc.WAF.Vuln.RuleOverrides = map[string]bool{"vendor.alpha": false}
		policy.Sites[i].Policy = &doc
	}

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	artifact, stats, err := CompileV2VulnAt(policy, testVulnCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	if stats != (VulnStats{Rules: 3, Sites: 1, Overrides: 1}) {
		t.Fatalf("vuln stats = %+v", stats)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	wantTypes := []uint32{
		SectionTypeAllowlistScoped,
		SectionTypeHTTP,
		SectionTypeExceptions,
		SectionTypeCC,
		SectionTypeGeoIP,
		SectionTypeVulnRules,
		SectionTypeVulnOverrides,
	}
	if len(sections) != len(wantTypes) {
		t.Fatalf("section count = %d, want %d", len(sections), len(wantTypes))
	}
	for i, want := range wantTypes {
		if sections[i].sectionType != want {
			t.Fatalf("section %d type = %d, want %d", i, sections[i].sectionType, want)
		}
		if sections[i].flags != 0 {
			t.Fatalf("section %d flags = %d", i, sections[i].flags)
		}
	}
}

func TestCompileV2VulnEmptyCatalogCustomRule(t *testing.T) {
	t.Parallel()

	doc := sitepolicy.Default()
	doc.Mode = sitepolicy.ModeEnforce
	doc.HTTP.Enabled = false
	doc.WAF.Vuln.Enabled = true
	doc.WAF.Vuln.FamilyOverrides = map[string]bool{}
	doc.WAF.Vuln.RuleOverrides = map[string]bool{}
	doc.WAF.Vuln.CustomRules = []sitepolicy.CustomRuleRef{{RuleID: "custom.only"}}
	custom := vulnrules.CustomRule{
		ID:             "custom.only",
		Family:         vulnrules.FamilySQLi,
		Confidence:     vulnrules.ConfidenceHigh,
		Matcher:        vulnrules.MatcherLiteral,
		Patterns:       []string{"custom-token"},
		Keys:           []string{},
		Fields:         []vulnrules.Field{vulnrules.FieldQuery},
		Status:         403,
		DefaultEnabled: true,
		DefaultMode:    vulnrules.RuleModeBlock,
	}
	policy := Policy{
		Sites:       []Site{{ID: "site_a", Policy: &doc}},
		CustomRules: []vulnrules.CustomRule{custom},
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	artifact, stats, err := CompileV2VulnAt(policy, vulnrules.EmptyCatalog(), now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	if stats != (VulnStats{Rules: 1}) {
		t.Fatalf("vuln stats = %+v, want one custom rule", stats)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sections) != 1 || sections[0].sectionType != SectionTypeVulnRules {
		t.Fatalf("sections = %+v, want only vuln rules", sections)
	}
	rules := decodeVulnRulesSection(t, sections[0].payload)
	if len(rules) != 1 || rules[0].id != "custom.only" ||
		!reflect.DeepEqual(rules[0].patterns, []string{"custom-token"}) {
		t.Fatalf("custom rules = %+v", rules)
	}
}

func TestCompileV2VulnFixtureCatalog(t *testing.T) {
	t.Parallel()

	catalog, err := vulnrules.LoadCatalogFile(
		filepath.Join("..", "..", "rules", "testdata", "catalog.json"),
	)
	if err != nil {
		t.Fatalf("LoadCatalogFile: %v", err)
	}
	fixtureRules := catalog.SortedRules()
	policy := vulnPolicy(true, nil, map[string]bool{})
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	artifact, stats, err := CompileV2VulnAt(policy, catalog, now)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	if stats != (VulnStats{Rules: len(fixtureRules)}) {
		t.Fatalf("vuln stats = %+v", stats)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sections) != 1 || sections[0].sectionType != SectionTypeVulnRules {
		t.Fatalf("sections = %+v", sections)
	}
	rules := decodeVulnRulesSection(t, sections[0].payload)
	if len(rules) != len(fixtureRules) {
		t.Fatalf("vuln rules = %d, want %d", len(rules), len(fixtureRules))
	}
	for i, rule := range rules {
		if i > 0 && rules[i-1].id >= rule.id {
			t.Fatalf("vuln rules not sorted by ID: %q then %q", rules[i-1].id, rule.id)
		}
		if rule.id != fixtureRules[i].ID {
			t.Fatalf("vuln rule %d = %q, want %q", i, rule.id, fixtureRules[i].ID)
		}
		if !reflect.DeepEqual(rule.patterns, fixtureRules[i].Patterns) {
			t.Fatalf(
				"rule %q patterns = %q, want unchanged %q",
				rule.id,
				rule.patterns,
				fixtureRules[i].Patterns,
			)
		}
		if rule.requires != "" && fixtureRules[i].Requires != nil &&
			rule.requires != *fixtureRules[i].Requires {
			t.Fatalf(
				"rule %q requires = %q, want %q",
				rule.id,
				rule.requires,
				*fixtureRules[i].Requires,
			)
		}
		if !reflect.DeepEqual(rule.keys, fixtureRules[i].Keys) {
			t.Fatalf("rule %q keys = %q, want %q", rule.id, rule.keys, fixtureRules[i].Keys)
		}
	}
	for _, rule := range rules {
		if rule.id == "test.rule.code.exec" &&
			!reflect.DeepEqual(rule.patterns, []string{`(?i)(?:eval|exec)\s*\(`}) {
			t.Fatalf("code injection patterns were rewritten: %q", rule.patterns)
		}
	}
}

func testVulnCatalog() vulnrules.Catalog {
	alphaRequires := "guard"
	betaRequires := "(?i)^ua$"
	return vulnrules.Catalog{
		SchemaVersion:  vulnrules.SchemaVersion,
		RuleCount:      3,
		RulesetVersion: "sha256:test",
		Rules: []vulnrules.Rule{
			{
				ID:             "vendor.gamma",
				Family:         vulnrules.FamilySQLi,
				Confidence:     vulnrules.ConfidenceLow,
				Matcher:        vulnrules.MatcherLiteral,
				Patterns:       []string{"' or 1=1"},
				Keys:           []string{"id"},
				Fields:         []vulnrules.Field{vulnrules.FieldTarget},
				DefaultEnabled: true,
			},
			{
				ID:         "vendor.alpha",
				Family:     vulnrules.FamilyCodeInjection,
				Confidence: vulnrules.ConfidenceHigh,
				Matcher:    vulnrules.MatcherRegex,
				Patterns:   []string{"alpha", "beta"},
				Requires:   &alphaRequires,
				Keys:       []string{"k1", "k2"},
				Fields: []vulnrules.Field{
					vulnrules.FieldBody,
					vulnrules.FieldPath,
					vulnrules.FieldMethod,
				},
				DefaultEnabled: true,
			},
			{
				ID:             "vendor.beta",
				Family:         vulnrules.FamilyScanner,
				Confidence:     vulnrules.ConfidenceMedium,
				Matcher:        vulnrules.MatcherLiteralInsensitive,
				Patterns:       []string{"headlesschrome"},
				Requires:       &betaRequires,
				Fields:         []vulnrules.Field{vulnrules.FieldUserAgent, vulnrules.FieldQuery},
				DefaultEnabled: false,
			},
		},
	}
}

func vulnPolicy(
	enabled bool,
	familyOverrides map[string]bool,
	overrides map[string]bool,
) Policy {
	doc := sitepolicy.Default()
	doc.HTTP.Enabled = false
	doc.WAF.Vuln.Enabled = enabled
	if familyOverrides == nil {
		familyOverrides = map[string]bool{}
	}
	if overrides == nil {
		overrides = map[string]bool{}
	}
	doc.WAF.Vuln.FamilyOverrides = familyOverrides
	doc.WAF.Vuln.RuleOverrides = overrides
	return Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &doc,
	}}}
}

func decodeVulnRulesSection(t *testing.T, payload []byte) []decodedVulnRule {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("vuln rules payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	text := func(n int) string { return string(take(n)) }

	ruleCount := u32()
	rules := make([]decodedVulnRule, 0, ruleCount)
	for i := uint32(0); i < ruleCount; i++ {
		rule := decodedVulnRule{
			id:         text(int(u16())),
			family:     text(int(u16())),
			confidence: u8(),
			matcher:    u8(),
			flags:      u8(),
			mode:       u8(),
			status:     u16(),
		}
		rule.fieldMask = u32()
		patternCount := u16()
		rule.patterns = make([]string, 0, patternCount)
		for j := uint16(0); j < patternCount; j++ {
			rule.patterns = append(rule.patterns, text(int(u16())))
		}
		requiresLength := u16()
		if requiresLength != 0 {
			rule.requires = text(int(requiresLength))
		}
		keyCount := u16()
		rule.keys = make([]string, 0, keyCount)
		for j := uint16(0); j < keyCount; j++ {
			rule.keys = append(rule.keys, text(int(u16())))
		}
		rules = append(rules, rule)
	}
	if pos != len(payload) {
		t.Fatalf("vuln rules payload has %d trailing bytes", len(payload)-pos)
	}
	return rules
}

func decodeVulnOverridesSection(t *testing.T, payload []byte) []decodedVulnOverrideSite {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("vuln overrides payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	text := func(n int) string { return string(take(n)) }

	siteCount := u32()
	sites := make([]decodedVulnOverrideSite, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		site := decodedVulnOverrideSite{siteID: text(int(u16()))}
		overrideCount := u32()
		site.overrides = make([]decodedVulnOverride, 0, overrideCount)
		for j := uint32(0); j < overrideCount; j++ {
			override := decodedVulnOverride{
				ruleID:  text(int(u16())),
				enabled: u8(),
				mode:    u8(),
			}
			copy(override.reserved[:], take(2))
			site.overrides = append(site.overrides, override)
		}
		sites = append(sites, site)
	}
	if pos != len(payload) {
		t.Fatalf("vuln overrides payload has %d trailing bytes", len(payload)-pos)
	}
	return sites
}

func TestApplyProtectionDefaultsModeAndFailMode(t *testing.T) {
	t.Parallel()
	siteDoc := sitepolicy.Default()
	defaults := sitepolicy.Default()
	defaults.Mode = sitepolicy.ModeEnforce
	defaults.FailMode = sitepolicy.FailModeClosed
	got := applyProtectionDefaults(siteDoc, &defaults)
	if got.Mode != sitepolicy.ModeEnforce || got.FailMode != sitepolicy.FailModeClosed {
		t.Fatalf("default mode/fail mode not applied: %q/%q", got.Mode, got.FailMode)
	}
	explicit := sitepolicy.Default()
	explicit.Mode = sitepolicy.ModeEnforce
	explicit.FailMode = sitepolicy.FailModeClosed
	defaults.Mode = sitepolicy.ModeObserve
	defaults.FailMode = sitepolicy.FailModeOpen
	got = applyProtectionDefaults(explicit, &defaults)
	if got.Mode != sitepolicy.ModeEnforce || got.FailMode != sitepolicy.FailModeClosed {
		t.Fatalf("explicit mode/fail mode overwritten: %q/%q", got.Mode, got.FailMode)
	}
}
