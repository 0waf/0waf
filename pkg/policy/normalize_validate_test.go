package policy

import (
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeAndValidateShareRuleErrors(t *testing.T) {
	t.Parallel()

	ccRule := func(id string) CCRule {
		return CCRule{
			ID:            id,
			Path:          PathSelector{Type: PathAny},
			Key:           CCKeyIP,
			Threshold:     1,
			WindowSeconds: 1,
			Action:        CCActionBlock,
			Status:        429,
			Enabled:       true,
		}
	}
	exceptionRule := func(id string) ExceptionRule {
		return ExceptionRule{
			ID:     id,
			Target: ExceptionTarget{Kind: ExceptionTargetFamily, Value: "common"},
			Path:   PathSelector{Type: PathAny},
		}
	}
	customRuleRef := func(id string) CustomRuleRef {
		return CustomRuleRef{RuleID: id}
	}

	tests := []struct {
		name   string
		mutate func(*Document)
		want   string
	}{
		{
			name: "allowlist cidr",
			mutate: func(doc *Document) {
				doc.Allowlist.Rules = []AllowlistRule{{ID: "r1", CIDR: "bad"}}
			},
			want: "allowlist.rules[0].cidr:",
		},
		{
			name: "allowlist duplicate",
			mutate: func(doc *Document) {
				doc.Allowlist.Rules = []AllowlistRule{
					{ID: "b", CIDR: "192.0.2.1"},
					{ID: "a", CIDR: "192.0.2.2"},
					{ID: "b", CIDR: "192.0.2.3"},
				}
			},
			want: `allowlist.rules has duplicate rule id "b"`,
		},
		{
			name: "http method",
			mutate: func(doc *Document) {
				doc.HTTP.AllowedMethods = []string{"get"}
			},
			want: "http.allowed_methods:",
		},
		{
			name: "http content type",
			mutate: func(doc *Document) {
				doc.HTTP.AllowedContentTypes = []string{"bad"}
			},
			want: "http.allowed_content_types:",
		},
		{
			name: "exception target",
			mutate: func(doc *Document) {
				doc.Exceptions.Rules = []ExceptionRule{{
					ID:     "exc",
					Target: ExceptionTarget{Kind: ExceptionTargetFamily},
				}}
			},
			want: "exceptions.rules[0].target: value must not be empty",
		},
		{
			name: "exception duplicate",
			mutate: func(doc *Document) {
				doc.Exceptions.Rules = []ExceptionRule{
					exceptionRule("b"),
					exceptionRule("a"),
					exceptionRule("b"),
				}
			},
			want: `exceptions.rules has duplicate rule id "b"`,
		},
		{
			name: "geo mode",
			mutate: func(doc *Document) {
				doc.Geo.Mode = "enforce"
			},
			want: `geo.mode "enforce" must be block or observe`,
		},
		{
			name: "geo country",
			mutate: func(doc *Document) {
				doc.Geo.Countries = []string{"US", "us"}
			},
			want: `geo.countries[1] "us" must be two uppercase ASCII letters`,
		},
		{
			name: "cc path",
			mutate: func(doc *Document) {
				rule := ccRule("cc")
				rule.Path = PathSelector{Type: "regex", Value: "/.*"}
				doc.CC.Rules = []CCRule{rule}
			},
			want: `cc.rules[0].path: type "regex" must be any, exact, or prefix`,
		},
		{
			name: "cc threshold",
			mutate: func(doc *Document) {
				rule := ccRule("cc")
				rule.Threshold = 0
				doc.CC.Rules = []CCRule{rule}
			},
			want: "cc.rules[0].threshold must be between 1 and 1000000",
		},
		{
			name: "cc duplicate",
			mutate: func(doc *Document) {
				doc.CC.Rules = []CCRule{ccRule("b"), ccRule("a"), ccRule("b")}
			},
			want: `cc.rules has duplicate rule id "b"`,
		},
		{
			name: "custom rule ref mode",
			mutate: func(doc *Document) {
				mode := "bad"
				doc.WAF.Vuln.CustomRules = []CustomRuleRef{{
					RuleID: "custom.a",
					Mode:   &mode,
				}}
			},
			want: `waf.vuln.custom_rules[0].mode "bad" must be observe or block`,
		},
		{
			name: "custom rule ref duplicate",
			mutate: func(doc *Document) {
				doc.WAF.Vuln.CustomRules = []CustomRuleRef{
					customRuleRef("b"),
					customRuleRef("a"),
					customRuleRef("b"),
				}
			},
			want: `waf.vuln.custom_rules has duplicate rule id "b"`,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := Default()
			tt.mutate(&doc)

			_, normalizeErr := doc.Normalize()
			_, validateErr := doc.NormalizeAndValidate()
			if normalizeErr == nil || validateErr == nil {
				t.Fatalf("Normalize error = %v, Validate error = %v", normalizeErr, validateErr)
			}
			if normalizeErr.Error() != validateErr.Error() {
				t.Fatalf("errors differ:\nNormalize: %v\nValidate:  %v", normalizeErr, validateErr)
			}
			if !strings.Contains(normalizeErr.Error(), tt.want) {
				t.Fatalf("error = %q, want substring %q", normalizeErr, tt.want)
			}
		})
	}
}

func TestNormalizeCopiesSortsDeduplicatesAndClearsExpiry(t *testing.T) {
	t.Parallel()

	expiry := func(value string) *string { return &value }
	doc := Default()
	doc.Allowlist.Rules = []AllowlistRule{
		{
			ID:         "z",
			CIDR:       "2001:DB8::/32",
			Path:       PathSelector{Type: PathAny},
			Methods:    []string{"POST", "GET", "POST"},
			ExpiresAt:  expiry("2099-01-02T03:04:05+08:00"),
			BypassMask: BypassGeo,
			Enabled:    true,
			Expired:    true,
		},
		{
			ID:      "a",
			CIDR:    "192.0.2.1",
			Path:    PathSelector{Type: PathExact, Value: "/health"},
			Expired: true,
		},
	}
	doc.Exceptions.Rules = []ExceptionRule{
		{
			ID:        "z",
			Target:    ExceptionTarget{Kind: ExceptionTargetRuleID, Value: "sqli"},
			Path:      PathSelector{Type: PathPrefix, Value: "/api"},
			Methods:   []string{"POST", "GET"},
			CIDRs:     []string{"2001:DB8::/32", "192.0.2.0/24", "192.0.2.0/24"},
			ExpiresAt: expiry("2099-01-02T03:04:05+08:00"),
			Expired:   true,
		},
		{
			ID:      "a",
			Target:  ExceptionTarget{Kind: ExceptionTargetFamily, Value: "common"},
			Path:    PathSelector{Type: PathAny},
			Expired: true,
		},
	}
	doc.CC.Rules = []CCRule{
		{
			ID:            "z",
			Path:          PathSelector{Type: PathAny},
			Key:           CCKeyIP,
			Threshold:     1,
			WindowSeconds: 1,
			Action:        CCActionBlock,
			Status:        429,
			Expired:       true,
		},
		{
			ID:            "a",
			Path:          PathSelector{Type: PathPrefix, Value: "/api"},
			Key:           CCKeyIPPath,
			Threshold:     100,
			WindowSeconds: 60,
			Action:        CCActionObserve,
			Status:        400,
			Expired:       true,
		},
	}
	enabled := true
	doc.WAF.Vuln.CustomRules = []CustomRuleRef{
		{RuleID: "z", Enabled: &enabled},
		{RuleID: "a"},
	}
	doc.Geo.Countries = []string{"US", "DE", "US"}
	doc.HTTP.AllowedMethods = []string{"POST", "GET", "POST"}
	doc.HTTP.AllowedContentTypes = []string{"Text/Plain; charset=utf-8", "application/json", "text/plain"}
	doc.WAF.Common.FamilyOverrides = map[string]bool{"sqli": false}
	doc.WAF.Vuln.FamilyOverrides = map[string]bool{"scanner": false}
	doc.WAF.Vuln.RuleOverrides = map[string]bool{"vendor.z": true, "vendor.a": false}

	originalAllowlist := append([]AllowlistRule(nil), doc.Allowlist.Rules...)
	originalExceptions := append([]ExceptionRule(nil), doc.Exceptions.Rules...)
	originalCC := append([]CCRule(nil), doc.CC.Rules...)
	originalCustomRules := append([]CustomRuleRef(nil), doc.WAF.Vuln.CustomRules...)
	originalCountries := append([]string(nil), doc.Geo.Countries...)
	originalMethods := append([]string(nil), doc.HTTP.AllowedMethods...)
	originalContentTypes := append([]string(nil), doc.HTTP.AllowedContentTypes...)

	normalized, err := doc.Normalize()
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if err := normalized.ValidateNormalized(); err != nil {
		t.Fatalf("Validate normalized: %v", err)
	}

	if got := []string{
		normalized.Allowlist.Rules[0].ID,
		normalized.Allowlist.Rules[1].ID,
	}; !reflect.DeepEqual(got, []string{"a", "z"}) {
		t.Fatalf("allowlist order = %v", got)
	}
	ruleZ := normalized.Allowlist.Rules[1]
	if ruleZ.CIDR != "2001:db8::/32" ||
		!reflect.DeepEqual(ruleZ.Methods, []string{"GET", "POST"}) ||
		ruleZ.ExpiresAt == nil ||
		*ruleZ.ExpiresAt != "2099-01-01T19:04:05Z" ||
		ruleZ.Expired {
		t.Fatalf("normalized allowlist rule z = %+v", ruleZ)
	}
	if normalized.Allowlist.Rules[0].Expired ||
		normalized.Allowlist.Rules[0].Methods == nil {
		t.Fatalf("normalized allowlist rule a = %+v", normalized.Allowlist.Rules[0])
	}

	if normalized.Exceptions.Rules[0].ID != "a" ||
		normalized.Exceptions.Rules[1].ID != "z" ||
		!reflect.DeepEqual(normalized.Exceptions.Rules[1].CIDRs, []string{"192.0.2.0/24", "2001:db8::/32"}) ||
		!reflect.DeepEqual(normalized.Exceptions.Rules[1].Methods, []string{"GET", "POST"}) ||
		normalized.Exceptions.Rules[0].Expired ||
		normalized.Exceptions.Rules[1].Expired {
		t.Fatalf("normalized exceptions = %+v", normalized.Exceptions.Rules)
	}
	if normalized.Exceptions.Rules[0].CIDRs == nil ||
		normalized.Exceptions.Rules[0].Methods == nil {
		t.Fatalf("normalized exception a has nil lists: %+v", normalized.Exceptions.Rules[0])
	}

	if normalized.CC.Rules[0].ID != "a" ||
		normalized.CC.Rules[1].ID != "z" ||
		normalized.CC.Rules[0].Expired ||
		normalized.CC.Rules[1].Expired {
		t.Fatalf("normalized cc = %+v", normalized.CC.Rules)
	}
	if normalized.WAF.Vuln.CustomRules[0].RuleID != "a" ||
		normalized.WAF.Vuln.CustomRules[1].RuleID != "z" {
		t.Fatalf("normalized custom rule refs = %+v", normalized.WAF.Vuln.CustomRules)
	}
	if !reflect.DeepEqual(normalized.Geo.Countries, []string{"DE", "US"}) {
		t.Fatalf("normalized countries = %v", normalized.Geo.Countries)
	}
	if !reflect.DeepEqual(normalized.HTTP.AllowedMethods, []string{"GET", "POST"}) {
		t.Fatalf("normalized methods = %v", normalized.HTTP.AllowedMethods)
	}
	if !reflect.DeepEqual(normalized.HTTP.AllowedContentTypes, []string{"application/json", "text/plain"}) {
		t.Fatalf("normalized content types = %v", normalized.HTTP.AllowedContentTypes)
	}

	if !reflect.DeepEqual(doc.Allowlist.Rules, originalAllowlist) ||
		!reflect.DeepEqual(doc.Exceptions.Rules, originalExceptions) ||
		!reflect.DeepEqual(doc.CC.Rules, originalCC) ||
		!reflect.DeepEqual(doc.WAF.Vuln.CustomRules, originalCustomRules) ||
		!reflect.DeepEqual(doc.Geo.Countries, originalCountries) ||
		!reflect.DeepEqual(doc.HTTP.AllowedMethods, originalMethods) ||
		!reflect.DeepEqual(doc.HTTP.AllowedContentTypes, originalContentTypes) {
		t.Fatalf("Normalize mutated input document: %+v", doc)
	}
	normalized.WAF.Common.FamilyOverrides["xss"] = false
	normalized.WAF.Vuln.FamilyOverrides["xss"] = false
	normalized.WAF.Vuln.RuleOverrides["vendor.extra"] = true
	if len(doc.WAF.Common.FamilyOverrides) != 1 ||
		len(doc.WAF.Vuln.FamilyOverrides) != 1 ||
		len(doc.WAF.Vuln.RuleOverrides) != 2 {
		t.Fatalf("Normalize did not clone override maps: %+v", doc.WAF)
	}
}

func TestNormalizeInitializesEmptySlices(t *testing.T) {
	t.Parallel()

	doc := Default()
	doc.Allowlist.Rules = nil
	doc.HTTP.AllowedMethods = nil
	doc.HTTP.AllowedContentTypes = nil
	doc.Exceptions.Rules = nil
	doc.Geo.Countries = nil
	doc.CC.Rules = nil
	doc.WAF.Vuln.CustomRules = nil
	doc.WAF.Common.FamilyOverrides = nil
	doc.WAF.Vuln.FamilyOverrides = nil
	doc.WAF.Vuln.RuleOverrides = nil

	normalized, err := doc.Normalize()
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if normalized.Allowlist.Rules == nil ||
		normalized.HTTP.AllowedMethods == nil ||
		normalized.HTTP.AllowedContentTypes == nil ||
		normalized.Exceptions.Rules == nil ||
		normalized.Geo.Countries == nil ||
		normalized.CC.Rules == nil ||
		normalized.WAF.Vuln.CustomRules == nil ||
		normalized.WAF.Common.FamilyOverrides == nil ||
		normalized.WAF.Vuln.FamilyOverrides == nil ||
		normalized.WAF.Vuln.RuleOverrides == nil {
		t.Fatalf("Normalize left nil collections: %+v", normalized)
	}
}
