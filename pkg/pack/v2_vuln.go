package pack

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

// Pack v2 vulnerability rule field mask bits.
const (
	VulnFieldMethod      uint32 = 1 << 0
	VulnFieldTarget      uint32 = 1 << 1
	VulnFieldPath        uint32 = 1 << 2
	VulnFieldQuery       uint32 = 1 << 3
	VulnFieldQueryPair   uint32 = 1 << 4
	VulnFieldHeaderName  uint32 = 1 << 5
	VulnFieldHeaderValue uint32 = 1 << 6
	VulnFieldCookieName  uint32 = 1 << 7
	VulnFieldCookieValue uint32 = 1 << 8
	VulnFieldUserAgent   uint32 = 1 << 9
	VulnFieldReferer     uint32 = 1 << 10
	VulnFieldContentType uint32 = 1 << 11
	VulnFieldBody        uint32 = 1 << 12
	VulnFieldFormPair    uint32 = 1 << 13
)

// Pack v2 vulnerability matcher, confidence, and rule mode values.
const (
	vulnMatcherLiteral            uint8 = 1
	vulnMatcherLiteralInsensitive uint8 = 2
	vulnMatcherRegex              uint8 = 3

	vulnConfidenceLow    uint8 = 0
	vulnConfidenceMedium uint8 = 1
	vulnConfidenceHigh   uint8 = 2

	vulnRuleModeObserve uint8 = 0
	vulnRuleModeBlock   uint8 = 1

	vulnOverrideModeInherit uint8 = 0
	vulnOverrideModeObserve uint8 = 1
	vulnOverrideModeBlock   uint8 = 2

	vulnRuleFlagDefaultEnabled uint8 = 1 << 0

	vulnBuiltinStatus uint16 = 403
	vulnMaxRules             = 4096
)

var vulnFieldMaskBits = map[vulnrules.Field]uint32{
	vulnrules.FieldMethod:      VulnFieldMethod,
	vulnrules.FieldTarget:      VulnFieldTarget,
	vulnrules.FieldPath:        VulnFieldPath,
	vulnrules.FieldQuery:       VulnFieldQuery,
	vulnrules.FieldQueryPair:   VulnFieldQueryPair,
	vulnrules.FieldHeaderName:  VulnFieldHeaderName,
	vulnrules.FieldHeaderValue: VulnFieldHeaderValue,
	vulnrules.FieldCookieName:  VulnFieldCookieName,
	vulnrules.FieldCookieValue: VulnFieldCookieValue,
	vulnrules.FieldUserAgent:   VulnFieldUserAgent,
	vulnrules.FieldReferer:     VulnFieldReferer,
	vulnrules.FieldContentType: VulnFieldContentType,
	vulnrules.FieldBody:        VulnFieldBody,
	vulnrules.FieldFormPair:    VulnFieldFormPair,
}

// VulnStats reports the vulnerability sections emitted into a Pack v2
// artifact.
// Rules is the type-6 rule count; Sites and Overrides are type-7 counts.
type VulnStats struct {
	Rules     int
	Sites     int
	Overrides int
}

type compiledVulnRule struct {
	id             string
	family         vulnrules.Family
	confidence     vulnrules.Confidence
	matcher        vulnrules.Matcher
	patterns       []string
	requires       *string
	keys           []string
	fields         []vulnrules.Field
	defaultEnabled bool
	status         uint16
	mode           uint8
}

func newCompiledVulnRule(
	id string,
	family vulnrules.Family,
	confidence vulnrules.Confidence,
	matcher vulnrules.Matcher,
	patterns []string,
	requires *string,
	keys []string,
	fields []vulnrules.Field,
	defaultEnabled bool,
	status uint16,
	mode uint8,
) compiledVulnRule {
	return compiledVulnRule{
		id:             id,
		family:         family,
		confidence:     confidence,
		matcher:        matcher,
		patterns:       append([]string(nil), patterns...),
		requires:       requires,
		keys:           append([]string(nil), keys...),
		fields:         append([]vulnrules.Field(nil), fields...),
		defaultEnabled: defaultEnabled,
		status:         status,
		mode:           mode,
	}
}

type compiledVulnPlan struct {
	rules []compiledVulnRule
	sites []compiledVulnSite
	stats VulnStats
}

type compiledVulnSite struct {
	id        string
	overrides []compiledVulnOverride
}

type compiledVulnOverride struct {
	ruleID  string
	enabled bool
	mode    uint8
}

func compileVulnPlan(
	sites []compiledV2Site,
	catalog *vulnrules.Catalog,
	defaults *ruleconfig.DefaultPolicy,
	customRules []vulnrules.CustomRule,
) (*compiledVulnPlan, error) {
	if catalog == nil {
		return nil, nil
	}
	index, err := buildVulnRuleIndex(catalog, defaults, customRules)
	if err != nil {
		return nil, err
	}
	if err := validateSiteVulnReferences(sites, index); err != nil {
		return nil, err
	}
	allRules, err := buildCompiledVulnRules(index.builtinRules, index.normalizedCustom)
	if err != nil {
		return nil, err
	}

	plan := &compiledVulnPlan{}
	vulnEnabled := false
	for _, site := range sites {
		if !site.doc.WAF.Vuln.Enabled {
			continue
		}
		vulnEnabled = true
		overrides := buildSiteVulnOverrides(site, allRules, index.customByID)
		if len(overrides) == 0 {
			continue
		}
		plan.sites = append(plan.sites, compiledVulnSite{
			id:        site.id,
			overrides: overrides,
		})
		plan.stats.Overrides += len(overrides)
	}
	if !vulnEnabled {
		return plan, nil
	}
	plan.rules = allRules
	plan.stats.Rules = len(plan.rules)
	plan.stats.Sites = len(plan.sites)
	return plan, nil
}

type vulnRuleIndex struct {
	builtinRules     []vulnrules.Rule
	normalizedCustom []vulnrules.CustomRule
	byID             map[string]vulnrules.Rule
	families         map[string]struct{}
	customByID       map[string]vulnrules.CustomRule
}

func buildVulnRuleIndex(
	catalog *vulnrules.Catalog,
	defaults *ruleconfig.DefaultPolicy,
	customRules []vulnrules.CustomRule,
) (vulnRuleIndex, error) {
	if err := catalog.Validate(); err != nil {
		return vulnRuleIndex{}, fmt.Errorf("vulnerability catalog: %w", err)
	}
	normalizedCustom, err := vulnrules.NormalizeCustomRules(customRules)
	if err != nil {
		return vulnRuleIndex{}, fmt.Errorf("custom vulnerability rules: %w", err)
	}

	byID := make(map[string]vulnrules.Rule, len(catalog.Rules))
	families := make(map[string]struct{}, len(catalog.Rules))
	builtinRules := catalog.SortedRules()
	for _, rule := range builtinRules {
		byID[rule.ID] = rule
		families[string(rule.Family)] = struct{}{}
	}
	customByID := make(map[string]vulnrules.CustomRule, len(normalizedCustom))
	for _, rule := range normalizedCustom {
		if _, exists := byID[rule.ID]; exists {
			return vulnRuleIndex{}, fmt.Errorf(
				"custom rule %q collides with a catalog rule ID",
				rule.ID,
			)
		}
		customByID[rule.ID] = rule
	}
	totalRules := len(builtinRules) + len(normalizedCustom)
	if totalRules > vulnMaxRules {
		return vulnRuleIndex{}, fmt.Errorf(
			"vulnerability rule count %d exceeds %d",
			totalRules,
			vulnMaxRules,
		)
	}
	if defaults != nil {
		if err := validateDefaultPolicyReferences(*defaults, families, byID); err != nil {
			return vulnRuleIndex{}, err
		}
	}
	return vulnRuleIndex{
		builtinRules:     builtinRules,
		normalizedCustom: normalizedCustom,
		byID:             byID,
		families:         families,
		customByID:       customByID,
	}, nil
}

func validateSiteVulnReferences(sites []compiledV2Site, index vulnRuleIndex) error {
	for _, site := range sites {
		for ruleID := range site.doc.WAF.Vuln.RuleOverrides {
			if _, ok := index.byID[ruleID]; !ok {
				return fmt.Errorf(
					"site %q vulnerability rule override references unknown rule ID %q",
					site.id,
					ruleID,
				)
			}
		}
		for familyID := range site.doc.WAF.Vuln.FamilyOverrides {
			if _, ok := index.families[familyID]; !ok {
				return fmt.Errorf(
					"site %q vulnerability family override references unknown family %q",
					site.id,
					familyID,
				)
			}
		}
		for _, ref := range site.doc.WAF.Vuln.CustomRules {
			if _, ok := index.customByID[ref.RuleID]; !ok {
				return fmt.Errorf(
					"site %q custom rule reference references unknown rule ID %q",
					site.id,
					ref.RuleID,
				)
			}
		}
	}
	return nil
}

func buildCompiledVulnRules(
	builtinRules []vulnrules.Rule,
	normalizedCustom []vulnrules.CustomRule,
) ([]compiledVulnRule, error) {
	allRules := make([]compiledVulnRule, 0, len(builtinRules)+len(normalizedCustom))
	for _, rule := range builtinRules {
		allRules = append(allRules, newCompiledVulnRule(
			rule.ID, rule.Family, rule.Confidence, rule.Matcher,
			rule.Patterns, rule.Requires, rule.Keys, rule.Fields,
			rule.DefaultEnabled, vulnBuiltinStatus, vulnRuleModeBlock,
		))
	}
	for _, rule := range normalizedCustom {
		mode, err := encodeVulnRuleMode(rule.DefaultMode)
		if err != nil {
			return nil, fmt.Errorf("custom rule %q: %w", rule.ID, err)
		}
		allRules = append(allRules, newCompiledVulnRule(
			rule.ID, rule.Family, rule.Confidence, rule.Matcher,
			rule.Patterns, rule.Requires, rule.Keys, rule.Fields,
			rule.DefaultEnabled, uint16(rule.Status), mode,
		))
	}
	slices.SortFunc(allRules, func(a, b compiledVulnRule) int {
		return strings.Compare(a.id, b.id)
	})
	return allRules, nil
}

func buildSiteVulnOverrides(
	site compiledV2Site,
	allRules []compiledVulnRule,
	customByID map[string]vulnrules.CustomRule,
) []compiledVulnOverride {
	refs := make(map[string]sitepolicy.CustomRuleRef, len(site.doc.WAF.Vuln.CustomRules))
	for _, ref := range site.doc.WAF.Vuln.CustomRules {
		refs[ref.RuleID] = ref
	}
	overrides := make([]compiledVulnOverride, 0, len(allRules))
	for _, rule := range allRules {
		if custom, isCustom := customByID[rule.id]; isCustom {
			enabled, mode := customRuleEffective(custom, rule.mode, site.doc, refs)
			if enabled == rule.defaultEnabled && mode == rule.mode {
				continue
			}
			overrideMode := vulnOverrideModeInherit
			if mode != rule.mode {
				if mode == vulnRuleModeObserve {
					overrideMode = vulnOverrideModeObserve
				} else {
					overrideMode = vulnOverrideModeBlock
				}
			}
			overrides = append(overrides, compiledVulnOverride{
				ruleID:  rule.id,
				enabled: enabled,
				mode:    overrideMode,
			})
			continue
		}
		enabled := rule.defaultEnabled
		if override, ok := site.doc.WAF.Vuln.RuleOverrides[rule.id]; ok {
			enabled = override
		}
		if familyEnabled, ok := site.doc.WAF.Vuln.FamilyOverrides[string(rule.family)]; ok && !familyEnabled {
			enabled = false
		}
		if enabled == rule.defaultEnabled {
			continue
		}
		overrides = append(overrides, compiledVulnOverride{
			ruleID:  rule.id,
			enabled: enabled,
		})
	}
	slices.SortFunc(overrides, func(a, b compiledVulnOverride) int {
		return strings.Compare(a.ruleID, b.ruleID)
	})
	return overrides
}

func customRuleEffective(
	rule vulnrules.CustomRule,
	ruleMode uint8,
	siteDoc sitepolicy.Document,
	refs map[string]sitepolicy.CustomRuleRef,
) (bool, uint8) {
	enabled := false
	mode := ruleMode
	if ref, ok := refs[rule.ID]; ok {
		if ref.Enabled != nil {
			enabled = *ref.Enabled
		} else {
			enabled = rule.DefaultEnabled
		}
		if ref.Mode != nil {
			switch vulnrules.RuleMode(*ref.Mode) {
			case vulnrules.RuleModeObserve:
				mode = vulnRuleModeObserve
			case vulnrules.RuleModeBlock:
				mode = vulnRuleModeBlock
			}
		}
	}
	if siteDoc.Mode != sitepolicy.ModeEnforce {
		mode = vulnRuleModeObserve
	}
	return enabled, mode
}

func validateDefaultPolicyReferences(
	policy ruleconfig.DefaultPolicy,
	vulnFamilies map[string]struct{},
	knownRules map[string]vulnrules.Rule,
) error {
	for familyID := range policy.WAF.Common.FamilyOverrides {
		family, ok := vulnrules.ParseFamily(familyID)
		if !ok || !vulnrules.IsCommonFamily(family) {
			return fmt.Errorf(
				"default protection policy common family override references unknown family %q",
				familyID,
			)
		}
	}
	for familyID := range policy.WAF.Vuln.FamilyOverrides {
		if _, ok := vulnFamilies[familyID]; !ok {
			return fmt.Errorf(
				"default protection policy vulnerability family override references unknown family %q",
				familyID,
			)
		}
	}
	for ruleID := range policy.WAF.Vuln.RuleOverrides {
		if _, ok := knownRules[ruleID]; !ok {
			return fmt.Errorf(
				"default protection policy vulnerability rule override references unknown rule ID %q",
				ruleID,
			)
		}
	}
	return nil
}

func encodeVulnRulesSection(rules []compiledVulnRule) ([]byte, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(rules)))
	for _, rule := range rules {
		matcher, err := encodeVulnMatcher(rule.matcher)
		if err != nil {
			return nil, fmt.Errorf("vulnerability rule %q: %w", rule.id, err)
		}
		confidence, err := encodeVulnConfidence(rule.confidence)
		if err != nil {
			return nil, fmt.Errorf("vulnerability rule %q: %w", rule.id, err)
		}
		fieldMask, err := vulnFieldMask(rule.fields)
		if err != nil {
			return nil, fmt.Errorf("vulnerability rule %q: %w", rule.id, err)
		}
		if rule.status < 100 || rule.status > 599 {
			return nil, fmt.Errorf(
				"vulnerability rule %q status %d must be between 100 and 599",
				rule.id,
				rule.status,
			)
		}

		payload = appendU16Text(payload, rule.id)
		payload = appendU16Text(payload, string(rule.family))
		payload = append(payload, confidence, matcher, encodeVulnRuleFlags(rule))
		payload = append(payload, rule.mode)
		payload = binary.LittleEndian.AppendUint16(payload, rule.status)
		payload = binary.LittleEndian.AppendUint32(payload, fieldMask)

		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(rule.patterns)))
		for _, pattern := range rule.patterns {
			payload = appendU16Text(payload, pattern)
		}
		if rule.requires == nil {
			payload = binary.LittleEndian.AppendUint16(payload, 0)
		} else {
			payload = appendU16Text(payload, *rule.requires)
		}
		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(rule.keys)))
		for _, key := range rule.keys {
			payload = appendU16Text(payload, key)
		}
	}
	return payload, nil
}

func encodeVulnOverridesSection(sites []compiledVulnSite) []byte {
	if len(sites) == 0 {
		return nil
	}
	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(sites)))
	for _, site := range sites {
		payload = appendU16Text(payload, site.id)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(len(site.overrides)))
		for _, override := range site.overrides {
			payload = appendU16Text(payload, override.ruleID)
			payload = append(payload, encodeBool(override.enabled), override.mode, 0, 0)
		}
	}
	return payload
}

func encodeVulnRuleMode(mode vulnrules.RuleMode) (uint8, error) {
	switch mode {
	case vulnrules.RuleModeObserve:
		return vulnRuleModeObserve, nil
	case vulnrules.RuleModeBlock:
		return vulnRuleModeBlock, nil
	default:
		return 0, fmt.Errorf("default_mode %q must be observe or block", mode)
	}
}

func encodeVulnMatcher(matcher vulnrules.Matcher) (uint8, error) {
	switch matcher {
	case vulnrules.MatcherLiteral:
		return vulnMatcherLiteral, nil
	case vulnrules.MatcherLiteralInsensitive:
		return vulnMatcherLiteralInsensitive, nil
	case vulnrules.MatcherRegex:
		return vulnMatcherRegex, nil
	default:
		return 0, fmt.Errorf("matcher %q must be literal, literal_insensitive, or regex", matcher)
	}
}

func encodeVulnConfidence(confidence vulnrules.Confidence) (uint8, error) {
	switch confidence {
	case vulnrules.ConfidenceLow:
		return vulnConfidenceLow, nil
	case vulnrules.ConfidenceMedium:
		return vulnConfidenceMedium, nil
	case vulnrules.ConfidenceHigh:
		return vulnConfidenceHigh, nil
	default:
		return 0, fmt.Errorf("confidence %q must be low, medium, or high", confidence)
	}
}

func vulnFieldMask(fields []vulnrules.Field) (uint32, error) {
	var mask uint32
	for _, field := range fields {
		bit, ok := vulnFieldMaskBits[field]
		if !ok {
			return 0, fmt.Errorf("field %q is not recognized", field)
		}
		mask |= bit
	}
	return mask, nil
}

func encodeVulnRuleFlags(rule compiledVulnRule) uint8 {
	if rule.defaultEnabled {
		return vulnRuleFlagDefaultEnabled
	}
	return 0
}

func vulnStats(plan *compiledVulnPlan) VulnStats {
	if plan == nil {
		return VulnStats{}
	}
	return plan.stats
}
