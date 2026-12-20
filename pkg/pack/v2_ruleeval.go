package pack

import (
	"encoding/binary"
	"fmt"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
)

// CompileCustomRuleTestV2 compiles a minimal Pack v2 containing exactly one
// enabled vulnerability rule in an enforce-mode site. It is used to validate
// custom rules and run waf-eval against a single rule without a vulnerability
// catalog or other policy stages.
func CompileCustomRuleTestV2(
	siteID string,
	rule vulnrules.CustomRule,
	now time.Time,
) ([]byte, error) {
	if err := validateString("test site id", siteID); err != nil {
		return nil, err
	}
	normalized, err := vulnrules.NormalizeCustomRules([]vulnrules.CustomRule{rule})
	if err != nil {
		return nil, err
	}
	rule = normalized[0]
	mode, err := encodeVulnRuleMode(rule.DefaultMode)
	if err != nil {
		return nil, fmt.Errorf("custom rule %q: %w", rule.ID, err)
	}

	doc := sitepolicy.Default()
	doc.Mode = sitepolicy.ModeEnforce
	doc.FailMode = sitepolicy.FailModeClosed
	doc.WAF.Common.Enabled = false
	doc.WAF.Vuln.Enabled = true
	doc.WAF.Vuln.FamilyOverrides = map[string]bool{}
	doc.WAF.Vuln.RuleOverrides = map[string]bool{}
	doc.WAF.Vuln.CustomRules = []sitepolicy.CustomRuleRef{{RuleID: rule.ID}}
	doc, err = doc.Normalize()
	if err != nil {
		return nil, fmt.Errorf("test site policy: %w", err)
	}
	if err := doc.ValidateNormalized(); err != nil {
		return nil, fmt.Errorf("test site policy: %w", err)
	}
	commonFamilyMask, err := encodeCommonFamilyMask(doc)
	if err != nil {
		return nil, fmt.Errorf("test site policy: %w", err)
	}

	sites := []compiledV2Site{{
		id:               siteID,
		doc:              doc,
		commonFamilyMask: commonFamilyMask,
	}}
	plan := &compiledVulnPlan{rules: []compiledVulnRule{newCompiledVulnRule(
		rule.ID,
		rule.Family,
		rule.Confidence,
		rule.Matcher,
		rule.Patterns,
		rule.Requires,
		rule.Keys,
		rule.Fields,
		true,
		uint16(rule.Status),
		mode,
	)}}

	payload := make([]byte, 0, estimatePayloadSizeV2(sites))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(sites)))
	site := &sites[0]
	payload = appendSiteHeader(
		payload,
		site.id,
		encodeMode(site.doc.Mode),
		encodeFailMode(site.doc.FailMode),
		encodeBlockLevel(site.doc.WAF.Common.BlockLevel),
		encodeSiteFlags(site.doc),
	)
	payload = binary.LittleEndian.AppendUint32(payload, site.commonFamilyMask)
	payload = append(payload, encodeBodyMode(site.doc.WAF.Body.Mode))
	payload = append(payload, encodeBool(site.doc.WAF.Body.StreamForward))
	payload = append(payload, encodeOverflow(site.doc.WAF.Body.Overflow))
	payload = append(payload, 0) // reserved
	payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.WAF.Body.WindowBytes))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.WAF.Body.OverlapBytes))
	payload = binary.LittleEndian.AppendUint64(payload, uint64(site.doc.WAF.Body.StreamLimit))
	payload = appendRuleTable(payload, site.rules)
	sections, err := compileV2Sections(sites, now, plan)
	if err != nil {
		return nil, err
	}
	payload = append(payload, sections...)

	artifact, err := assembleArtifact(FormatVersionV2, payload)
	if err != nil {
		return nil, err
	}
	return artifact.Bytes, nil
}
