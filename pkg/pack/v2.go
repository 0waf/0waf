package pack

import (
	"encoding/binary"
	"fmt"
	"math"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

// Pack v2 site flag bits.
const (
	SiteFlagCommonEnabled uint8 = 1 << 0
	SiteFlagVulnEnabled   uint8 = 1 << 1
)

// Pack v2 Body mode values.
const (
	BodyModeHeaderOnly uint8 = 0
	BodyModeStream     uint8 = 1
	BodyModeBuffer     uint8 = 2
)

// Pack v2 Body overflow values.
const (
	BodyOverflowBlock   uint8 = 0
	BodyOverflowObserve uint8 = 1
	BodyOverflowAllow   uint8 = 2
)

type compiledV2Site struct {
	id               string
	doc              sitepolicy.Document
	rules            []Rule
	commonFamilyMask uint32
}

// CompileV2 validates the policy and returns a deterministic Pack v2.
//
// The v2 payload contains site policy fields before each rule table. Sites and
// rules are sorted by ID, all integers are little-endian. Allowlist rules whose
// expiry is at or before the current time are excluded. Extension sections are
// emitted in contract order (allowlist, HTTP, exceptions, CC, GeoIP) only when
// they contain entries.
func CompileV2(policy Policy) (Artifact, error) {
	return CompileV2At(policy, time.Now())
}

// CompileV2At is CompileV2 with an explicit expiry evaluation time.
func CompileV2At(policy Policy, now time.Time) (Artifact, error) {
	artifact, _, err := compileV2At(policy, now, nil)
	return artifact, err
}

// CompileV2Vuln compiles Pack v2 with the global vulnerability rule catalog
// and per-site subcategory/rule overrides. It returns the counts of the
// emitted type-6 and type-7 entries.
func CompileV2Vuln(policy Policy, catalog vulnrules.Catalog) (Artifact, VulnStats, error) {
	return CompileV2VulnAt(policy, catalog, time.Now())
}

// CompileV2VulnAt is CompileV2Vuln with an explicit expiry evaluation time.
func CompileV2VulnAt(
	policy Policy,
	catalog vulnrules.Catalog,
	now time.Time,
) (Artifact, VulnStats, error) {
	return compileV2At(policy, now, &catalog)
}

func compileV2At(
	policy Policy,
	now time.Time,
	catalog *vulnrules.Catalog,
) (Artifact, VulnStats, error) {
	if uint64(len(policy.Sites)) > math.MaxUint32 {
		return Artifact{}, VulnStats{}, fmt.Errorf("site count %d exceeds uint32", len(policy.Sites))
	}

	defaults := policy.ProtectionDefaults
	if defaults != nil {
		normalized, err := ruleconfig.NormalizeDefaultPolicy(*defaults)
		if err != nil {
			return Artifact{}, VulnStats{}, fmt.Errorf("protection defaults: %w", err)
		}
		defaults = &normalized
	}

	sites := make([]compiledV2Site, len(policy.Sites))
	for i, site := range policy.Sites {
		if err := validateString(fmt.Sprintf("sites[%d].id", i), site.ID); err != nil {
			return Artifact{}, VulnStats{}, err
		}

		doc, err := siteDocument(site).Normalize()
		if err != nil {
			return Artifact{}, VulnStats{}, fmt.Errorf("sites[%d].policy: %w", i, err)
		}
		doc = applyProtectionDefaults(doc, defaults)
		if err := doc.ValidateNormalized(); err != nil {
			return Artifact{}, VulnStats{}, fmt.Errorf("sites[%d].policy: %w", i, err)
		}
		commonFamilyMask, err := encodeCommonFamilyMask(doc)
		if err != nil {
			return Artifact{}, VulnStats{}, fmt.Errorf("sites[%d].policy: %w", i, err)
		}

		effective := Site{
			ID:         site.ID,
			Mode:       doc.Mode,
			FailMode:   doc.FailMode,
			BlockLevel: doc.WAF.Common.BlockLevel,
			Rules:      site.Rules,
		}
		if err := validateSite(effective, i); err != nil {
			return Artifact{}, VulnStats{}, err
		}

		sites[i] = compiledV2Site{
			id:               site.ID,
			doc:              doc,
			rules:            append([]Rule(nil), site.Rules...),
			commonFamilyMask: commonFamilyMask,
		}
	}

	if err := sortSitesByID(sites, func(site *compiledV2Site) string {
		return site.id
	}); err != nil {
		return Artifact{}, VulnStats{}, err
	}

	vulnPlan, err := compileVulnPlan(sites, catalog, defaults, policy.CustomRules)
	if err != nil {
		return Artifact{}, VulnStats{}, err
	}

	payload := make([]byte, 0, estimatePayloadSizeV2(sites))
	payload = binary.LittleEndian.AppendUint32(payload, uint32(len(sites)))
	for siteIndex := range sites {
		site := &sites[siteIndex]
		if err := sortAndCheckRules(site.id, site.rules); err != nil {
			return Artifact{}, VulnStats{}, err
		}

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
	}
	sections, err := compileV2Sections(sites, now, vulnPlan)
	if err != nil {
		return Artifact{}, VulnStats{}, err
	}
	payload = append(payload, sections...)

	artifact, err := assembleArtifact(FormatVersionV2, payload)
	if err != nil {
		return Artifact{}, VulnStats{}, err
	}
	return artifact, vulnStats(vulnPlan), nil
}

func applyProtectionDefaults(
	doc sitepolicy.Document,
	defaults *ruleconfig.DefaultPolicy,
) sitepolicy.Document {
	if defaults == nil {
		return doc
	}
	out := doc
	if doc.Mode == sitepolicy.ModeObserve {
		out.Mode = defaults.Mode
	}
	if doc.FailMode == sitepolicy.FailModeOpen {
		out.FailMode = defaults.FailMode
	}
	out.WAF.Common.Enabled = doc.WAF.Common.Enabled && defaults.WAF.Common.Enabled
	if doc.WAF.Common.BlockLevel == sitepolicy.BlockLevelMedium {
		out.WAF.Common.BlockLevel = defaults.WAF.Common.BlockLevel
	}
	out.WAF.Common.FamilyOverrides = mergeBoolOverrides(
		defaults.WAF.Common.FamilyOverrides,
		doc.WAF.Common.FamilyOverrides,
	)
	out.WAF.Vuln.Enabled = doc.WAF.Vuln.Enabled && defaults.WAF.Vuln.Enabled
	out.WAF.Vuln.FamilyOverrides = mergeBoolOverrides(
		defaults.WAF.Vuln.FamilyOverrides,
		doc.WAF.Vuln.FamilyOverrides,
	)
	out.WAF.Vuln.RuleOverrides = mergeBoolOverrides(
		defaults.WAF.Vuln.RuleOverrides,
		doc.WAF.Vuln.RuleOverrides,
	)
	return out
}

func mergeBoolOverrides(base, overrides map[string]bool) map[string]bool {
	merged := make(map[string]bool, len(base)+len(overrides))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range overrides {
		merged[key] = value
	}
	return merged
}

func siteDocument(site Site) sitepolicy.Document {
	if site.Policy != nil {
		return *site.Policy
	}

	doc := sitepolicy.Default()
	if site.Mode != "" {
		doc.Mode = site.Mode
	}
	if site.FailMode != "" {
		doc.FailMode = site.FailMode
	}
	if site.BlockLevel != "" {
		doc.WAF.Common.BlockLevel = site.BlockLevel
	}
	return doc
}

func encodeSiteFlags(doc sitepolicy.Document) uint8 {
	var flags uint8
	if doc.WAF.Common.Enabled {
		flags |= SiteFlagCommonEnabled
	}
	if doc.WAF.Vuln.Enabled {
		flags |= SiteFlagVulnEnabled
	}
	return flags
}

func encodeCommonFamilyMask(doc sitepolicy.Document) (uint32, error) {
	mask := vulnrules.FamilyMaskAll
	for familyID, enabled := range doc.WAF.Common.FamilyOverrides {
		family, ok := vulnrules.ParseFamily(familyID)
		if !ok || !vulnrules.IsCommonFamily(family) {
			return 0, fmt.Errorf(
				"waf.common.family_overrides references unknown common family %q",
				familyID,
			)
		}
		bit, _ := vulnrules.FamilyBit(family)
		if enabled {
			mask |= bit
		} else {
			mask &^= bit
		}
	}
	return mask, nil
}

func encodeBodyMode(mode string) uint8 {
	switch mode {
	case sitepolicy.BodyModeHeaderOnly:
		return BodyModeHeaderOnly
	case sitepolicy.BodyModeStream:
		return BodyModeStream
	case sitepolicy.BodyModeBuffer:
		return BodyModeBuffer
	default:
		return 0
	}
}

func encodeOverflow(overflow string) uint8 {
	switch overflow {
	case sitepolicy.OverflowBlock:
		return BodyOverflowBlock
	case sitepolicy.OverflowObserve:
		return BodyOverflowObserve
	case sitepolicy.OverflowAllow:
		return BodyOverflowAllow
	default:
		return 0
	}
}

func encodeBool(value bool) uint8 {
	if value {
		return 1
	}
	return 0
}

// Fixed encoded widths for v2 payload sections. Variable-length string fields
// are added separately; these constants capture only the framing bytes so the
// estimate stays readable and in sync with the uint16/uint32/uint64 widths.
const (
	v2AllowlistRuleFixBytes = 2*uint16FieldBytes + 1 + uint16FieldBytes + uint64FieldBytes + 1 + 1 + uint16FieldBytes
	v2SectionFixBytes       = uint16FieldBytes + 5*uint32FieldBytes + uint32FieldBytes + uint16FieldBytes
	v2ExceptionRuleFixBytes = uint16FieldBytes + 1 + uint16FieldBytes + 1 + uint16FieldBytes +
		uint32FieldBytes + uint32FieldBytes + uint64FieldBytes + 1 + 3
	v2CCRuleFixBytes = uint16FieldBytes + 1 + uint16FieldBytes + 1 +
		uint32FieldBytes + uint32FieldBytes + 1 + uint16FieldBytes + 1 + 3
)

func estimatePayloadSizeV2(sites []compiledV2Site) int {
	size := 2 * uint32FieldBytes // site count and section count
	for _, site := range sites {
		size += estimateSiteHeaderSize(site.id)
		size += v2SiteHeaderExtra
		size += estimateRuleTableSize(site.rules)
		for _, rule := range site.doc.Allowlist.Rules {
			size += v2AllowlistRuleFixBytes + len(rule.ID) + len(rule.CIDR) + len(rule.Path.Value)
		}
		size += v2SectionFixBytes + len(site.id)
		for _, contentType := range site.doc.HTTP.AllowedContentTypes {
			size += uint16FieldBytes + len(contentType)
		}
		for _, rule := range site.doc.Exceptions.Rules {
			size += v2ExceptionRuleFixBytes + len(rule.ID) + len(rule.Target.Value) + len(rule.Path.Value)
			for _, cidr := range rule.CIDRs {
				size += uint16FieldBytes + len(cidr)
			}
		}
		for _, rule := range site.doc.CC.Rules {
			size += v2CCRuleFixBytes + len(rule.ID) + len(rule.Path.Value)
		}
		for _, country := range site.doc.Geo.Countries {
			size += uint16FieldBytes + len(country)
		}
	}
	return size
}
