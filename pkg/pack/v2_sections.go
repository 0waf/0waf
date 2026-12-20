package pack

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
)

// Pack v2 extension section types from the Phase 2B1/2B2a/2B2b contracts.
const (
	SectionTypeAllowlist       uint32 = 1
	SectionTypeHTTP            uint32 = 2
	SectionTypeExceptions      uint32 = 3
	SectionTypeCC              uint32 = 4
	SectionTypeGeoIP           uint32 = 5
	SectionTypeVulnRules       uint32 = 6
	SectionTypeVulnOverrides   uint32 = 7
	SectionTypeAllowlistScoped uint32 = 8

	sectionFlagsNone uint32 = 0
)

// Pack v2 allowlist path kinds.
const (
	allowlistPathAny    uint8 = 0
	allowlistPathExact  uint8 = 1
	allowlistPathPrefix uint8 = 2
)

// Pack v2 exception target and path kinds.
const (
	exceptionTargetRuleID uint8 = 1
	exceptionTargetFamily uint8 = 2

	exceptionPathAny    uint8 = 0
	exceptionPathExact  uint8 = 1
	exceptionPathPrefix uint8 = 2
)

// Pack v2 CC key/action and GeoIP mode/unknown values.
const (
	ccKeyIP         uint8 = 0
	ccKeyIPPath     uint8 = 1
	ccActionBlock   uint8 = 0
	ccActionObserve uint8 = 1

	geoModeBlock    uint8 = 0
	geoModeObserve  uint8 = 1
	geoUnknownAllow uint8 = 0
	geoUnknownBlock uint8 = 1
)

// Exception section bounds shared with the C loader.
const (
	maxExceptionSites      = 4096
	maxExceptionRulesTotal = 16384
	maxExceptionSection    = 16 << 20
)

type v2Section struct {
	sectionType uint32
	payload     []byte
}

func compileV2Sections(
	sites []compiledV2Site,
	now time.Time,
	vuln *compiledVulnPlan,
) ([]byte, error) {
	allowlistPayload, err := compileAllowlistSection(sites, now)
	if err != nil {
		return nil, err
	}
	httpPayload, err := compileHTTPSection(sites)
	if err != nil {
		return nil, err
	}
	exceptionsPayload, err := compileExceptionsSection(sites, now)
	if err != nil {
		return nil, err
	}
	ccPayload, err := compileCCSection(sites, now)
	if err != nil {
		return nil, err
	}
	geoPayload, err := compileGeoIPSection(sites)
	if err != nil {
		return nil, err
	}

	sections := make([]v2Section, 0, 7)
	addSection := func(sectionType uint32, payload []byte) {
		if payload != nil {
			sections = append(sections, v2Section{sectionType: sectionType, payload: payload})
		}
	}
	addSection(SectionTypeAllowlistScoped, allowlistPayload)
	addSection(SectionTypeHTTP, httpPayload)
	addSection(SectionTypeExceptions, exceptionsPayload)
	addSection(SectionTypeCC, ccPayload)
	addSection(SectionTypeGeoIP, geoPayload)
	if vuln != nil {
		vulnRulesPayload, err := encodeVulnRulesSection(vuln.rules)
		if err != nil {
			return nil, err
		}
		addSection(SectionTypeVulnRules, vulnRulesPayload)
		if vulnOverridesPayload := encodeVulnOverridesSection(vuln.sites); vulnOverridesPayload != nil {
			addSection(SectionTypeVulnOverrides, vulnOverridesPayload)
		}
	}

	out := make([]byte, 0, 4)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(sections)))
	for _, section := range sections {
		out = binary.LittleEndian.AppendUint32(out, section.sectionType)
		out = binary.LittleEndian.AppendUint32(out, sectionFlagsNone)
		out = binary.LittleEndian.AppendUint64(out, uint64(len(section.payload)))
		out = append(out, section.payload...)
	}
	return out, nil
}

func compileAllowlistSection(sites []compiledV2Site, now time.Time) ([]byte, error) {
	type scopedRule struct {
		siteID string
		rule   sitepolicy.AllowlistRule
	}
	rules := make([]scopedRule, 0)
	owners := make(map[string]string)
	for _, site := range sites {
		if !site.doc.Allowlist.Enabled {
			continue
		}
		for _, rule := range site.doc.Allowlist.Rules {
			if rule.IsExpired(now) {
				continue
			}
			if owner, ok := owners[rule.ID]; ok {
				return nil, fmt.Errorf(
					"duplicate allowlist rule id %q in sites %q and %q",
					rule.ID,
					owner,
					site.id,
				)
			}
			owners[rule.ID] = site.id
			rules = append(rules, scopedRule{siteID: site.id, rule: rule})
		}
	}
	if len(rules) == 0 {
		return nil, nil
	}
	slices.SortFunc(rules, func(a, b scopedRule) int {
		return strings.Compare(a.rule.ID, b.rule.ID)
	})

	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(rules)))
	for _, rule := range rules {
		payload = appendU16Text(payload, rule.siteID)
		payload = appendU16Text(payload, rule.rule.ID)
		payload = appendU16Text(payload, rule.rule.CIDR)
		payload = append(payload, allowlistPathKind(rule.rule.Path.Type))
		payload = appendU16Text(payload, rule.rule.Path.Value)

		methodMask, err := sitepolicy.MethodMask(rule.rule.Methods)
		if err != nil {
			return nil, fmt.Errorf("allowlist rule %q methods: %w", rule.rule.ID, err)
		}
		payload = binary.LittleEndian.AppendUint32(payload, methodMask)

		var expiresAtUnix uint64
		if rule.rule.ExpiresAt != nil {
			expiresAt, err := time.Parse(time.RFC3339, *rule.rule.ExpiresAt)
			if err != nil {
				return nil, fmt.Errorf("allowlist rule %q expires_at: %w", rule.rule.ID, err)
			}
			expiresAtUnix = uint64(expiresAt.Unix())
		}
		payload = binary.LittleEndian.AppendUint64(payload, expiresAtUnix)
		payload = append(payload, rule.rule.BypassMask)
		payload = append(payload, encodeBool(rule.rule.Enabled))
		payload = binary.LittleEndian.AppendUint16(payload, 0) // reserved
	}
	return payload, nil
}

func compileHTTPSection(sites []compiledV2Site) ([]byte, error) {
	enabled := make([]compiledV2Site, 0, len(sites))
	for _, site := range sites {
		if site.doc.HTTP.Enabled {
			enabled = append(enabled, site)
		}
	}
	if len(enabled) == 0 {
		return nil, nil
	}

	payload := binary.LittleEndian.AppendUint32(nil, uint32(len(enabled)))
	for _, site := range enabled {
		payload = appendU16Text(payload, site.id)
		payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.HTTP.MaxURLBytes))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.HTTP.MaxHeaderCount))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.HTTP.MaxHeaderBytes))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.HTTP.MaxBodyBytes))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(site.doc.HTTP.MaxUploadBytes))

		methodMask, err := sitepolicy.MethodMask(site.doc.HTTP.AllowedMethods)
		if err != nil {
			return nil, fmt.Errorf("site %q http.allowed_methods: %w", site.id, err)
		}
		payload = binary.LittleEndian.AppendUint32(payload, methodMask)

		payload = binary.LittleEndian.AppendUint16(payload, uint16(len(site.doc.HTTP.AllowedContentTypes)))
		for _, contentType := range site.doc.HTTP.AllowedContentTypes {
			payload = appendU16Text(payload, contentType)
		}
	}
	return payload, nil
}

func compileExceptionsSection(sites []compiledV2Site, now time.Time) ([]byte, error) {
	entries := make([]byte, 0)
	siteCount := uint32(0)
	totalRules := 0
	for _, site := range sites {
		if !site.doc.Exceptions.Enabled {
			continue
		}
		rules := make([]sitepolicy.ExceptionRule, 0, len(site.doc.Exceptions.Rules))
		for _, rule := range site.doc.Exceptions.Rules {
			if !rule.Enabled || rule.IsExpired(now) {
				continue
			}
			rules = append(rules, rule)
		}
		if len(rules) == 0 {
			continue
		}
		if siteCount >= maxExceptionSites {
			return nil, fmt.Errorf("exceptions section has more than %d sites", maxExceptionSites)
		}
		if len(rules) > maxExceptionRulesTotal-totalRules {
			return nil, fmt.Errorf(
				"exceptions section has more than %d rules",
				maxExceptionRulesTotal,
			)
		}
		totalRules += len(rules)
		slices.SortFunc(rules, func(a, b sitepolicy.ExceptionRule) int {
			return strings.Compare(a.ID, b.ID)
		})
		for i := 1; i < len(rules); i++ {
			if rules[i-1].ID == rules[i].ID {
				return nil, fmt.Errorf("site %q has duplicate exception id %q", site.id, rules[i].ID)
			}
		}

		entries = appendU16Text(entries, site.id)
		entries = binary.LittleEndian.AppendUint32(entries, uint32(len(rules)))
		for _, rule := range rules {
			entries = appendU16Text(entries, rule.ID)

			targetKind, err := encodeExceptionTargetKind(rule.Target.Kind)
			if err != nil {
				return nil, fmt.Errorf("site %q exception %q target: %w", site.id, rule.ID, err)
			}
			entries = append(entries, targetKind)
			entries = appendU16Text(entries, rule.Target.Value)

			pathKind, err := encodePathKind(rule.Path.Type)
			if err != nil {
				return nil, fmt.Errorf("site %q exception %q path: %w", site.id, rule.ID, err)
			}
			entries = append(entries, pathKind)
			entries = appendU16Text(entries, rule.Path.Value)

			methodMask, err := sitepolicy.MethodMask(rule.Methods)
			if err != nil {
				return nil, fmt.Errorf("site %q exception %q methods: %w", site.id, rule.ID, err)
			}
			entries = binary.LittleEndian.AppendUint32(entries, methodMask)
			entries = binary.LittleEndian.AppendUint32(entries, uint32(len(rule.CIDRs)))
			for _, cidr := range rule.CIDRs {
				entries = appendU16Text(entries, cidr)
			}

			var expiresAtUnix uint64
			if rule.ExpiresAt != nil {
				expiresAt, err := time.Parse(time.RFC3339, *rule.ExpiresAt)
				if err != nil {
					return nil, fmt.Errorf("site %q exception %q expires_at: %w", site.id, rule.ID, err)
				}
				expiresAtUnix = uint64(expiresAt.Unix())
			}
			entries = binary.LittleEndian.AppendUint64(entries, expiresAtUnix)
			entries = append(entries, encodeBool(rule.Enabled))
			entries = append(entries, 0, 0, 0) // reserved
		}
		siteCount++
	}
	if siteCount == 0 {
		return nil, nil
	}

	payload := binary.LittleEndian.AppendUint32(nil, siteCount)
	payload = append(payload, entries...)
	if len(payload) > maxExceptionSection {
		return nil, fmt.Errorf(
			"exceptions section length %d exceeds %d bytes",
			len(payload),
			maxExceptionSection,
		)
	}
	return payload, nil
}

func compileCCSection(sites []compiledV2Site, now time.Time) ([]byte, error) {
	entries := make([]byte, 0)
	siteCount := uint32(0)
	for _, site := range sites {
		if !site.doc.CC.Enabled {
			continue
		}
		rules := make([]sitepolicy.CCRule, 0, len(site.doc.CC.Rules))
		for _, rule := range site.doc.CC.Rules {
			if !rule.Enabled || rule.IsExpired(now) {
				continue
			}
			rules = append(rules, rule)
		}
		if len(rules) == 0 {
			continue
		}
		slices.SortFunc(rules, func(a, b sitepolicy.CCRule) int {
			return strings.Compare(a.ID, b.ID)
		})
		for i := 1; i < len(rules); i++ {
			if rules[i-1].ID == rules[i].ID {
				return nil, fmt.Errorf("site %q has duplicate cc rule id %q", site.id, rules[i].ID)
			}
		}

		entries = appendU16Text(entries, site.id)
		entries = binary.LittleEndian.AppendUint32(entries, uint32(len(rules)))
		for _, rule := range rules {
			entries = appendU16Text(entries, rule.ID)

			pathKind, err := encodePathKind(rule.Path.Type)
			if err != nil {
				return nil, fmt.Errorf("site %q cc rule %q path: %w", site.id, rule.ID, err)
			}
			entries = append(entries, pathKind)
			entries = appendU16Text(entries, rule.Path.Value)

			keyKind, err := encodeCCKey(rule.Key)
			if err != nil {
				return nil, fmt.Errorf("site %q cc rule %q key: %w", site.id, rule.ID, err)
			}
			entries = append(entries, keyKind)
			entries = binary.LittleEndian.AppendUint32(entries, uint32(rule.Threshold))
			entries = binary.LittleEndian.AppendUint32(entries, uint32(rule.WindowSeconds))

			action, err := encodeCCAction(rule.Action)
			if err != nil {
				return nil, fmt.Errorf("site %q cc rule %q action: %w", site.id, rule.ID, err)
			}
			entries = append(entries, action)
			entries = binary.LittleEndian.AppendUint16(entries, uint16(rule.Status))
			entries = append(entries, encodeBool(rule.Enabled))
			entries = append(entries, 0, 0, 0) // reserved
		}
		siteCount++
	}
	if siteCount == 0 {
		return nil, nil
	}

	payload := binary.LittleEndian.AppendUint32(nil, siteCount)
	payload = append(payload, entries...)
	return payload, nil
}

func compileGeoIPSection(sites []compiledV2Site) ([]byte, error) {
	entries := make([]byte, 0)
	siteCount := uint32(0)
	for _, site := range sites {
		if !site.doc.Geo.Enabled || len(site.doc.Geo.Countries) == 0 {
			continue
		}
		mode, err := encodeGeoMode(site.doc.Geo.Mode)
		if err != nil {
			return nil, fmt.Errorf("site %q geo.mode: %w", site.id, err)
		}
		unknown, err := encodeGeoUnknown(site.doc.Geo.Unknown)
		if err != nil {
			return nil, fmt.Errorf("site %q geo.unknown: %w", site.id, err)
		}

		entries = appendU16Text(entries, site.id)
		entries = append(entries, encodeBool(site.doc.Geo.Enabled))
		entries = append(entries, mode)
		entries = append(entries, unknown)
		entries = binary.LittleEndian.AppendUint16(
			entries,
			uint16(len(site.doc.Geo.Countries)),
		)
		for _, country := range site.doc.Geo.Countries {
			entries = appendU16Text(entries, country)
		}
		siteCount++
	}
	if siteCount == 0 {
		return nil, nil
	}

	payload := binary.LittleEndian.AppendUint32(nil, siteCount)
	payload = append(payload, entries...)
	return payload, nil
}

func encodeCCKey(key string) (uint8, error) {
	switch key {
	case sitepolicy.CCKeyIP:
		return ccKeyIP, nil
	case sitepolicy.CCKeyIPPath:
		return ccKeyIPPath, nil
	default:
		return 0, fmt.Errorf("key %q must be ip or ip+path", key)
	}
}

func encodeCCAction(action string) (uint8, error) {
	switch action {
	case sitepolicy.CCActionBlock:
		return ccActionBlock, nil
	case sitepolicy.CCActionObserve:
		return ccActionObserve, nil
	default:
		return 0, fmt.Errorf("action %q must be block or observe", action)
	}
}

func encodeGeoMode(mode string) (uint8, error) {
	switch mode {
	case sitepolicy.GeoModeBlock:
		return geoModeBlock, nil
	case sitepolicy.GeoModeObserve:
		return geoModeObserve, nil
	default:
		return 0, fmt.Errorf("mode %q must be block or observe", mode)
	}
}

func encodeGeoUnknown(unknown string) (uint8, error) {
	switch unknown {
	case sitepolicy.GeoUnknownAllow:
		return geoUnknownAllow, nil
	case sitepolicy.GeoUnknownBlock:
		return geoUnknownBlock, nil
	default:
		return 0, fmt.Errorf("unknown %q must be allow or block", unknown)
	}
}

func encodeExceptionTargetKind(kind string) (uint8, error) {
	switch kind {
	case sitepolicy.ExceptionTargetRuleID:
		return exceptionTargetRuleID, nil
	case sitepolicy.ExceptionTargetFamily:
		return exceptionTargetFamily, nil
	default:
		return 0, fmt.Errorf("kind %q must be rule_id or family", kind)
	}
}

func encodePathKind(pathType string) (uint8, error) {
	switch pathType {
	case sitepolicy.PathAny:
		return allowlistPathAny, nil
	case sitepolicy.PathExact:
		return allowlistPathExact, nil
	case sitepolicy.PathPrefix:
		return allowlistPathPrefix, nil
	default:
		return 0, fmt.Errorf("type %q must be any, exact, or prefix", pathType)
	}
}

func allowlistPathKind(pathType string) uint8 {
	switch pathType {
	case sitepolicy.PathExact:
		return allowlistPathExact
	case sitepolicy.PathPrefix:
		return allowlistPathPrefix
	default:
		return allowlistPathAny
	}
}

func appendU16Text(buffer []byte, value string) []byte {
	buffer = binary.LittleEndian.AppendUint16(buffer, uint16(len(value)))
	return append(buffer, value...)
}
