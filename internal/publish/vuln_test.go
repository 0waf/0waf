package publish_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/publish"
	"github.com/0waf/0waf/pkg/pack"
)

const (
	goldenVulnDisabledPackHash = "sha256:def85ce8e9703967a48b6630e81bae7c421cb3c093a5b5a8ab57260f5164915d"
	goldenVulnDisabledPackSize = 208
)

func TestPreviewVulnDisabledKeepsNonVulnGoldenBytes(t *testing.T) {
	t.Parallel()

	input := validInput(t)
	if input.Policy.WAF.Vuln.Enabled {
		t.Fatal("validInput unexpectedly enables vuln rules")
	}
	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	direct, err := pack.CompileV2At(pack.Policy{
		Sites: []pack.Site{{
			ID:     input.Site.ID,
			Policy: &input.Policy,
			Rules:  input.Rules,
		}},
	}, input.EvaluationTime)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	if !bytes.Equal(plan.PackBytes, direct.Bytes) {
		t.Fatal("vuln-disabled preview differs from the non-vuln compiler")
	}
	if plan.PackSHA256 != direct.PackID() ||
		plan.PackSHA256 != goldenVulnDisabledPackHash ||
		len(plan.PackBytes) != goldenVulnDisabledPackSize {
		t.Fatalf(
			"vuln-disabled pack sha256=%q size=%d, want %q size %d",
			plan.PackSHA256,
			len(plan.PackBytes),
			goldenVulnDisabledPackHash,
			goldenVulnDisabledPackSize,
		)
	}
	if plan.Manifest.PackSHA256 != plan.PackSHA256 ||
		plan.Manifest.PackSizeBytes != len(plan.PackBytes) {
		t.Fatalf("manifest = %+v, pack sha256=%q size=%d",
			plan.Manifest, plan.PackSHA256, len(plan.PackBytes))
	}
	for _, section := range decodePublishV2Sections(t, plan.PackBytes) {
		if section.sectionType == pack.SectionTypeVulnRules ||
			section.sectionType == pack.SectionTypeVulnOverrides {
			t.Fatalf("vuln-disabled pack emitted section type %d", section.sectionType)
		}
	}

	catalog := loadPublishFixtureCatalog(t)
	withValidOverride := input
	withValidOverride.RuleCatalog = &catalog
	withValidOverride.Policy.WAF.Vuln.RuleOverrides = map[string]bool{
		catalog.SortedRules()[0].ID: false,
	}
	overridden, err := preview(withValidOverride)
	if err != nil {
		t.Fatalf("Preview with valid disabled override: %v", err)
	}
	if !bytes.Equal(overridden.PackBytes, plan.PackBytes) ||
		overridden.PackSHA256 != plan.PackSHA256 {
		t.Fatal("valid override changed pack bytes while vuln is disabled")
	}
}

func TestPreviewVulnEnabledEmitsCatalogRulesAndOverrides(t *testing.T) {
	t.Parallel()

	catalog := loadPublishFixtureCatalog(t)
	sorted := catalog.SortedRules()
	if len(sorted) != 8 {
		t.Fatalf("fixture catalog rules = %d, want 8", len(sorted))
	}
	defaultEnabled := make([]string, 0, len(sorted))
	for _, rule := range sorted {
		if rule.DefaultEnabled {
			defaultEnabled = append(defaultEnabled, rule.ID)
		}
	}
	if len(defaultEnabled) < 3 {
		t.Fatalf("fixture default-enabled rules = %d, want at least 3", len(defaultEnabled))
	}
	firstID := defaultEnabled[0]
	middleID := defaultEnabled[len(defaultEnabled)/2]
	lastID := defaultEnabled[len(defaultEnabled)-1]
	overrides := map[string]bool{
		firstID:  false,
		middleID: false,
		lastID:   true, // matches default_enabled and must not be emitted
	}

	input := validInput(t)
	baseline, err := preview(input)
	if err != nil {
		t.Fatalf("Preview baseline: %v", err)
	}
	input.RuleCatalog = &catalog
	input.Policy.WAF.Vuln.Enabled = true
	input.Policy.WAF.Vuln.RuleOverrides = overrides

	plan, err := preview(input)
	if err != nil {
		t.Fatalf("Preview vuln enabled: %v", err)
	}
	direct, stats, err := pack.CompileV2VulnAt(pack.Policy{
		Sites: []pack.Site{{
			ID:     input.Site.ID,
			Policy: &input.Policy,
			Rules:  input.Rules,
		}},
	}, catalog, input.EvaluationTime)
	if err != nil {
		t.Fatalf("CompileV2VulnAt: %v", err)
	}
	wantStats := pack.VulnStats{
		Rules:     len(sorted),
		Sites:     1,
		Overrides: 2,
	}
	if stats != wantStats {
		t.Fatalf("vuln stats = %+v, want %+v", stats, wantStats)
	}
	if !bytes.Equal(plan.PackBytes, direct.Bytes) ||
		plan.PackSHA256 != direct.PackID() {
		t.Fatal("vuln-enabled preview differs from CompileV2VulnAt")
	}
	if plan.PackSHA256 == baseline.PackSHA256 {
		t.Fatal("vuln-enabled pack hash equals the vuln-disabled baseline")
	}
	if len(plan.PackBytes) <= len(baseline.PackBytes) {
		t.Fatalf(
			"vuln-enabled pack size %d is not larger than baseline %d",
			len(plan.PackBytes),
			len(baseline.PackBytes),
		)
	}
	if plan.Manifest.PackSHA256 != plan.PackSHA256 ||
		plan.Manifest.PackSizeBytes != len(plan.PackBytes) {
		t.Fatalf("manifest = %+v, pack sha256=%q size=%d",
			plan.Manifest, plan.PackSHA256, len(plan.PackBytes))
	}

	sections := decodePublishV2Sections(t, plan.PackBytes)
	rulesSection, rulesIndex := findPublishSection(
		t, sections, pack.SectionTypeVulnRules,
	)
	overridesSection, overridesIndex := findPublishSection(
		t, sections, pack.SectionTypeVulnOverrides,
	)
	if rulesIndex < 0 || overridesIndex < 0 {
		t.Fatalf(
			"sections = %+v, want vuln rules (%d) and vuln overrides (%d)",
			sections,
			pack.SectionTypeVulnRules,
			pack.SectionTypeVulnOverrides,
		)
	}
	if rulesIndex > overridesIndex {
		t.Fatal("vuln rules section is not emitted before vuln overrides")
	}
	if rulesSection.flags != 0 || overridesSection.flags != 0 {
		t.Fatalf(
			"vuln section flags = %d, %d, want 0",
			rulesSection.flags,
			overridesSection.flags,
		)
	}

	ruleIDs := decodePublishVulnRuleIDs(t, rulesSection.payload)
	if len(ruleIDs) != len(sorted) {
		t.Fatalf("vuln rules = %d, want %d", len(ruleIDs), len(sorted))
	}
	wantIDs := make([]string, len(sorted))
	for i, rule := range sorted {
		wantIDs[i] = rule.ID
	}
	if !reflect.DeepEqual(ruleIDs, wantIDs) {
		t.Fatal("emitted vuln rule IDs do not match the sorted fixture catalog")
	}

	overrideSites := decodePublishVulnOverrides(t, overridesSection.payload)
	wantOverrideSites := []decodedPublishOverrideSite{{
		siteID: input.Site.ID,
		overrides: []decodedPublishOverride{
			{ruleID: firstID, enabled: 0},
			{ruleID: middleID, enabled: 0},
		},
	}}
	if !reflect.DeepEqual(overrideSites, wantOverrideSites) {
		t.Fatalf(
			"vuln overrides = %+v, want %+v",
			overrideSites,
			wantOverrideSites,
		)
	}

	defaultOnlyInput := input
	defaultOnlyInput.Policy.WAF.Vuln.RuleOverrides = map[string]bool{lastID: true}
	defaultOnly, err := preview(defaultOnlyInput)
	if err != nil {
		t.Fatalf("Preview vuln enabled with default-matching override: %v", err)
	}
	sections = decodePublishV2Sections(t, defaultOnly.PackBytes)
	if _, index := findPublishSection(t, sections, pack.SectionTypeVulnRules); index < 0 {
		t.Fatal("vuln-enabled pack without real overrides omitted the vuln rules section")
	}
	if _, index := findPublishSection(t, sections, pack.SectionTypeVulnOverrides); index >= 0 {
		t.Fatal("default-matching override emitted a vuln overrides section")
	}
}

func TestPreviewVulnOverridesDeterministicAcrossMapIteration(t *testing.T) {
	t.Parallel()

	catalog := loadPublishFixtureCatalog(t)
	sorted := catalog.SortedRules()
	ids := make([]string, 0, len(sorted))
	for _, rule := range sorted {
		if rule.DefaultEnabled {
			ids = append(ids, rule.ID)
		}
	}
	if len(ids) == 0 {
		t.Fatal("fixture catalog has no default-enabled rules")
	}
	buildInput := func(order []string) previewInput {
		input := validInput(t)
		input.RuleCatalog = &catalog
		input.Policy.WAF.Vuln.Enabled = true
		overrides := make(map[string]bool, len(order))
		for _, ruleID := range order {
			overrides[ruleID] = false
		}
		input.Policy.WAF.Vuln.RuleOverrides = overrides
		return input
	}

	input := buildInput(ids)
	first, err := preview(input)
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	for i := 0; i < 32; i++ {
		next, err := preview(input)
		if err != nil {
			t.Fatalf("Preview iteration %d: %v", i, err)
		}
		if !bytes.Equal(first.PackBytes, next.PackBytes) ||
			first.PackSHA256 != next.PackSHA256 {
			t.Fatalf("preview iteration %d produced nondeterministic pack bytes", i)
		}
	}

	reversed := append([]string(nil), ids...)
	slices.Reverse(reversed)
	reordered, err := preview(buildInput(reversed))
	if err != nil {
		t.Fatalf("Preview reversed override insertion order: %v", err)
	}
	if !bytes.Equal(first.PackBytes, reordered.PackBytes) ||
		first.PackSHA256 != reordered.PackSHA256 {
		t.Fatal("override map insertion order changed pack bytes")
	}

	sections := decodePublishV2Sections(t, first.PackBytes)
	overridesSection, index := findPublishSection(
		t, sections, pack.SectionTypeVulnOverrides,
	)
	if index < 0 {
		t.Fatal("vuln overrides section was not emitted")
	}
	overrideSites := decodePublishVulnOverrides(t, overridesSection.payload)
	if len(overrideSites) != 1 || len(overrideSites[0].overrides) != len(ids) {
		t.Fatalf("override sites = %+v, want %d overrides", overrideSites, len(ids))
	}
	for i := 1; i < len(overrideSites[0].overrides); i++ {
		if overrideSites[0].overrides[i-1].ruleID >= overrideSites[0].overrides[i].ruleID {
			t.Fatal("vuln overrides are not sorted by rule ID")
		}
	}
}

func TestPreviewRejectsUnknownVulnOverride(t *testing.T) {
	t.Parallel()

	for _, enabled := range []bool{false, true} {
		enabled := enabled
		name := "vuln disabled"
		if enabled {
			name = "vuln enabled"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			input := validInput(t)
			input.Policy.WAF.Vuln.Enabled = enabled
			input.Policy.WAF.Vuln.RuleOverrides = map[string]bool{
				"vuln.does.not.exist": true,
			}
			_, err := preview(input)
			if err == nil {
				t.Fatal("Preview unexpectedly accepted unknown vuln override")
			}
			if !errors.Is(err, publish.ErrInvalidInput) {
				t.Fatalf("Preview error = %v, want ErrInvalidInput", err)
			}
			for _, want := range []string{
				"vuln.does.not.exist",
				input.Site.ID,
				"unknown rule ID",
			} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("Preview error = %v, want %q", err, want)
				}
			}
		})
	}
}

type decodedPublishSection struct {
	sectionType uint32
	flags       uint32
	payload     []byte
}

type decodedPublishOverride struct {
	ruleID  string
	enabled uint8
}

type decodedPublishOverrideSite struct {
	siteID    string
	overrides []decodedPublishOverride
}

func decodePublishV2Sections(t *testing.T, packBytes []byte) []decodedPublishSection {
	t.Helper()
	if len(packBytes) < pack.HeaderSize {
		t.Fatalf("pack length %d is shorter than header %d", len(packBytes), pack.HeaderSize)
	}
	payload := packBytes[pack.HeaderSize:]
	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("pack payload truncated at offset %d reading %d bytes", pos, n)
		}
		value := payload[pos : pos+n]
		pos += n
		return value
	}
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	u64 := func() uint64 { return binary.LittleEndian.Uint64(take(8)) }

	siteCount := u32()
	for i := uint32(0); i < siteCount; i++ {
		_ = take(int(u16()))
		_ = take(12)
		_ = take(4 + 4 + 8)
		ruleCount := u32()
		for j := uint32(0); j < ruleCount; j++ {
			_ = take(int(u16()))
			_ = take(2 + 1 + 1)
			_ = take(int(u16()))
		}
	}

	sectionCount := u32()
	if sectionCount > 16 {
		t.Fatalf("section count %d is unexpectedly large", sectionCount)
	}
	sections := make([]decodedPublishSection, 0, sectionCount)
	for i := uint32(0); i < sectionCount; i++ {
		sectionType := u32()
		flags := u32()
		length := u64()
		if length > uint64(len(payload)-pos) {
			t.Fatalf(
				"section type %d length %d exceeds remaining %d bytes",
				sectionType,
				length,
				len(payload)-pos,
			)
		}
		sections = append(sections, decodedPublishSection{
			sectionType: sectionType,
			flags:       flags,
			payload:     take(int(length)),
		})
	}
	if pos != len(payload) {
		t.Fatalf("pack payload has %d trailing bytes", len(payload)-pos)
	}
	return sections
}

func findPublishSection(
	t *testing.T,
	sections []decodedPublishSection,
	sectionType uint32,
) (decodedPublishSection, int) {
	t.Helper()
	var found decodedPublishSection
	index := -1
	for i, section := range sections {
		if section.sectionType != sectionType {
			continue
		}
		if index >= 0 {
			t.Fatalf("duplicate section type %d", sectionType)
		}
		found = section
		index = i
	}
	return found, index
}

func decodePublishVulnRuleIDs(t *testing.T, payload []byte) []string {
	t.Helper()
	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("vuln rules payload truncated at offset %d reading %d bytes", pos, n)
		}
		value := payload[pos : pos+n]
		pos += n
		return value
	}
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }

	ruleCount := u32()
	ids := make([]string, 0, ruleCount)
	for i := uint32(0); i < ruleCount; i++ {
		ids = append(ids, string(take(int(u16()))))
		_ = take(int(u16())) // family
		_ = take(6)          // confidence, matcher, flags, reserved
		_ = take(4)          // field mask
		patternCount := u16()
		for j := uint16(0); j < patternCount; j++ {
			_ = take(int(u16()))
		}
		_ = take(int(u16())) // requires
		keyCount := u16()
		for j := uint16(0); j < keyCount; j++ {
			_ = take(int(u16()))
		}
	}
	if pos != len(payload) {
		t.Fatalf("vuln rules payload has %d trailing bytes", len(payload)-pos)
	}
	return ids
}

func decodePublishVulnOverrides(
	t *testing.T,
	payload []byte,
) []decodedPublishOverrideSite {
	t.Helper()
	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("vuln overrides payload truncated at offset %d reading %d bytes", pos, n)
		}
		value := payload[pos : pos+n]
		pos += n
		return value
	}
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }

	siteCount := u32()
	sites := make([]decodedPublishOverrideSite, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		site := decodedPublishOverrideSite{siteID: string(take(int(u16())))}
		overrideCount := u32()
		site.overrides = make([]decodedPublishOverride, 0, overrideCount)
		for j := uint32(0); j < overrideCount; j++ {
			override := decodedPublishOverride{
				ruleID: string(take(int(u16()))),
			}
			override.enabled = take(1)[0]
			_ = take(3)
			site.overrides = append(site.overrides, override)
		}
		sites = append(sites, site)
	}
	if pos != len(payload) {
		t.Fatalf("vuln overrides payload has %d trailing bytes", len(payload)-pos)
	}
	return sites
}
