package rulecatalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
	embeddedcatalog "github.com/0waf/0waf/rules"
)

const (
	// MaxRuleDisplayNameBytes bounds vulnerability rule display names returned
	// by GET /api/v1/rules.
	MaxRuleDisplayNameBytes = 120

	// MaxPatternPreviewBytes bounds the single-line pattern preview returned
	// by GET /api/v1/rules.
	MaxPatternPreviewBytes = 120
)

// RuleDisplayFamily is one rule family with a Chinese display name.
type RuleDisplayFamily struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// RuleDisplayCommon is one common detector rule display entry.
type RuleDisplayCommon struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Family      string `json:"family"`
	FamilyName  string `json:"family_name"`
	Description string `json:"description"`
}

// RuleDisplayVuln is one vulnerability rule display entry. Requires and Keys
// stay internal to the rule catalog and are never echoed by this read-only
// view.
type RuleDisplayVuln struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Family         string   `json:"family"`
	FamilyName     string   `json:"family_name"`
	Confidence     string   `json:"confidence,omitempty"`
	Matcher        string   `json:"matcher,omitempty"`
	Fields         []string `json:"fields,omitempty"`
	DefaultEnabled bool     `json:"default_enabled"`
	PatternPreview string   `json:"pattern_preview,omitempty"`
}

// RuleCatalog is the read-only rule display metadata returned by
// GET /api/v1/rules.
type RuleCatalog struct {
	Common   []RuleDisplayCommon `json:"common"`
	Vuln     []RuleDisplayVuln   `json:"vuln"`
	Families []RuleDisplayFamily `json:"families"`
}

// BuildRuleCatalog combines the built-in common detector display metadata with
// a loaded vulnerability rule catalog. Common and vulnerability rules are
// sorted by ID, and families are sorted by ID and include every family
// referenced by either list.
func BuildRuleCatalog(catalog Catalog) RuleCatalog {
	common := make([]RuleDisplayCommon, 0, len(commonRuleSpecs))
	usedFamilies := make(map[string]struct{}, len(displayFamilyNames))
	for id, spec := range commonRuleSpecs {
		common = append(common, RuleDisplayCommon{
			ID:          id,
			Name:        spec.name,
			Family:      spec.family,
			FamilyName:  displayFamilyName(Family(spec.family)),
			Description: spec.description,
		})
		usedFamilies[spec.family] = struct{}{}
	}
	slices.SortFunc(common, func(a, b RuleDisplayCommon) int {
		return strings.Compare(a.ID, b.ID)
	})

	sortedVuln := catalog.SortedRules()
	vuln := make([]RuleDisplayVuln, 0, len(sortedVuln))
	for _, rule := range sortedVuln {
		preview := ""
		if len(rule.Patterns) > 0 {
			preview = patternPreview(rule.Patterns[0])
		}
		fields := make([]string, len(rule.Fields))
		for i, field := range rule.Fields {
			fields[i] = string(field)
		}
		vuln = append(vuln, RuleDisplayVuln{
			ID:             rule.ID,
			Name:           vulnRuleDisplayName(rule, preview),
			Family:         string(rule.Family),
			FamilyName:     displayFamilyName(rule.Family),
			Confidence:     string(rule.Confidence),
			Matcher:        string(rule.Matcher),
			Fields:         fields,
			DefaultEnabled: rule.DefaultEnabled,
			PatternPreview: preview,
		})
		usedFamilies[string(rule.Family)] = struct{}{}
	}

	families := make([]RuleDisplayFamily, 0, len(usedFamilies))
	for id := range usedFamilies {
		families = append(families, RuleDisplayFamily{
			ID:   id,
			Name: displayFamilyName(Family(id)),
		})
	}
	slices.SortFunc(families, func(a, b RuleDisplayFamily) int {
		return strings.Compare(a.ID, b.ID)
	})

	return RuleCatalog{
		Common:   common,
		Vuln:     vuln,
		Families: families,
	}
}

func displayFamilyName(family Family) string {
	if name, ok := displayFamilyNames[family]; ok {
		return name
	}
	return "其他"
}

func fieldDisplayLabel(field Field) string {
	if label, ok := fieldDisplayLabels[field]; ok {
		return label
	}
	return ""
}

func vulnRuleDisplayName(rule Rule, preview string) string {
	if rule.Name != "" {
		return truncateDisplayBytes(compactDisplayText(rule.Name), MaxRuleDisplayNameBytes)
	}

	parts := make([]string, 0, 3)
	if label := displayFamilyShortName(rule.Family); label != "" {
		parts = append(parts, label+"规则")
	}
	if len(rule.Fields) > 0 {
		if label := fieldDisplayLabel(rule.Fields[0]); label != "" {
			parts = append(parts, label)
		}
	}
	if preview != "" {
		parts = append(parts, preview)
	}
	if len(parts) == 0 {
		return "规则"
	}
	return truncateDisplayBytes(strings.Join(parts, " · "), MaxRuleDisplayNameBytes)
}

func patternPreview(pattern string) string {
	return truncateDisplayBytes(compactDisplayText(pattern), MaxPatternPreviewBytes)
}

// compactDisplayText converts any whitespace or control rune into a single
// space and trims the result, guaranteeing a single-line preview.
func compactDisplayText(s string) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(len(s))
	pendingSpace := false
	wrote := false
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if wrote {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
		wrote = true
	}
	return b.String()
}

func truncateDisplayBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	if maxBytes <= len(ellipsis) {
		return s[:utf8SafePrefixLen(s, maxBytes)]
	}
	prefix := s[:utf8SafePrefixLen(s, maxBytes-len(ellipsis))]
	prefix = strings.TrimRight(prefix, " ")
	return prefix + ellipsis
}

func utf8SafePrefixLen(s string, maxBytes int) int {
	if len(s) <= maxBytes {
		return len(s)
	}
	end := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		if i >= len(s) {
			break
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > maxBytes {
			break
		}
		end = i + size
	}
	return end
}

var displayFamilyNames = map[Family]string{
	FamilySQLi:          "SQL 注入",
	FamilyXSS:           "跨站脚本（XSS）",
	FamilyCmdInjection:  "命令注入",
	FamilyCodeInjection: "代码注入",
	FamilyPathTraversal: "路径遍历",
	FamilyFileInclude:   "文件包含",
	FamilyFileUpload:    "文件上传",
	FamilySSRF:          "服务端请求伪造（SSRF）",
	FamilySSTI:          "服务端模板注入（SSTI）",
	FamilySerialization: "反序列化",
	FamilyXXE:           "XML 外部实体（XXE）",
	FamilyScanner:       "扫描器",
	FamilyProtocol:      "协议异常",
	FamilyLDAPInjection: "LDAP 注入",
}

// displayFamilyShortName returns the family name without a trailing
// parenthetical acronym (e.g. "跨站脚本（XSS）" -> "跨站脚本"), used when a
// family label is embedded in a longer display string.
func displayFamilyShortName(family Family) string {
	name := displayFamilyName(family)
	if name == "其他" {
		return ""
	}
	if open := strings.Index(name, "（"); open >= 0 {
		return name[:open]
	}
	return name
}

var fieldDisplayLabels = map[Field]string{
	FieldMethod:      "请求方法",
	FieldTarget:      "请求目标",
	FieldPath:        "请求路径",
	FieldQuery:       "查询串",
	FieldQueryPair:   "查询参数",
	FieldHeaderName:  "请求头名称",
	FieldHeaderValue: "请求头值",
	FieldCookieName:  "Cookie 名称",
	FieldCookieValue: "Cookie 值",
	FieldUserAgent:   "User-Agent",
	FieldReferer:     "Referer",
	FieldContentType: "Content-Type",
	FieldBody:        "请求体",
	FieldFormPair:    "表单参数",
}

type commonRuleSpec struct {
	family      string
	name        string
	description string
}

// commonRuleSpecs mirrors every rule ID emitted by the built-in common
// detectors. The Chinese display metadata is loaded from the embedded
// rules/common-display.json file and strictly validated at startup.
var commonRuleSpecs = mustLoadCommonRuleSpecs(embeddedcatalog.CommonDisplayJSON)

const (
	commonDisplaySchemaVersion = 1

	// maxCommonDisplayBytes bounds the embedded common display data.
	maxCommonDisplayBytes = 1 << 20
)

type commonDisplayWire struct {
	SchemaVersion *int                 `json:"schema_version"`
	Rules         *[]commonDisplayRule `json:"rules"`
}

type commonDisplayRule struct {
	ID          *string `json:"id"`
	Family      *string `json:"family"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

func mustLoadCommonRuleSpecs(data []byte) map[string]commonRuleSpec {
	specs, err := parseCommonRuleSpecs(data)
	if err != nil {
		panic(fmt.Sprintf("rules: invalid embedded common rule display data: %v", err))
	}
	return specs
}

// parseCommonRuleSpecs strictly decodes and validates the common rule display
// metadata embedded from rules/common-display.json. Unknown fields, trailing
// JSON values, invalid UTF-8, duplicate IDs, unrecognized families, empty
// fields, and over-size values are rejected.
func parseCommonRuleSpecs(data []byte) (map[string]commonRuleSpec, error) {
	if len(data) == 0 {
		return nil, errors.New("common display data must not be empty")
	}
	if len(data) > maxCommonDisplayBytes {
		return nil, fmt.Errorf("common display data exceeds %d bytes", maxCommonDisplayBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("common display data is not valid UTF-8")
	}

	var wire commonDisplayWire
	if err := jsonstrict.DecodeLabeled(data, &wire, "common display"); err != nil {
		return nil, err
	}

	if wire.SchemaVersion == nil {
		return nil, errors.New("common display schema_version is required")
	}
	if *wire.SchemaVersion != commonDisplaySchemaVersion {
		return nil, fmt.Errorf(
			"common display schema_version must be %d, got %d",
			commonDisplaySchemaVersion,
			*wire.SchemaVersion,
		)
	}
	if wire.Rules == nil {
		return nil, errors.New("common display rules is required")
	}
	if len(*wire.Rules) == 0 {
		return nil, errors.New("common display must contain at least one rule")
	}
	if len(*wire.Rules) > MaxRules {
		return nil, fmt.Errorf(
			"common display has %d rules, more than the %d-rule limit",
			len(*wire.Rules),
			MaxRules,
		)
	}

	specs := make(map[string]commonRuleSpec, len(*wire.Rules))
	indexes := make(map[string]int, len(*wire.Rules))
	for i, rule := range *wire.Rules {
		spec, id, err := rule.spec()
		if err != nil {
			return nil, fmt.Errorf("common display rules[%d]: %w", i, err)
		}
		if err := validateCommonRuleSpec(id, spec); err != nil {
			return nil, fmt.Errorf("common display rules[%d] (%q): %w", i, id, err)
		}
		if previous, ok := indexes[id]; ok {
			return nil, fmt.Errorf(
				"common display rules[%d] duplicates rule ID %q from rules[%d]",
				i,
				id,
				previous,
			)
		}
		indexes[id] = i
		specs[id] = spec
	}
	return specs, nil
}

func (wire commonDisplayRule) spec() (commonRuleSpec, string, error) {
	id, err := requiredString("id", wire.ID)
	if err != nil {
		return commonRuleSpec{}, "", err
	}
	family, err := requiredString("family", wire.Family)
	if err != nil {
		return commonRuleSpec{}, "", err
	}
	name, err := requiredString("name", wire.Name)
	if err != nil {
		return commonRuleSpec{}, "", err
	}
	description, err := requiredString("description", wire.Description)
	if err != nil {
		return commonRuleSpec{}, "", err
	}
	return commonRuleSpec{family: family, name: name, description: description}, id, nil
}

func validateCommonRuleSpec(id string, spec commonRuleSpec) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("id must not be empty")
	}
	if len(id) > MaxRuleIDBytes {
		return fmt.Errorf("id exceeds %d bytes", MaxRuleIDBytes)
	}
	if !utf8.ValidString(id) {
		return errors.New("id is not valid UTF-8")
	}
	if strings.IndexByte(id, 0) >= 0 {
		return errors.New("id must not contain NUL")
	}
	if _, ok := validFamilies[Family(spec.family)]; !ok {
		return fmt.Errorf("unrecognized family %q", spec.family)
	}
	if strings.TrimSpace(spec.name) == "" {
		return errors.New("name must not be empty")
	}
	if len(spec.name) > MaxRuleDisplayNameBytes {
		return fmt.Errorf("name exceeds %d bytes", MaxRuleDisplayNameBytes)
	}
	if !utf8.ValidString(spec.name) {
		return errors.New("name is not valid UTF-8")
	}
	if strings.TrimSpace(spec.description) == "" {
		return errors.New("description must not be empty")
	}
	if !utf8.ValidString(spec.description) {
		return errors.New("description is not valid UTF-8")
	}
	return nil
}
