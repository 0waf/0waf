// Package rulecatalog loads and validates vulnerability rule catalogs
// consumed by the Pack v2 compiler, together with the display metadata shared
// by the control plane. The catalog is a control-plane input only; the C
// runtime reads the compiled binary pack.
package rulecatalog

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const (
	// SchemaVersion is the only supported vulnerability catalog schema.
	SchemaVersion = 1

	// MaxCatalogBytes bounds the catalog file accepted by the loader.
	MaxCatalogBytes = 8 << 20

	// MaxRules bounds a structurally valid catalog.
	MaxRules = 4096

	// MaxRuleIDBytes matches the policy rule-override bound.
	MaxRuleIDBytes = 256

	// MaxRuleNameBytes bounds an optional display name.
	MaxRuleNameBytes = 256
)

// Family is a vulnerability rule family name from the language-neutral
// catalog.
type Family string

// Vulnerability rule families recognized by the catalog contract.
const (
	FamilySQLi          Family = "sqli"
	FamilyXSS           Family = "xss"
	FamilyCmdInjection  Family = "cmd_injection"
	FamilyCodeInjection Family = "code_injection"
	FamilyPathTraversal Family = "path_traversal"
	FamilyFileInclude   Family = "file_include"
	FamilyFileUpload    Family = "file_upload"
	FamilySSRF          Family = "ssrf"
	FamilySSTI          Family = "ssti"
	FamilySerialization Family = "serialization"
	FamilyXXE           Family = "xxe"
	FamilyScanner       Family = "scanner"
	FamilyProtocol      Family = "protocol"
	FamilyLDAPInjection Family = "ldap_injection"
)

// Confidence is a vulnerability rule confidence level.
type Confidence string

// Vulnerability rule confidence levels.
const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Matcher is the catalog matcher used for a rule's leaf patterns.
type Matcher string

// Vulnerability rule matchers.
const (
	MatcherLiteral            Matcher = "literal"
	MatcherLiteralInsensitive Matcher = "literal_insensitive"
	MatcherRegex              Matcher = "regex"
)

// Field is one request field a vulnerability rule applies to.
type Field string

// Request fields recognized by the vulnerability rule contract.
const (
	FieldMethod      Field = "method"
	FieldTarget      Field = "target"
	FieldPath        Field = "path"
	FieldQuery       Field = "query"
	FieldQueryPair   Field = "query_pair"
	FieldHeaderName  Field = "header_name"
	FieldHeaderValue Field = "header_value"
	FieldCookieName  Field = "cookie_name"
	FieldCookieValue Field = "cookie_value"
	FieldUserAgent   Field = "user_agent"
	FieldReferer     Field = "referer"
	FieldContentType Field = "content_type"
	FieldBody        Field = "body"
	FieldFormPair    Field = "form_pair"
)

var orderedFamilies = []Family{
	FamilySQLi,
	FamilyXSS,
	FamilyCmdInjection,
	FamilyCodeInjection,
	FamilyPathTraversal,
	FamilyFileInclude,
	FamilyFileUpload,
	FamilySSRF,
	FamilySSTI,
	FamilySerialization,
	FamilyXXE,
	FamilyScanner,
	FamilyProtocol,
	FamilyLDAPInjection,
}

var (
	validFamilies = func() map[Family]struct{} {
		families := make(map[Family]struct{}, len(orderedFamilies))
		for _, family := range orderedFamilies {
			families[family] = struct{}{}
		}
		return families
	}()

	familyBits = func() map[Family]uint32 {
		bits := make(map[Family]uint32, len(orderedFamilies))
		for index, family := range orderedFamilies {
			bits[family] = uint32(1) << index
		}
		return bits
	}()

	validConfidences = map[Confidence]struct{}{
		ConfidenceLow:    {},
		ConfidenceMedium: {},
		ConfidenceHigh:   {},
	}

	validMatchers = map[Matcher]struct{}{
		MatcherLiteral:            {},
		MatcherLiteralInsensitive: {},
		MatcherRegex:              {},
	}

	validFields = map[Field]struct{}{
		FieldMethod:      {},
		FieldTarget:      {},
		FieldPath:        {},
		FieldQuery:       {},
		FieldQueryPair:   {},
		FieldHeaderName:  {},
		FieldHeaderValue: {},
		FieldCookieName:  {},
		FieldCookieValue: {},
		FieldUserAgent:   {},
		FieldReferer:     {},
		FieldContentType: {},
		FieldBody:        {},
		FieldFormPair:    {},
	}

	commonFamilies = buildCommonFamilies()
)

// FamilyMaskAll is the bitmask covering every recognized vulnerability family.
var FamilyMaskAll uint32 = 1<<uint(len(orderedFamilies)) - 1

func buildCommonFamilies() []Family {
	used := make(map[Family]struct{})
	for _, spec := range commonRuleSpecs {
		used[Family(spec.family)] = struct{}{}
	}
	families := make([]Family, 0, len(used))
	for _, family := range orderedFamilies {
		if _, ok := used[family]; ok {
			families = append(families, family)
		}
	}
	return families
}

// AllFamilies returns every recognized vulnerability family in stable order.
func AllFamilies() []Family {
	return append([]Family(nil), orderedFamilies...)
}

// FamilyBit returns the Pack v2 common-family mask bit for family.
func FamilyBit(family Family) (uint32, bool) {
	bit, ok := familyBits[family]
	return bit, ok
}

// ParseFamily validates one family identifier from a policy override map.
func ParseFamily(value string) (Family, bool) {
	family := Family(value)
	_, ok := validFamilies[family]
	return family, ok
}

// CommonFamilies returns every family emitted by the built-in common
// detectors, in stable catalog order.
func CommonFamilies() []Family {
	return append([]Family(nil), commonFamilies...)
}

// IsCommonFamily reports whether family has at least one built-in common
// detector rule.
func IsCommonFamily(family Family) bool {
	for _, candidate := range commonFamilies {
		if candidate == family {
			return true
		}
	}
	return false
}

// Rule is one vulnerability rule. Patterns use AND semantics; Requires is an
// optional AND guard; Keys anchor the rule to parameter names.
type Rule struct {
	ID             string     `json:"id"`
	Name           string     `json:"name,omitempty"`
	Family         Family     `json:"family"`
	Confidence     Confidence `json:"confidence"`
	Matcher        Matcher    `json:"matcher"`
	Patterns       []string   `json:"patterns"`
	Requires       *string    `json:"requires"`
	Keys           []string   `json:"keys"`
	Fields         []Field    `json:"fields"`
	DefaultEnabled bool       `json:"default_enabled"`
}

// Catalog is the decoded vulnerability rule catalog. Rules retain the catalog
// order; use SortedRules for pack output.
type Catalog struct {
	SchemaVersion  int    `json:"schema_version"`
	RuleCount      int    `json:"rule_count"`
	RulesetVersion string `json:"ruleset_version"`
	Rules          []Rule `json:"rules"`
}

// SortedRules returns a copy of the catalog rules sorted by rule ID.
func (c Catalog) SortedRules() []Rule {
	sorted := append([]Rule(nil), c.Rules...)
	slices.SortFunc(sorted, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	return sorted
}

// Validate checks the catalog schema, rule count consistency, unique IDs, and
// every rule's matcher, family, confidence, fields, patterns, guards, and
// regex expressions. Empty and variable-size catalogs are accepted up to
// MaxRules.
func (c Catalog) Validate() error {
	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("catalog schema_version must be %d, got %d", SchemaVersion, c.SchemaVersion)
	}
	if c.RuleCount != len(c.Rules) {
		return fmt.Errorf(
			"catalog rule_count %d does not match %d rules",
			c.RuleCount,
			len(c.Rules),
		)
	}
	if err := validateRuleCount("catalog", len(c.Rules), MaxRules); err != nil {
		return err
	}
	for i := range c.Rules {
		if err := c.Rules[i].Validate(); err != nil {
			return fmt.Errorf("catalog rules[%d]: %w", i, err)
		}
	}
	return checkDuplicateRuleIDs("catalog ", c.Rules)
}

// Validate checks one catalog rule, including regex expression syntax for
// regex patterns as well as requires and keys guards.
func (r Rule) Validate() error {
	if err := validateRuleID(r.ID, MaxRuleIDBytes); err != nil {
		return err
	}
	if err := validateRuleDescriptors(r.ID, r.Family, r.Confidence, r.Matcher); err != nil {
		return err
	}
	if err := validateOptionalRuleName(r.ID, r.Name, MaxRuleNameBytes); err != nil {
		return err
	}
	if err := validateRulePatterns(r.ID, r.Patterns, maxU16Value, maxU16Value); err != nil {
		return err
	}
	if err := validateRuleRequires(r.ID, r.Requires, maxU16Value); err != nil {
		return err
	}
	if err := validateRuleKeys(r.ID, r.Keys, maxU16Value, maxU16Value); err != nil {
		return err
	}
	if err := validateRuleFields(r.ID, r.Fields); err != nil {
		return err
	}
	return validateRuleExpressions(fmt.Sprintf("rule %q ", r.ID), r)
}

const maxU16Value = 1<<16 - 1

// EmptyCatalog returns a valid catalog with no vulnerability rules.
func EmptyCatalog() Catalog {
	rules := []Rule{}
	return Catalog{
		SchemaVersion:  SchemaVersion,
		RuleCount:      0,
		RulesetVersion: ComputeRulesetVersion(rules),
		Rules:          rules,
	}
}

type catalogWire struct {
	SchemaVersion  *int        `json:"schema_version"`
	RuleCount      *int        `json:"rule_count"`
	RulesetVersion string      `json:"ruleset_version"`
	Rules          *[]ruleWire `json:"rules"`
}

type ruleWire struct {
	ID             *string   `json:"id"`
	Name           *string   `json:"name"`
	Family         *string   `json:"family"`
	Confidence     *string   `json:"confidence"`
	Matcher        *string   `json:"matcher"`
	Patterns       *[]string `json:"patterns"`
	Requires       *string   `json:"requires"`
	Keys           *[]string `json:"keys"`
	Fields         *[]string `json:"fields"`
	DefaultEnabled *bool     `json:"default_enabled"`
}

// ParseCatalog strictly decodes and validates one vulnerability catalog. Unknown
// fields, trailing JSON values, invalid UTF-8, over-size input, and malformed
// rules are rejected. Empty catalogs and any rule count up to MaxRules are
// accepted.
func ParseCatalog(data []byte) (Catalog, error) {
	var wire catalogWire
	if err := decodeRuleDocument(data, "catalog", MaxCatalogBytes, &wire); err != nil {
		return Catalog{}, err
	}

	catalog, err := wire.catalog()
	if err != nil {
		return Catalog{}, err
	}
	if err := catalog.Validate(); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

// LoadCatalog reads, strictly decodes, and validates one vulnerability catalog.
func LoadCatalog(r io.Reader) (Catalog, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxCatalogBytes+1))
	if err != nil {
		return Catalog{}, fmt.Errorf("read catalog: %w", err)
	}
	if len(data) > MaxCatalogBytes {
		return Catalog{}, fmt.Errorf("catalog exceeds %d bytes", MaxCatalogBytes)
	}
	return ParseCatalog(data)
}

// LoadCatalogFile reads and validates one vulnerability catalog file.
func LoadCatalogFile(path string) (Catalog, error) {
	if path == "" {
		return Catalog{}, errors.New("catalog path is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return Catalog{}, fmt.Errorf("open catalog: %w", err)
	}
	defer f.Close()

	catalog, err := LoadCatalog(f)
	if err != nil {
		return Catalog{}, fmt.Errorf("load catalog %s: %w", path, err)
	}
	return catalog, nil
}

func (wire catalogWire) catalog() (Catalog, error) {
	if wire.SchemaVersion == nil {
		return Catalog{}, errors.New("catalog schema_version is required")
	}
	if wire.RuleCount == nil {
		return Catalog{}, errors.New("catalog rule_count is required")
	}
	if wire.Rules == nil {
		return Catalog{}, errors.New("catalog rules is required")
	}
	rawRules, err := ruleWires(*wire.Rules)
	if err != nil {
		return Catalog{}, err
	}
	return Catalog{
		SchemaVersion:  *wire.SchemaVersion,
		RuleCount:      *wire.RuleCount,
		RulesetVersion: wire.RulesetVersion,
		Rules:          rawRules,
	}, nil
}

func ruleWires(wires []ruleWire) ([]Rule, error) {
	rules := make([]Rule, len(wires))
	for i, wire := range wires {
		rule, err := wire.rule()
		if err != nil {
			return nil, fmt.Errorf("catalog rules[%d]: %w", i, err)
		}
		rules[i] = rule
	}
	return rules, nil
}

func (wire ruleWire) rule() (Rule, error) {
	return ruleFromWire(wireRuleInput{
		ID:                    wire.ID,
		Name:                  wire.Name,
		Family:                wire.Family,
		Confidence:            wire.Confidence,
		Matcher:               wire.Matcher,
		Patterns:              wire.Patterns,
		Requires:              wire.Requires,
		Keys:                  wire.Keys,
		Fields:                wire.Fields,
		DefaultEnabled:        wire.DefaultEnabled,
		requireKeys:           true,
		requireDefaultEnabled: true,
	})
}

func requiredString(field string, value *string) (string, error) {
	if value == nil {
		return "", fmt.Errorf("%s is required", field)
	}
	if *value == "" {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	return *value, nil
}
