package rulecatalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
	"github.com/0waf/0waf/pkg/ptr"
)

const (
	// RulePackageSchemaVersion is the only supported minimal rule package schema.
	RulePackageSchemaVersion = 1
)

// RulePackageRule contains the minimal fields required to compile one
// vulnerability rule into Pack v2. Display metadata and online test requests
// are intentionally excluded.
type RulePackageRule struct {
	ID             string     `json:"id"`
	Family         Family     `json:"family"`
	Confidence     Confidence `json:"confidence"`
	Matcher        Matcher    `json:"matcher"`
	Patterns       []string   `json:"patterns"`
	Requires       *string    `json:"requires"`
	Keys           []string   `json:"keys"`
	Fields         []Field    `json:"fields"`
	DefaultEnabled bool       `json:"default_enabled"`
}

// RulePackage is the minimal full-rule-set exchange format used by the
// standalone rule manager and the wafd runtime catalog import endpoint.
type RulePackage struct {
	SchemaVersion int               `json:"schema_version"`
	Rules         []RulePackageRule `json:"rules"`
}

type rulePackageWire struct {
	SchemaVersion *int                   `json:"schema_version"`
	Rules         *[]rulePackageRuleWire `json:"rules"`
}

type rulePackageRuleWire struct {
	ID             *string   `json:"id"`
	Family         *string   `json:"family"`
	Confidence     *string   `json:"confidence"`
	Matcher        *string   `json:"matcher"`
	Patterns       *[]string `json:"patterns"`
	Requires       *string   `json:"requires"`
	Keys           *[]string `json:"keys"`
	Fields         *[]string `json:"fields"`
	DefaultEnabled *bool     `json:"default_enabled"`
}

// ParseRulePackageJSON strictly decodes a minimal rule package and returns a
// validated catalog.
func ParseRulePackageJSON(data []byte) (Catalog, error) {
	var wire rulePackageWire
	if err := decodeRuleDocument(data, "rule package", MaxCatalogBytes, &wire); err != nil {
		return Catalog{}, err
	}
	schemaVersion := RulePackageSchemaVersion
	if wire.SchemaVersion != nil {
		schemaVersion = *wire.SchemaVersion
	}
	if schemaVersion != RulePackageSchemaVersion {
		return Catalog{}, fmt.Errorf(
			"rule package schema_version must be %d, got %d",
			RulePackageSchemaVersion,
			schemaVersion,
		)
	}
	if wire.Rules == nil {
		return Catalog{}, errors.New("rule package rules is required")
	}
	if err := validateRuleCount("rule package", len(*wire.Rules), MaxRules); err != nil {
		return Catalog{}, err
	}
	rules := make([]Rule, 0, len(*wire.Rules))
	for index, item := range *wire.Rules {
		rule, err := packageRuleFromWire(item)
		if err != nil {
			return Catalog{}, fmt.Errorf("rules[%d]: %w", index, err)
		}
		rules = append(rules, rule)
	}
	slices.SortFunc(rules, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	catalog, err := BuildCustomCatalog(rules)
	if err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

func decodeRuleDocument(
	data []byte,
	label string,
	maxBytes int,
	target any,
) error {
	if len(data) == 0 {
		return fmt.Errorf("%s must not be empty", label)
	}
	if len(data) > maxBytes {
		return fmt.Errorf("%s exceeds %d bytes", label, maxBytes)
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("%s is not valid UTF-8", label)
	}
	return jsonstrict.DecodeLabeled(data, target, label)
}

func validateRuleCount(label string, count, maxRules int) error {
	if count > maxRules {
		return fmt.Errorf(
			"%s has %d rules, more than the %d-rule limit",
			label,
			count,
			maxRules,
		)
	}
	return nil
}

func checkDuplicateRuleIDs(prefix string, rules []Rule) error {
	seen := make(map[string]int, len(rules))
	for index, rule := range rules {
		if previous, ok := seen[rule.ID]; ok {
			return fmt.Errorf(
				"%srules[%d] duplicates rule ID %q from rules[%d]",
				prefix,
				index,
				rule.ID,
				previous,
			)
		}
		seen[rule.ID] = index
	}
	return nil
}

// BuildCustomCatalog validates rules and wraps them in a catalog.
func BuildCustomCatalog(input []Rule) (Catalog, error) {
	rules := append([]Rule{}, input...)
	catalog := Catalog{
		SchemaVersion:  SchemaVersion,
		RuleCount:      len(rules),
		RulesetVersion: ComputeRulesetVersion(rules),
		Rules:          rules,
	}
	if err := catalog.Validate(); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

type wireRuleInput struct {
	ID                    *string
	Name                  *string
	Family                *string
	Confidence            *string
	Matcher               *string
	Patterns              *[]string
	Requires              *string
	Keys                  *[]string
	Fields                *[]string
	DefaultEnabled        *bool
	requireKeys           bool
	requireDefaultEnabled bool
	defaultEnabled        bool
}

func ruleFromWire(input wireRuleInput) (Rule, error) {
	id, err := requiredString("id", input.ID)
	if err != nil {
		return Rule{}, err
	}
	family, err := requiredString("family", input.Family)
	if err != nil {
		return Rule{}, err
	}
	confidence, err := requiredString("confidence", input.Confidence)
	if err != nil {
		return Rule{}, err
	}
	matcher, err := requiredString("matcher", input.Matcher)
	if err != nil {
		return Rule{}, err
	}
	if input.Patterns == nil {
		return Rule{}, errors.New("patterns is required")
	}
	if input.requireKeys && input.Keys == nil {
		return Rule{}, errors.New("keys is required")
	}
	if input.Fields == nil {
		return Rule{}, errors.New("fields is required")
	}
	if input.requireDefaultEnabled && input.DefaultEnabled == nil {
		return Rule{}, errors.New("default_enabled is required")
	}
	fields := make([]Field, len(*input.Fields))
	for i, field := range *input.Fields {
		fields[i] = Field(field)
	}
	keys := []string{}
	if input.Keys != nil {
		keys = append(keys, (*input.Keys)...)
	}
	defaultEnabled := input.defaultEnabled
	if input.DefaultEnabled != nil {
		defaultEnabled = *input.DefaultEnabled
	}
	name := ""
	if input.Name != nil {
		name = *input.Name
	}
	rule := Rule{
		ID:             id,
		Name:           name,
		Family:         Family(family),
		Confidence:     Confidence(confidence),
		Matcher:        Matcher(matcher),
		Patterns:       append([]string(nil), (*input.Patterns)...),
		Requires:       ptr.String(input.Requires),
		Keys:           keys,
		Fields:         fields,
		DefaultEnabled: defaultEnabled,
	}
	return rule, nil
}

func packageRuleFromWire(wire rulePackageRuleWire) (Rule, error) {
	return ruleFromWire(wireRuleInput{
		ID:             wire.ID,
		Family:         wire.Family,
		Confidence:     wire.Confidence,
		Matcher:        wire.Matcher,
		Patterns:       wire.Patterns,
		Requires:       wire.Requires,
		Keys:           wire.Keys,
		Fields:         wire.Fields,
		DefaultEnabled: wire.DefaultEnabled,
		defaultEnabled: true,
	})
}

func validateRegexExpression(field, expression string) error {
	if _, err := regexp.Compile(expression); err != nil {
		return fmt.Errorf("%s is not a valid regex: %w", field, err)
	}
	return nil
}

// validateBoundedText checks the shared text constraints for rule fields.
func validateBoundedText(label, value string, maxBytes int, allowEmpty bool) error {
	if value == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%s must not be empty", label)
	}
	if len(value) > maxBytes {
		return fmt.Errorf("%s exceeds %d bytes", label, maxBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", label)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%s must not contain NUL", label)
	}
	return nil
}

func validateStringList(
	label string,
	values []string,
	minCount, maxCount, maxBytes int,
) error {
	if len(values) < minCount {
		return fmt.Errorf("%s must have at least one entry", label)
	}
	if len(values) > maxCount {
		return fmt.Errorf("%s has more than %d entries", label, maxCount)
	}
	for index, value := range values {
		if err := validateBoundedText(
			fmt.Sprintf("%s[%d]", label, index), value, maxBytes, false,
		); err != nil {
			return err
		}
	}
	return nil
}

func validateRuleID(id string, maxBytes int) error {
	if id == "" {
		return errors.New("id must not be empty")
	}
	return validateBoundedText(fmt.Sprintf("id %q", id), id, maxBytes, false)
}

func validateOptionalRuleName(id, name string, maxBytes int) error {
	return validateBoundedText(fmt.Sprintf("rule %q name", id), name, maxBytes, true)
}

func validateRuleDescriptors(
	id string,
	family Family,
	confidence Confidence,
	matcher Matcher,
) error {
	if _, ok := validFamilies[family]; !ok {
		return fmt.Errorf("rule %q has unrecognized family %q", id, family)
	}
	if _, ok := validConfidences[confidence]; !ok {
		return fmt.Errorf("rule %q has unrecognized confidence %q", id, confidence)
	}
	if _, ok := validMatchers[matcher]; !ok {
		return fmt.Errorf("rule %q has unrecognized matcher %q", id, matcher)
	}
	return nil
}

func validateRulePatterns(
	id string,
	patterns []string,
	maxCount int,
	maxBytes int,
) error {
	if len(patterns) == 0 {
		return fmt.Errorf("rule %q must have at least one pattern", id)
	}
	return validateStringList(
		fmt.Sprintf("rule %q patterns", id), patterns, 1, maxCount, maxBytes,
	)
}

func validateRuleRequires(id string, requires *string, maxBytes int) error {
	if requires == nil {
		return nil
	}
	return validateBoundedText(fmt.Sprintf("rule %q requires", id), *requires, maxBytes, false)
}

func validateRuleKeys(
	id string,
	keys []string,
	maxCount int,
	maxBytes int,
) error {
	return validateStringList(fmt.Sprintf("rule %q keys", id), keys, 0, maxCount, maxBytes)
}

func validateRuleFields(id string, fields []Field) error {
	if len(fields) == 0 {
		return fmt.Errorf("rule %q must have at least one field", id)
	}
	seen := make(map[Field]struct{}, len(fields))
	for index, field := range fields {
		if _, ok := validFields[field]; !ok {
			return fmt.Errorf("rule %q fields[%d] is unrecognized (%q)", id, index, field)
		}
		if _, ok := seen[field]; ok {
			return fmt.Errorf("rule %q has duplicate field %q", id, field)
		}
		seen[field] = struct{}{}
	}
	return nil
}

func validateRuleExpressions(prefix string, rule Rule) error {
	if rule.Matcher == MatcherRegex {
		for index, pattern := range rule.Patterns {
			if err := validateRegexExpression(
				fmt.Sprintf("%spatterns[%d]", prefix, index),
				pattern,
			); err != nil {
				return err
			}
		}
	}
	if rule.Requires != nil {
		if err := validateRegexExpression(prefix+"requires", *rule.Requires); err != nil {
			return err
		}
	}
	for index, key := range rule.Keys {
		if err := validateRegexExpression(
			fmt.Sprintf("%skeys[%d]", prefix, index),
			key,
		); err != nil {
			return err
		}
	}
	return nil
}

// ComputeRulesetVersion returns the ruleset identity hash over sorted rule IDs
// and their default enabled flags.
func ComputeRulesetVersion(rules []Rule) string {
	sorted := append([]Rule(nil), rules...)
	slices.SortFunc(sorted, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	var buffer strings.Builder
	for _, rule := range sorted {
		buffer.WriteString(rule.ID)
		buffer.WriteByte('\t')
		if rule.DefaultEnabled {
			buffer.WriteByte('1')
		} else {
			buffer.WriteByte('0')
		}
		buffer.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(buffer.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// BuildRulePackage returns the deterministic minimal rule package for a
// catalog, sorted by rule ID.
func BuildRulePackage(catalog Catalog) (RulePackage, error) {
	if err := catalog.Validate(); err != nil {
		return RulePackage{}, err
	}
	sorted := catalog.SortedRules()
	out := RulePackage{
		SchemaVersion: RulePackageSchemaVersion,
		Rules:         make([]RulePackageRule, 0, len(sorted)),
	}
	for _, rule := range sorted {
		out.Rules = append(out.Rules, RulePackageRule{
			ID:             rule.ID,
			Family:         rule.Family,
			Confidence:     rule.Confidence,
			Matcher:        rule.Matcher,
			Patterns:       append([]string(nil), rule.Patterns...),
			Requires:       ptr.String(rule.Requires),
			Keys:           append([]string(nil), rule.Keys...),
			Fields:         append([]Field(nil), rule.Fields...),
			DefaultEnabled: rule.DefaultEnabled,
		})
	}
	return out, nil
}

// MarshalRulePackage returns the deterministic canonical JSON encoding of the
// minimal full-rule-set package.
func MarshalRulePackage(catalog Catalog) ([]byte, error) {
	pkg, err := BuildRulePackage(catalog)
	if err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(pkg); err != nil {
		return nil, fmt.Errorf("encode rule package JSON: %w", err)
	}
	return buffer.Bytes(), nil
}
