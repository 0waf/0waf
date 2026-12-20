package rulecatalog

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	// RuleModeObserve logs matches without blocking.
	RuleModeObserve = "observe"
	// RuleModeBlock allows a matching rule to participate in blocking.
	RuleModeBlock = "block"

	// DefaultCustomRuleStatus is the response status used when a custom rule
	// omits status.
	DefaultCustomRuleStatus = 403
	// MinCustomRuleStatus and MaxCustomRuleStatus bound a custom rule status.
	MinCustomRuleStatus = 100
	MaxCustomRuleStatus = 599

	// MaxCustomRules bounds the number of global custom rules.
	MaxCustomRules = 512
	// MaxCustomRuleIDBytes matches the Pack v2 vendor rule ID bound.
	MaxCustomRuleIDBytes = 512
	// MaxCustomRuleNameBytes bounds the optional display name.
	MaxCustomRuleNameBytes = 256
	// MaxCustomRulePatterns bounds one rule's pattern count.
	MaxCustomRulePatterns = 64
	// MaxCustomRuleKeys bounds one rule's key count.
	MaxCustomRuleKeys = 64
	// MaxCustomRulePatternBytes bounds one pattern/requires expression.
	MaxCustomRulePatternBytes = 8192
	// MaxCustomRuleKeyBytes bounds one key expression.
	MaxCustomRuleKeyBytes = 4096
)

// RuleMode is a custom vulnerability rule action mode.
type RuleMode string

// CustomRule is one user-defined global vulnerability rule.
type CustomRule struct {
	ID             string     `json:"id"`
	Name           string     `json:"name,omitempty"`
	Family         Family     `json:"family"`
	Confidence     Confidence `json:"confidence"`
	Matcher        Matcher    `json:"matcher"`
	Patterns       []string   `json:"patterns"`
	Requires       *string    `json:"requires"`
	Keys           []string   `json:"keys"`
	Fields         []Field    `json:"fields"`
	Status         int        `json:"status"`
	DefaultEnabled bool       `json:"default_enabled"`
	DefaultMode    RuleMode   `json:"default_mode"`
}

// ParseRuleMode validates a rule mode.
func ParseRuleMode(value string) (RuleMode, bool) {
	switch RuleMode(value) {
	case RuleModeObserve, RuleModeBlock:
		return RuleMode(value), true
	default:
		return "", false
	}
}

// ParseConfidence validates a vulnerability confidence value.
func ParseConfidence(value string) (Confidence, bool) {
	confidence := Confidence(value)
	_, ok := validConfidences[confidence]
	return confidence, ok
}

// ParseMatcher validates a vulnerability matcher value.
func ParseMatcher(value string) (Matcher, bool) {
	matcher := Matcher(value)
	_, ok := validMatchers[matcher]
	return matcher, ok
}

// ParseField validates a request field name.
func ParseField(value string) (Field, bool) {
	field := Field(value)
	_, ok := validFields[field]
	return field, ok
}

type customRuleInput struct {
	ID             *string   `json:"id"`
	Name           *string   `json:"name"`
	Family         *string   `json:"family"`
	Confidence     *string   `json:"confidence"`
	Matcher        *string   `json:"matcher"`
	Patterns       *[]string `json:"patterns"`
	Requires       *string   `json:"requires"`
	Keys           *[]string `json:"keys"`
	Fields         *[]string `json:"fields"`
	Status         *int      `json:"status"`
	DefaultEnabled *bool     `json:"default_enabled"`
	DefaultMode    *string   `json:"default_mode"`
}

// ParseCustomRuleJSON strictly decodes one custom rule, applying the documented
// defaults for status, default_enabled, and default_mode.
func ParseCustomRuleJSON(data []byte) (CustomRule, error) {
	if len(data) == 0 {
		return CustomRule{}, errors.New("custom rule must not be empty")
	}
	if !utf8.Valid(data) {
		return CustomRule{}, errors.New("custom rule is not valid UTF-8")
	}
	var input customRuleInput
	if err := jsonstrict.DecodeLabeled(data, &input, "custom rule"); err != nil {
		return CustomRule{}, err
	}
	if input.Family == nil || input.Confidence == nil || input.Matcher == nil ||
		input.Patterns == nil || input.Keys == nil || input.Fields == nil {
		return CustomRule{}, errors.New("family, confidence, matcher, patterns, keys, and fields are required")
	}
	rule := CustomRule{
		Family:         Family(*input.Family),
		Confidence:     Confidence(*input.Confidence),
		Matcher:        Matcher(*input.Matcher),
		Patterns:       append([]string{}, (*input.Patterns)...),
		Requires:       input.Requires,
		Keys:           append([]string{}, (*input.Keys)...),
		Status:         DefaultCustomRuleStatus,
		DefaultEnabled: true,
		DefaultMode:    RuleModeBlock,
	}
	if input.ID != nil {
		rule.ID = *input.ID
	}
	if input.Name != nil {
		rule.Name = *input.Name
	}
	fields := make([]Field, len(*input.Fields))
	for i, field := range *input.Fields {
		fields[i] = Field(field)
	}
	rule.Fields = fields
	if input.Status != nil {
		rule.Status = *input.Status
	}
	if input.DefaultEnabled != nil {
		rule.DefaultEnabled = *input.DefaultEnabled
	}
	if input.DefaultMode != nil {
		rule.DefaultMode = RuleMode(*input.DefaultMode)
	}
	return rule, nil
}

// Validate checks one custom rule against the Pack v2 and Vectorscan bounds.
func (r CustomRule) Validate() error {
	if err := validateRuleID(r.ID, MaxCustomRuleIDBytes); err != nil {
		return err
	}
	if err := validateOptionalRuleName(r.ID, r.Name, MaxCustomRuleNameBytes); err != nil {
		return err
	}
	if err := validateRuleDescriptors(r.ID, r.Family, r.Confidence, r.Matcher); err != nil {
		return err
	}
	if _, ok := ParseRuleMode(string(r.DefaultMode)); !ok {
		return fmt.Errorf("rule %q default_mode %q must be observe or block", r.ID, r.DefaultMode)
	}
	if r.Status < MinCustomRuleStatus || r.Status > MaxCustomRuleStatus {
		return fmt.Errorf(
			"rule %q status %d must be between %d and %d",
			r.ID,
			r.Status,
			MinCustomRuleStatus,
			MaxCustomRuleStatus,
		)
	}
	if err := validateRulePatterns(
		r.ID,
		r.Patterns,
		MaxCustomRulePatterns,
		MaxCustomRulePatternBytes,
	); err != nil {
		return err
	}
	if err := validateRuleRequires(r.ID, r.Requires, MaxCustomRulePatternBytes); err != nil {
		return err
	}
	if err := validateRuleKeys(r.ID, r.Keys, MaxCustomRuleKeys, MaxCustomRuleKeyBytes); err != nil {
		return err
	}
	if err := validateRuleFields(r.ID, r.Fields); err != nil {
		return err
	}
	return validateRuleExpressions(
		fmt.Sprintf("rule %q ", r.ID),
		Rule{
			ID:       r.ID,
			Matcher:  r.Matcher,
			Patterns: r.Patterns,
			Requires: r.Requires,
			Keys:     r.Keys,
		},
	)
}

// NormalizeCustomRules returns a sorted copy of rules, rejecting duplicates
// and invalid rules.
func NormalizeCustomRules(input []CustomRule) ([]CustomRule, error) {
	if len(input) > MaxCustomRules {
		return nil, fmt.Errorf("custom_rules has more than %d entries", MaxCustomRules)
	}
	out := make([]CustomRule, len(input))
	for i, rule := range input {
		normalized, err := normalizeCustomRule(rule)
		if err != nil {
			return nil, fmt.Errorf("custom_rules[%d]: %w", i, err)
		}
		out[i] = normalized
	}
	slices.SortFunc(out, func(a, b CustomRule) int {
		return strings.Compare(a.ID, b.ID)
	})
	for i := 1; i < len(out); i++ {
		if out[i-1].ID == out[i].ID {
			return nil, fmt.Errorf("custom_rules has duplicate rule id %q", out[i].ID)
		}
	}
	return out, nil
}

func normalizeCustomRule(rule CustomRule) (CustomRule, error) {
	if err := rule.Validate(); err != nil {
		return CustomRule{}, err
	}
	rule.Patterns = append([]string{}, rule.Patterns...)
	rule.Keys = append([]string{}, rule.Keys...)
	rule.Fields = append([]Field{}, rule.Fields...)
	if rule.Requires != nil {
		value := *rule.Requires
		rule.Requires = &value
	}
	return rule, nil
}
