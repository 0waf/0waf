package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// NormalizeAndValidate applies canonical ordering/defaults and validates the
// result in one pass. Use this instead of calling Normalize then Validate,
// which would normalize the document twice.
func (d Document) NormalizeAndValidate() (Document, error) {
	normalized, err := normalizeDocument(d)
	if err != nil {
		return Document{}, err
	}
	if err := validateDocument(normalized); err != nil {
		return Document{}, err
	}
	return normalized, nil
}

// ValidateNormalized checks a document that has already been normalized.
// Use it after applying normalized defaults so validation does not normalize
// the whole document a second time.
func (d Document) ValidateNormalized() error {
	return validateDocument(d)
}

func validateDocument(d Document) error {
	if d.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %d", SchemaVersion)
	}
	switch d.Mode {
	case ModeObserve, ModeEnforce:
	default:
		return errors.New("mode must be observe or enforce")
	}
	switch d.FailMode {
	case FailModeOpen, FailModeClosed:
	default:
		return errors.New("fail_mode must be open or closed")
	}
	switch d.WAF.Common.BlockLevel {
	case BlockLevelHigh, BlockLevelMedium, BlockLevelLow:
	default:
		return errors.New("waf.common.block_level must be high, medium, or low")
	}
	if err := validateOverrideMap(
		"waf.common.family_overrides",
		"family",
		d.WAF.Common.FamilyOverrides,
	); err != nil {
		return err
	}
	if err := validateOverrideMap(
		"waf.vuln.family_overrides",
		"family",
		d.WAF.Vuln.FamilyOverrides,
	); err != nil {
		return err
	}
	if err := validateOverrideMap(
		"waf.vuln.rule_overrides",
		"rule",
		d.WAF.Vuln.RuleOverrides,
	); err != nil {
		return err
	}
	if err := validateHTTPLimits(d.HTTP); err != nil {
		return err
	}

	if _, err := NormalizeBodySettings(
		"waf.body",
		"stream_limit",
		BodySettings{
			Mode:          d.WAF.Body.Mode,
			WindowBytes:   d.WAF.Body.WindowBytes,
			OverlapBytes:  d.WAF.Body.OverlapBytes,
			StreamLimit:   d.WAF.Body.StreamLimit,
			StreamForward: d.WAF.Body.StreamForward,
		},
		false,
	); err != nil {
		return err
	}
	switch d.WAF.Body.Overflow {
	case OverflowBlock, OverflowObserve, OverflowAllow:
	default:
		return errors.New("waf.body.overflow must be block, observe, or allow")
	}
	return nil
}

func validateIntRange(field string, value, minValue, maxValue int) error {
	if value < minValue || value > maxValue {
		return fmt.Errorf("%s must be between %d and %d", field, minValue, maxValue)
	}
	return nil
}

func sortRulesByID[T any](rules []T, id func(T) string, section string) error {
	slices.SortFunc(rules, func(a, b T) int {
		return strings.Compare(id(a), id(b))
	})
	for i := 1; i < len(rules); i++ {
		if id(rules[i-1]) == id(rules[i]) {
			return fmt.Errorf("%s has duplicate rule id %q", section, id(rules[i]))
		}
	}
	return nil
}

func validateOverrideMap(field, noun string, overrides map[string]bool) error {
	if len(overrides) > MaxRuleOverrides {
		return fmt.Errorf("%s has more than %d entries", field, MaxRuleOverrides)
	}
	for ruleID := range overrides {
		if ruleID == "" {
			return fmt.Errorf("%s %s IDs must not be empty", field, noun)
		}
		if len(ruleID) > MaxRuleIDBytes {
			return fmt.Errorf(
				"%s %s ID %q exceeds %d bytes",
				field,
				noun,
				ruleID,
				MaxRuleIDBytes,
			)
		}
		if !utf8.ValidString(ruleID) {
			return fmt.Errorf(
				"%s %s ID %q is not valid UTF-8",
				field,
				noun,
				ruleID,
			)
		}
		if strings.IndexByte(ruleID, 0) >= 0 {
			return fmt.Errorf(
				"%s %s ID %q must not contain NUL",
				field,
				noun,
				ruleID,
			)
		}
	}
	return nil
}
