package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/0waf/0waf/pkg/ptr"
)

const (
	// RuleModeObserve logs matches without blocking.
	RuleModeObserve = "observe"
	// RuleModeBlock allows a matching rule to participate in blocking.
	RuleModeBlock = "block"

	// MaxCustomRuleRefs bounds custom rule references in one site policy.
	MaxCustomRuleRefs = 256

	// MaxCustomRuleIDBytes matches the global custom rule ID bound.
	MaxCustomRuleIDBytes = 512
)

// CustomRuleRef references one global custom vulnerability rule from a site
// policy. Enabled and Mode override the global rule defaults when present.
type CustomRuleRef struct {
	RuleID  string  `json:"rule_id"`
	Enabled *bool   `json:"enabled,omitempty"`
	Mode    *string `json:"mode,omitempty"`
}

type customRuleRefInput struct {
	RuleID  string  `json:"rule_id"`
	Enabled *bool   `json:"enabled"`
	Mode    *string `json:"mode"`
}

func applyCustomRuleRefs(input []customRuleRefInput) []CustomRuleRef {
	refs := make([]CustomRuleRef, 0, len(input))
	for _, ref := range input {
		refs = append(refs, CustomRuleRef{
			RuleID:  ref.RuleID,
			Enabled: ptr.Bool(ref.Enabled),
			Mode:    ptr.String(ref.Mode),
		})
	}
	return refs
}

func normalizeCustomRuleRefs(refs []CustomRuleRef) ([]CustomRuleRef, error) {
	if len(refs) > MaxCustomRuleRefs {
		return nil, fmt.Errorf("waf.vuln.custom_rules has more than %d entries", MaxCustomRuleRefs)
	}
	normalized := make([]CustomRuleRef, len(refs))
	for i, ref := range refs {
		prefix := fmt.Sprintf("waf.vuln.custom_rules[%d]", i)
		if err := validateIDFieldMax(prefix+".rule_id", ref.RuleID, MaxCustomRuleIDBytes); err != nil {
			return nil, err
		}
		if ref.Mode != nil {
			switch *ref.Mode {
			case RuleModeObserve, RuleModeBlock:
			default:
				return nil, fmt.Errorf(
					"%s.mode %q must be %s or %s",
					prefix,
					*ref.Mode,
					RuleModeObserve,
					RuleModeBlock,
				)
			}
		}
		normalized[i] = CustomRuleRef{
			RuleID:  ref.RuleID,
			Enabled: ptr.Bool(ref.Enabled),
			Mode:    ptr.String(ref.Mode),
		}
	}
	slices.SortFunc(normalized, func(a, b CustomRuleRef) int {
		return strings.Compare(a.RuleID, b.RuleID)
	})
	for i := 1; i < len(normalized); i++ {
		if normalized[i-1].RuleID == normalized[i].RuleID {
			return nil, fmt.Errorf(
				"waf.vuln.custom_rules has duplicate rule id %q",
				normalized[i].RuleID,
			)
		}
	}
	if normalized == nil {
		normalized = []CustomRuleRef{}
	}
	return normalized, nil
}
