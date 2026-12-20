package ruleconfig

import (
	"slices"
	"strings"

	"github.com/0waf/0waf/pkg/ptr"
	rules "github.com/0waf/0waf/pkg/rulecatalog"
)

func (d Document) Clone() Document {
	out := Document{
		SchemaVersion: d.SchemaVersion,
		DefaultPolicy: d.DefaultPolicy.Clone(),
		CustomRules:   make([]rules.CustomRule, len(d.CustomRules)),
	}
	for i, rule := range d.CustomRules {
		copied := rule
		copied.Patterns = append([]string(nil), rule.Patterns...)
		copied.Keys = append([]string(nil), rule.Keys...)
		copied.Fields = append([]rules.Field(nil), rule.Fields...)
		copied.Requires = ptr.String(rule.Requires)
		out.CustomRules[i] = copied
	}
	return out
}

func (d Document) CustomRuleByID(id string) (rules.CustomRule, bool) {
	index, found := slices.BinarySearchFunc(d.CustomRules, id, func(rule rules.CustomRule, target string) int {
		return strings.Compare(rule.ID, target)
	})
	if !found {
		return rules.CustomRule{}, false
	}
	return d.CustomRules[index], true
}
