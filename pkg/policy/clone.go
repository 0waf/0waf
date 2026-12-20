package policy

import "github.com/0waf/0waf/pkg/ptr"

// Clone returns a deep copy of the policy document.
func (d Document) Clone() Document {
	out := d
	out.HTTP.AllowedMethods = append([]string(nil), d.HTTP.AllowedMethods...)
	out.HTTP.AllowedContentTypes = append([]string(nil), d.HTTP.AllowedContentTypes...)
	out.Geo.Countries = append([]string(nil), d.Geo.Countries...)
	out.Allowlist.Rules = make([]AllowlistRule, len(d.Allowlist.Rules))
	for i, rule := range d.Allowlist.Rules {
		out.Allowlist.Rules[i] = rule
		out.Allowlist.Rules[i].Methods = append([]string(nil), rule.Methods...)
		out.Allowlist.Rules[i].ExpiresAt = ptr.String(rule.ExpiresAt)
	}
	out.Exceptions.Rules = make([]ExceptionRule, len(d.Exceptions.Rules))
	for i, rule := range d.Exceptions.Rules {
		out.Exceptions.Rules[i] = rule
		out.Exceptions.Rules[i].Methods = append([]string(nil), rule.Methods...)
		out.Exceptions.Rules[i].CIDRs = append([]string(nil), rule.CIDRs...)
		out.Exceptions.Rules[i].ExpiresAt = ptr.String(rule.ExpiresAt)
	}
	out.CC.Rules = make([]CCRule, len(d.CC.Rules))
	for i, rule := range d.CC.Rules {
		out.CC.Rules[i] = rule
		out.CC.Rules[i].ExpiresAt = ptr.String(rule.ExpiresAt)
	}
	out.WAF.Common.FamilyOverrides = ptr.Map(d.WAF.Common.FamilyOverrides)
	out.WAF.Vuln.FamilyOverrides = ptr.Map(d.WAF.Vuln.FamilyOverrides)
	out.WAF.Vuln.RuleOverrides = ptr.Map(d.WAF.Vuln.RuleOverrides)
	out.WAF.Vuln.CustomRules = make([]CustomRuleRef, len(d.WAF.Vuln.CustomRules))
	for i, ref := range d.WAF.Vuln.CustomRules {
		out.WAF.Vuln.CustomRules[i] = ref
		out.WAF.Vuln.CustomRules[i].Enabled = ptr.Bool(ref.Enabled)
		out.WAF.Vuln.CustomRules[i].Mode = ptr.String(ref.Mode)
	}
	return out
}

func valueOr[T any](value *T, fallback T) T {
	if value == nil {
		return fallback
	}
	return *value
}
