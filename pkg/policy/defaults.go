package policy

import "github.com/0waf/0waf/pkg/ptr"

func applyDefaults(input *documentInput) Document {
	doc := Default()
	doc.SchemaVersion = valueOr(input.SchemaVersion, doc.SchemaVersion)
	doc.Mode = valueOr(input.Mode, doc.Mode)
	doc.FailMode = valueOr(input.FailMode, doc.FailMode)

	applyAllowlistDefaults(&doc, input.Allowlist)
	applyHTTPDefaults(&doc, input.HTTP)
	applyExceptionsDefaults(&doc, input.Exceptions)
	applyGeoDefaults(&doc, input.Geo)
	applyCCDefaults(&doc, input.CC)
	if input.WAF != nil {
		applyWAFDefaults(&doc, input.WAF)
	}
	return doc
}

func applyAllowlistDefaults(doc *Document, allowlist *allowlistInput) {
	if allowlist == nil {
		return
	}
	doc.Allowlist.Enabled = valueOr(allowlist.Enabled, doc.Allowlist.Enabled)
	if allowlist.Rules == nil {
		return
	}
	doc.Allowlist.Rules = make([]AllowlistRule, 0, len(allowlist.Rules))
	for _, rule := range allowlist.Rules {
		doc.Allowlist.Rules = append(doc.Allowlist.Rules, AllowlistRule{
			ID:         rule.ID,
			CIDR:       rule.CIDR,
			Path:       rule.Path,
			Methods:    append([]string(nil), rule.Methods...),
			ExpiresAt:  ptr.String(rule.ExpiresAt),
			BypassMask: rule.BypassMask,
			Enabled:    valueOr(rule.Enabled, true),
		})
	}
}

func applyHTTPDefaults(doc *Document, httpConfig *httpInput) {
	if httpConfig == nil {
		return
	}
	doc.HTTP.Enabled = valueOr(httpConfig.Enabled, doc.HTTP.Enabled)
	if httpConfig.AllowedMethods != nil {
		doc.HTTP.AllowedMethods = append([]string(nil), httpConfig.AllowedMethods...)
	}
	doc.HTTP.MaxURLBytes = valueOr(httpConfig.MaxURLBytes, doc.HTTP.MaxURLBytes)
	doc.HTTP.MaxHeaderCount = valueOr(httpConfig.MaxHeaderCount, doc.HTTP.MaxHeaderCount)
	doc.HTTP.MaxHeaderBytes = valueOr(httpConfig.MaxHeaderBytes, doc.HTTP.MaxHeaderBytes)
	doc.HTTP.MaxBodyBytes = valueOr(httpConfig.MaxBodyBytes, doc.HTTP.MaxBodyBytes)
	doc.HTTP.MaxUploadBytes = valueOr(httpConfig.MaxUploadBytes, doc.HTTP.MaxUploadBytes)
	if httpConfig.AllowedContentTypes != nil {
		doc.HTTP.AllowedContentTypes = append([]string(nil), httpConfig.AllowedContentTypes...)
	}
}

func applyExceptionsDefaults(doc *Document, exceptions *exceptionsInput) {
	if exceptions == nil {
		return
	}
	doc.Exceptions.Enabled = valueOr(exceptions.Enabled, doc.Exceptions.Enabled)
	if exceptions.Rules == nil {
		return
	}
	doc.Exceptions.Rules = make([]ExceptionRule, 0, len(exceptions.Rules))
	for _, rule := range exceptions.Rules {
		ruleDoc := ExceptionRule{
			ID:        rule.ID,
			Methods:   append([]string(nil), rule.Methods...),
			CIDRs:     append([]string(nil), rule.CIDRs...),
			ExpiresAt: ptr.String(rule.ExpiresAt),
			Enabled:   valueOr(rule.Enabled, true),
		}
		if rule.Target != nil {
			ruleDoc.Target = ExceptionTarget{
				Kind:  rule.Target.Kind,
				Value: rule.Target.Value,
			}
		}
		if rule.Path != nil {
			ruleDoc.Path = PathSelector{
				Type:  rule.Path.Type,
				Value: rule.Path.Value,
			}
		}
		doc.Exceptions.Rules = append(doc.Exceptions.Rules, ruleDoc)
	}
}

func applyGeoDefaults(doc *Document, geo *geoInput) {
	if geo == nil {
		return
	}
	doc.Geo.Enabled = valueOr(geo.Enabled, doc.Geo.Enabled)
	doc.Geo.Mode = valueOr(geo.Mode, doc.Geo.Mode)
	if geo.Countries != nil {
		doc.Geo.Countries = append([]string(nil), geo.Countries...)
	}
	doc.Geo.Unknown = valueOr(geo.Unknown, doc.Geo.Unknown)
}

func applyCCDefaults(doc *Document, cc *ccInput) {
	if cc == nil {
		return
	}
	doc.CC.Enabled = valueOr(cc.Enabled, doc.CC.Enabled)
	if cc.Rules == nil {
		return
	}
	doc.CC.Rules = make([]CCRule, 0, len(cc.Rules))
	for _, rule := range cc.Rules {
		doc.CC.Rules = append(doc.CC.Rules, CCRule{
			ID:            rule.ID,
			Path:          rule.Path,
			Key:           rule.Key,
			Threshold:     valueOr(rule.Threshold, 0),
			WindowSeconds: valueOr(rule.WindowSeconds, 0),
			Action:        rule.Action,
			Status:        valueOr(rule.Status, 0),
			ExpiresAt:     ptr.String(rule.ExpiresAt),
			Enabled:       valueOr(rule.Enabled, true),
		})
	}
}

func applyWAFDefaults(doc *Document, waf *wafInput) {
	if common := waf.Common; common != nil {
		doc.WAF.Common.Enabled = valueOr(common.Enabled, doc.WAF.Common.Enabled)
		doc.WAF.Common.BlockLevel = valueOr(common.BlockLevel, doc.WAF.Common.BlockLevel)
		if common.FamilyOverrides != nil {
			doc.WAF.Common.FamilyOverrides = ptr.Map(common.FamilyOverrides)
		}
	}
	if vuln := waf.Vuln; vuln != nil {
		doc.WAF.Vuln.Enabled = valueOr(vuln.Enabled, doc.WAF.Vuln.Enabled)
		if vuln.FamilyOverrides != nil {
			doc.WAF.Vuln.FamilyOverrides = ptr.Map(vuln.FamilyOverrides)
		}
		if vuln.RuleOverrides != nil {
			doc.WAF.Vuln.RuleOverrides = ptr.Map(vuln.RuleOverrides)
		}
		if vuln.CustomRules != nil {
			doc.WAF.Vuln.CustomRules = applyCustomRuleRefs(vuln.CustomRules)
		}
	}
	if body := waf.Body; body != nil {
		doc.WAF.Body.Mode = valueOr(body.Mode, doc.WAF.Body.Mode)
		doc.WAF.Body.WindowBytes = valueOr(body.WindowBytes, doc.WAF.Body.WindowBytes)
		doc.WAF.Body.OverlapBytes = valueOr(body.OverlapBytes, doc.WAF.Body.OverlapBytes)
		doc.WAF.Body.StreamLimit = valueOr(body.StreamLimit, doc.WAF.Body.StreamLimit)
		doc.WAF.Body.StreamForward = valueOr(body.StreamForward, doc.WAF.Body.StreamForward)
		doc.WAF.Body.Overflow = valueOr(body.Overflow, doc.WAF.Body.Overflow)
	}
}
