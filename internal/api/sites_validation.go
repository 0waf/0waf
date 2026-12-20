package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/0waf/0waf/internal/siteconfig"
	"github.com/0waf/0waf/pkg/policy"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

func parseSiteRevision(value string) (int, error) {
	revision, err := strconv.Atoi(value)
	if err != nil || revision < 1 {
		return 0, errors.New("revision 必须是大于 0 的整数")
	}
	return revision, nil
}

func (a *API) decodeSiteBody(
	w http.ResponseWriter,
	r *http.Request,
	requireName bool,
) (siteBodyInput, bool) {
	data, ok := a.readJSONBodyBytes(w, r, maxSiteRequestBytes)
	if !ok {
		return siteBodyInput{}, false
	}
	var raw map[string]json.RawMessage
	if !a.decodeStrictJSON(w, r, data, &raw) {
		return siteBodyInput{}, false
	}
	if raw == nil {
		a.writeProblem(w, r, http.StatusBadRequest, "请求体必须包含一个 JSON 对象")
		return siteBodyInput{}, false
	}
	var name string
	hasName := false
	if nameRaw, exists := raw["name"]; exists {
		hasName = true
		if err := json.Unmarshal(nameRaw, &name); err != nil {
			a.writeProblem(w, r, http.StatusBadRequest, "name 必须是字符串")
			return siteBodyInput{}, false
		}
		if !resourceNamePattern.MatchString(name) {
			a.writeProblem(
				w,
				r,
				http.StatusBadRequest,
				"name 必须为 1-64 个字符，仅支持字母、数字、'-'、'_' 或 '.'",
			)
			return siteBodyInput{}, false
		}
		delete(raw, "name")
	} else if requireName {
		a.writeProblem(w, r, http.StatusBadRequest, "缺少 name 字段")
		return siteBodyInput{}, false
	}
	configData, err := json.Marshal(raw)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "站点配置 JSON 无效")
		return siteBodyInput{}, false
	}
	doc, err := siteconfig.Parse(configData)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "站点配置无效："+err.Error())
		return siteBodyInput{}, false
	}
	if err := a.policyOverrideReferenceError(r.Context(), doc.Policy); err != nil {
		a.writePolicyReferenceProblem(w, r, err, "站点配置无效：")
		return siteBodyInput{}, false
	}
	doc = doc.RefreshExpiry(a.now().UTC())
	canonicalBytes, hash, err := doc.CanonicalJSONAndSHA256()
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "站点配置无效："+err.Error())
		return siteBodyInput{}, false
	}
	return siteBodyInput{
		name:      name,
		hasName:   hasName,
		doc:       doc,
		canonical: string(canonicalBytes),
		hash:      hash,
	}, true
}

func (a *API) policyOverrideReferenceError(
	ctx context.Context,
	doc policy.Document,
) error {
	var unknownCommon []string
	for familyID := range doc.WAF.Common.FamilyOverrides {
		family, ok := ruledata.ParseFamily(familyID)
		if !ok || !ruledata.IsCommonFamily(family) {
			unknownCommon = append(unknownCommon, familyID)
		}
	}
	if len(unknownCommon) > 0 {
		slices.Sort(unknownCommon)
		return &policyValidationError{detail: formatUnknownOverrideIDs(
			"waf.common.family_overrides",
			"类型",
			unknownCommon,
		)}
	}

	if len(doc.WAF.Vuln.RuleOverrides) > 0 ||
		len(doc.WAF.Vuln.FamilyOverrides) > 0 {
		state, err := a.loadRuntimeRuleCatalogState(ctx)
		if err != nil {
			return err
		}
		knownRules, knownFamilies := ruleCatalogSets(state.catalog)
		if unknown := unknownOverrideIDs(
			knownRules,
			doc.WAF.Vuln.RuleOverrides,
		); len(unknown) > 0 {
			return &policyValidationError{detail: formatUnknownOverrideIDs(
				"waf.vuln.rule_overrides",
				"规则",
				unknown,
			)}
		}
		if unknown := unknownOverrideIDs(
			knownFamilies,
			doc.WAF.Vuln.FamilyOverrides,
		); len(unknown) > 0 {
			return &policyValidationError{detail: formatUnknownOverrideIDs(
				"waf.vuln.family_overrides",
				"类型",
				unknown,
			)}
		}
	}

	if len(doc.WAF.Vuln.CustomRules) > 0 {
		config, err := a.loadRuleConfig(ctx)
		if err != nil {
			return err
		}
		knownCustom := make(map[string]struct{}, len(config.CustomRules))
		for _, rule := range config.CustomRules {
			knownCustom[rule.ID] = struct{}{}
		}
		if unknown := unknownCustomRuleIDs(
			knownCustom,
			doc.WAF.Vuln.CustomRules,
		); len(unknown) > 0 {
			return &policyValidationError{detail: formatUnknownOverrideIDs(
				"waf.vuln.custom_rules",
				"规则",
				unknown,
			)}
		}
	}
	return nil
}

type policyValidationError struct {
	detail string
}

func (e *policyValidationError) Error() string {
	return e.detail
}

func (a *API) writePolicyReferenceProblem(
	w http.ResponseWriter,
	r *http.Request,
	err error,
	context string,
) {
	var validationErr *policyValidationError
	if errors.As(err, &validationErr) {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, context+validationErr.Error())
		return
	}
	a.logger.Error("validate policy override references", "error", err)
	a.writeProblem(w, r, http.StatusInternalServerError, "无法校验策略规则引用")
}

func ruleCatalogSets(
	catalog ruledata.Catalog,
) (map[string]struct{}, map[string]struct{}) {
	knownRules := make(map[string]struct{}, len(catalog.Rules))
	knownFamilies := make(map[string]struct{}, len(catalog.Rules))
	for _, rule := range catalog.Rules {
		knownRules[rule.ID] = struct{}{}
		knownFamilies[string(rule.Family)] = struct{}{}
	}
	return knownRules, knownFamilies
}

func unknownOverrideIDs(
	known map[string]struct{},
	overrides map[string]bool,
) []string {
	unknown := make([]string, 0)
	for id := range overrides {
		if _, ok := known[id]; !ok {
			unknown = append(unknown, id)
		}
	}
	slices.Sort(unknown)
	return unknown
}

func unknownCustomRuleIDs(
	known map[string]struct{},
	refs []policy.CustomRuleRef,
) []string {
	unknown := make([]string, 0)
	for _, ref := range refs {
		if _, ok := known[ref.RuleID]; !ok {
			unknown = append(unknown, ref.RuleID)
		}
	}
	slices.Sort(unknown)
	return unknown
}

func formatUnknownOverrideIDs(field, noun string, unknown []string) string {
	if len(unknown) == 1 {
		return fmt.Sprintf(
			"未知的 %s %s ID %q",
			field,
			noun,
			unknown[0],
		)
	}
	listed := unknown
	omitted := 0
	if len(listed) > maxUnknownOverrideIDs {
		omitted = len(listed) - maxUnknownOverrideIDs
		listed = listed[:maxUnknownOverrideIDs]
	}
	quoted := make([]string, len(listed))
	for i, id := range listed {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	detail := fmt.Sprintf(
		"未知的 %s %s ID：%s",
		field,
		noun,
		strings.Join(quoted, ", "),
	)
	if omitted > 0 {
		detail += fmt.Sprintf("（另有 %d 个）", omitted)
	}
	return detail
}
