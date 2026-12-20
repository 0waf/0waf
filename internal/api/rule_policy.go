package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/id"
	"github.com/0waf/0waf/pkg/jsonstrict"
	rules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
	"github.com/0waf/0waf/pkg/wafeval"
)

const maxRulePolicyRequestBytes = ruleconfig.MaxDocumentBytes + 8<<10

type rulePolicyResponse struct {
	SchemaVersion int                      `json:"schema_version"`
	DefaultPolicy ruleconfig.DefaultPolicy `json:"default_policy"`
	CustomRules   []rules.CustomRule       `json:"custom_rules"`
}

func (a *API) loadRuleConfigState(ctx context.Context) (ruleconfig.Document, string, error) {
	record, err := a.store.GetRuleProtectionConfig(ctx)
	if errors.Is(err, store.ErrNotFound) {
		doc := ruleconfig.Default()
		canonical, err := doc.CanonicalJSONNormalized()
		if err != nil {
			return ruleconfig.Document{}, "", fmt.Errorf("canonical default rule protection config: %w", err)
		}
		sum := sha256.Sum256(canonical)
		return doc, hex.EncodeToString(sum[:]), nil
	}
	if err != nil {
		return ruleconfig.Document{}, "", err
	}
	doc, err := ruleconfig.Parse([]byte(record.ConfigJSON))
	if err != nil {
		return ruleconfig.Document{}, "", fmt.Errorf("stored rule protection config is invalid: %w", err)
	}
	actual, err := doc.SHA256Normalized()
	if err != nil {
		return ruleconfig.Document{}, "", err
	}
	if !strings.EqualFold(actual, record.SHA256) {
		return ruleconfig.Document{}, "", errors.New("stored rule protection config does not match its sha256")
	}
	return doc, record.SHA256, nil
}

func (a *API) loadRuleConfig(ctx context.Context) (ruleconfig.Document, error) {
	doc, _, err := a.loadRuleConfigState(ctx)
	return doc, err
}

func (a *API) handleRulePolicy(w http.ResponseWriter, r *http.Request) {
	doc, sha, err := a.loadRuleConfigState(r.Context())
	if err != nil {
		a.logger.Error("load rule protection config", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法加载规则防护配置")
		return
	}
	w.Header().Set("ETag", siteConfigETag(sha))
	a.writeJSON(w, http.StatusOK, rulePolicyResponse{
		SchemaVersion: doc.SchemaVersion,
		DefaultPolicy: doc.DefaultPolicy,
		CustomRules:   doc.CustomRules,
	})
}

func (a *API) handleRulePolicyDefault(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		doc, sha, err := a.loadRuleConfigState(r.Context())
		if err != nil {
			a.logger.Error("load default protection policy", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载默认防护策略")
			return
		}
		w.Header().Set("ETag", siteConfigETag(sha))
		a.writeJSON(w, http.StatusOK, doc.DefaultPolicy)
	case http.MethodPut:
		setAuditAction(r, "rule_policy.update", "rule_policy", "default")
		data, ok := a.readJSONBodyBytes(w, r, maxRulePolicyRequestBytes)
		if !ok {
			return
		}
		policy, err := ruleconfig.ParseDefaultPolicy(data)
		if err != nil {
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(w, r, http.StatusBadRequest, "默认防护策略无效："+err.Error())
			return
		}
		if err := a.policyOverrideReferenceError(r.Context(), policy); err != nil {
			a.writePolicyReferenceProblem(w, r, err, "默认防护策略无效：")
			return
		}
		updated, sha, err := a.mutateRuleProtection(
			r.Context(),
			store.TriggerKindRulePolicy,
			func(doc *ruleconfig.Document, _ []activeSiteState) error {
				doc.DefaultPolicy = policy
				return nil
			},
		)
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		w.Header().Set("ETag", siteConfigETag(sha))
		a.writeJSON(w, http.StatusOK, updated.DefaultPolicy)
	}
}

func (a *API) handleCustomRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		doc, sha, err := a.loadRuleConfigState(r.Context())
		if err != nil {
			a.logger.Error("load custom rules", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载自定义规则")
			return
		}
		w.Header().Set("ETag", siteConfigETag(sha))
		a.writeJSON(w, http.StatusOK, doc.CustomRules)
	case http.MethodPost:
		setAuditAction(r, "custom_rule.create", "custom_rule", "")
		rule, ok := a.readCustomRuleForWrite(w, r, "")
		if !ok {
			return
		}
		updated, _, err := a.mutateRuleProtection(
			r.Context(),
			store.TriggerKindCustomRule,
			func(doc *ruleconfig.Document, _ []activeSiteState) error {
				if _, exists := doc.CustomRuleByID(rule.ID); exists {
					return newApplyError(
						http.StatusConflict,
						"conflict",
						fmt.Sprintf("自定义规则 ID %q 已存在", rule.ID),
						store.ErrConflict,
					)
				}
				doc.CustomRules = append(doc.CustomRules, rule)
				return nil
			},
		)
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		setAuditResourceID(r, rule.ID)
		saved, _ := updated.CustomRuleByID(rule.ID)
		w.Header().Set("Location", "/api/v1/custom-rules/"+rule.ID)
		a.writeJSON(w, http.StatusCreated, saved)
	}
}

func (a *API) handleCustomRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	switch r.Method {
	case http.MethodGet:
		doc, err := a.loadRuleConfig(r.Context())
		if err != nil {
			a.logger.Error("load custom rule", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载自定义规则")
			return
		}
		rule, ok := doc.CustomRuleByID(ruleID)
		if !ok {
			a.writeProblem(w, r, http.StatusNotFound, "自定义规则不存在")
			return
		}
		a.writeJSON(w, http.StatusOK, rule)
	case http.MethodPut:
		setAuditAction(r, "custom_rule.update", "custom_rule", ruleID)
		rule, ok := a.readCustomRuleForWrite(w, r, ruleID)
		if !ok {
			return
		}
		updated, _, err := a.mutateRuleProtection(
			r.Context(),
			store.TriggerKindCustomRule,
			func(doc *ruleconfig.Document, _ []activeSiteState) error {
				index := customRuleIndex(doc.CustomRules, rule.ID)
				if index < 0 {
					return fmt.Errorf("%w: custom rule %q", store.ErrNotFound, rule.ID)
				}
				doc.CustomRules[index] = rule
				return nil
			},
		)
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		saved, _ := updated.CustomRuleByID(rule.ID)
		a.writeJSON(w, http.StatusOK, saved)
	case http.MethodDelete:
		setAuditAction(r, "custom_rule.delete", "custom_rule", ruleID)
		_, _, err := a.mutateRuleProtection(
			r.Context(),
			store.TriggerKindCustomRule,
			func(doc *ruleconfig.Document, sites []activeSiteState) error {
				index := customRuleIndex(doc.CustomRules, ruleID)
				if index < 0 {
					return fmt.Errorf("%w: custom rule %q", store.ErrNotFound, ruleID)
				}
				var referencedBy []string
				for _, site := range sites {
					for _, ref := range site.Config.Policy.WAF.Vuln.CustomRules {
						if ref.RuleID == ruleID {
							referencedBy = append(referencedBy, site.Site.Name)
							break
						}
					}
				}
				if len(referencedBy) > 0 {
					slices.Sort(referencedBy)
					return newApplyError(
						http.StatusConflict,
						"conflict",
						fmt.Sprintf(
							"自定义规则 %q 仍被站点引用：%s",
							ruleID,
							strings.Join(referencedBy, ", "),
						),
						store.ErrConflict,
					)
				}
				doc.CustomRules = append(doc.CustomRules[:index], doc.CustomRules[index+1:]...)
				return nil
			},
		)
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func customRuleIndex(rules []rules.CustomRule, id string) int {
	for i := range rules {
		if rules[i].ID == id {
			return i
		}
	}
	return -1
}

func (a *API) readCustomRuleForWrite(
	w http.ResponseWriter,
	r *http.Request,
	pathID string,
) (rules.CustomRule, bool) {
	data, ok := a.readJSONBodyBytes(w, r, maxRulePolicyRequestBytes)
	if !ok {
		return rules.CustomRule{}, false
	}
	rule, err := rules.ParseCustomRuleJSON(data)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "自定义规则无效："+err.Error())
		return rules.CustomRule{}, false
	}
	switch {
	case pathID != "":
		if rule.ID == "" {
			rule.ID = pathID
		} else if rule.ID != pathID {
			a.writeProblem(w, r, http.StatusBadRequest, "请求体中的规则 ID 必须与路径一致")
			return rules.CustomRule{}, false
		}
	case rule.ID == "":
		generated, err := id.NewCustomRuleID()
		if err != nil {
			a.logger.Error("generate custom rule id", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法生成自定义规则 ID")
			return rules.CustomRule{}, false
		}
		rule.ID = generated
	}
	if err := rule.Validate(); err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "自定义规则无效："+err.Error())
		return rules.CustomRule{}, false
	}
	if err := a.validateCustomRuleIDAvailable(r.Context(), rule.ID); err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return rules.CustomRule{}, false
	}
	if err := wafeval.ValidateRule(r.Context(), a.wafEvalPath, rule, a.now()); err != nil {
		if errors.Is(err, wafeval.ErrUnavailable) {
			a.writeProblem(
				w,
				r,
				http.StatusServiceUnavailable,
				"waf-eval 不可用，无法校验自定义规则："+err.Error(),
			)
			return rules.CustomRule{}, false
		}
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusBadRequest,
			"自定义规则引擎校验失败："+err.Error(),
		)
		return rules.CustomRule{}, false
	}
	return rule, true
}

type customRuleTestRequest struct {
	Rule        json.RawMessage `json:"rule"`
	TestRequest *string         `json:"test_request"`
}

func (a *API) handleCustomRuleTest(w http.ResponseWriter, r *http.Request) {
	data, ok := a.readJSONBodyBytes(w, r, maxRulePolicyRequestBytes)
	if !ok {
		return
	}
	var input customRuleTestRequest
	if err := jsonstrict.DecodeLabeled(data, &input, "request"); err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "请求体无效："+err.Error())
		return
	}
	if len(input.Rule) == 0 {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "缺少 rule 字段")
		return
	}
	rule, err := rules.ParseCustomRuleJSON(input.Rule)
	if err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "自定义规则无效："+err.Error())
		return
	}
	if rule.ID == "" {
		generated, err := id.NewCustomRuleID()
		if err != nil {
			a.logger.Error("generate custom rule id", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法生成自定义规则 ID")
			return
		}
		rule.ID = generated
	}
	if err := rule.Validate(); err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "自定义规则无效："+err.Error())
		return
	}
	if input.TestRequest == nil || strings.TrimSpace(*input.TestRequest) == "" {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "缺少测试请求包 test_request")
		return
	}
	result, err := wafeval.TestRule(
		r.Context(),
		a.wafEvalPath,
		rule,
		*input.TestRequest,
		a.now(),
	)
	if err != nil {
		switch {
		case errors.Is(err, wafeval.ErrInvalidRequest):
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		case errors.Is(err, wafeval.ErrUnavailable):
			a.writeProblem(w, r, http.StatusServiceUnavailable, err.Error())
		default:
			a.writeProblem(w, r, http.StatusUnprocessableEntity, err.Error())
		}
		return
	}
	a.writeJSON(w, http.StatusOK, result)
}

func (a *API) mutateRuleProtection(
	ctx context.Context,
	triggerKind string,
	mutate func(*ruleconfig.Document, []activeSiteState) error,
) (ruleconfig.Document, string, error) {
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()

	state, err := a.loadActiveState(ctx)
	if err != nil {
		return ruleconfig.Document{}, "", err
	}
	candidate := state.copy()
	if err := mutate(&candidate.ruleConfig, candidate.sites); err != nil {
		return ruleconfig.Document{}, "", err
	}
	normalized, err := candidate.ruleConfig.Normalize()
	if err != nil {
		return ruleconfig.Document{}, "", newApplyError(
			http.StatusBadRequest,
			"validation_failed",
			"防护策略无效："+err.Error(),
			err,
		)
	}
	canonical, err := normalized.CanonicalJSONNormalized()
	if err != nil {
		return ruleconfig.Document{}, "", err
	}
	sha := sha256Hex(canonical)
	candidate.ruleConfig = normalized

	if err := a.applyStateAndCommit(
		ctx,
		applyTrigger{kind: triggerKind},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			_, err := a.store.SaveRuleProtectionConfig(
				ctx,
				string(canonical),
				sha,
				a.utcNowNano(),
				&record,
			)
			return err
		},
	); err != nil {
		return ruleconfig.Document{}, "", err
	}
	return normalized, sha, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (a *API) validateCustomRuleIDAvailable(ctx context.Context, ruleID string) error {
	state, err := a.loadRuntimeRuleCatalogState(ctx)
	if err != nil {
		return err
	}
	if len(state.catalog.Rules) == 0 {
		return nil
	}
	knownRules, _ := ruleCatalogSets(state.catalog)
	if _, exists := knownRules[ruleID]; exists {
		return newApplyError(
			http.StatusConflict,
			"conflict",
			fmt.Sprintf("自定义规则 ID %q 与当前规则目录中的规则冲突", ruleID),
			store.ErrConflict,
		)
	}
	return nil
}
