package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/policy"
)

const (
	maxEventExceptionRequestBytes = 8 << 10
	defaultEventExceptionTTL      = 24 * time.Hour
)

type eventExceptionRequest struct {
	ExpiresAt optionalExpiryValue `json:"expires_at"`
}

type optionalExpiryValue struct {
	Set   bool
	Value string
}

func (o *optionalExpiryValue) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return errors.New("expires_at 必须是 RFC3339 时间字符串")
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("expires_at 必须是 RFC3339 时间字符串")
	}
	o.Value = value
	return nil
}

// handleEventException appends an event-derived exception rule to the site's
// active configuration and applies it immediately as a new site revision.
func (a *API) handleEventException(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	setAuditAction(r, "policy.exception.add", "policy", siteID)
	eventID := r.PathValue("event_id")
	if err := logd.ValidateEventQuery(logd.EventQuery{EventID: eventID}); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件 ID 无效："+err.Error())
		return
	}
	exceptionID := "exc_evt_" + eventID
	setAuditDetailField(r, "event_id", eventID)
	setAuditDetailField(r, "exception_id", exceptionID)

	event, err := a.getEvent(r.Context(), eventID)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	if event.SiteID != siteID {
		a.writeProblem(w, r, http.StatusNotFound, "事件不存在")
		return
	}
	if event.RuleID == "" && event.Family == "" {
		a.writeProblem(w, r, http.StatusConflict, "事件缺少 rule_id 和 family，无法生成例外规则")
		return
	}
	input, ok := a.decodeEventExceptionRequest(w, r)
	if !ok {
		return
	}
	now := a.now().UTC()
	expiresAt, err := resolveEventExceptionExpiry(input, now)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	setAuditDetailField(r, "expires_at", expiresAt)

	rule := buildEventExceptionRule(event, exceptionID, expiresAt)
	setAuditDetailField(r, "target", rule.Target)
	setAuditDetailField(r, "path", rule.Path)

	a.applyEventException(w, r, siteID, rule)
}

// applyEventException appends rule to the site's active configuration and
// applies it as a new site revision, under the apply lock.
func (a *API) applyEventException(
	w http.ResponseWriter,
	r *http.Request,
	siteID string,
	rule policy.ExceptionRule,
) {
	exceptionID := rule.ID
	updatedSite, updatedRev, normalized, ok := a.mutateActiveSiteConfig(
		w, r, siteID, store.TriggerKindException,
		func(current activeSiteState, _ int, _ applyState) (siteRevisionMutation, bool) {
			if eventExceptionExists(current.Config.Policy, exceptionID) {
				setAuditErrorCode(r, auditErrConflict)
				a.writeProblem(w, r, http.StatusConflict, "该事件已存在例外规则")
				return siteRevisionMutation{}, false
			}
			doc := current.Config
			doc.Policy.Exceptions.Enabled = true
			doc.Policy.Exceptions.Rules = append(doc.Policy.Exceptions.Rules, rule)
			return siteRevisionMutation{doc: doc}, true
		},
	)
	if !ok {
		return
	}
	a.writeSiteJSON(w, r, http.StatusOK, updatedSite, updatedRev, normalized, nil)
}

func (a *API) decodeEventExceptionRequest(
	w http.ResponseWriter,
	r *http.Request,
) (eventExceptionRequest, bool) {
	data, ok := a.readJSONBodyBytes(w, r, maxEventExceptionRequestBytes)
	if !ok {
		return eventExceptionRequest{}, false
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return eventExceptionRequest{}, true
	}
	var input *eventExceptionRequest
	if !a.decodeStrictJSON(w, r, data, &input) {
		return eventExceptionRequest{}, false
	}
	if input == nil {
		a.writeProblem(w, r, http.StatusBadRequest, "请求体必须包含一个 JSON 对象")
		return eventExceptionRequest{}, false
	}
	return *input, true
}

func resolveEventExceptionExpiry(
	input eventExceptionRequest,
	now time.Time,
) (string, error) {
	if !input.ExpiresAt.Set {
		return now.UTC().
			Add(defaultEventExceptionTTL).
			Truncate(time.Second).
			Format(time.RFC3339), nil
	}
	value := strings.TrimSpace(input.ExpiresAt.Value)
	if value == "" {
		return "", errors.New("expires_at 必须是 RFC3339 时间戳")
	}
	expiresAt, err := time.Parse(time.RFC3339, value)
	if err != nil || expiresAt.IsZero() {
		return "", errors.New("expires_at 必须是 RFC3339 时间戳")
	}
	if !expiresAt.After(now) {
		return "", errors.New("expires_at 必须晚于当前时间")
	}
	return expiresAt.UTC().Format(time.RFC3339), nil
}

func buildEventExceptionRule(
	event logd.Event,
	exceptionID string,
	expiresAt string,
) policy.ExceptionRule {
	target := policy.ExceptionTarget{
		Kind:  policy.ExceptionTargetFamily,
		Value: event.Family,
	}
	if event.RuleID != "" {
		target = policy.ExceptionTarget{
			Kind:  policy.ExceptionTargetRuleID,
			Value: event.RuleID,
		}
	}
	path := policy.PathSelector{Type: policy.PathAny}
	if isValidEventPathSelector(event.Path) {
		path = policy.PathSelector{
			Type:  policy.PathExact,
			Value: event.Path,
		}
	}
	methods := []string{}
	if event.Method != "" {
		if _, err := policy.MethodMask([]string{event.Method}); err == nil {
			methods = []string{event.Method}
		}
	}
	expiry := expiresAt
	return policy.ExceptionRule{
		ID:        exceptionID,
		Target:    target,
		Path:      path,
		Methods:   methods,
		CIDRs:     []string{},
		ExpiresAt: &expiry,
		Enabled:   true,
	}
}

func isValidEventPathSelector(value string) bool {
	if value == "" || len(value) > policy.MaxPathSelectorBytes || !utf8.ValidString(value) {
		return false
	}
	if value[0] != '/' || strings.ContainsAny(value, "?#") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func eventExceptionExists(doc policy.Document, exceptionID string) bool {
	for _, rule := range doc.Exceptions.Rules {
		if rule.ID == exceptionID {
			return true
		}
	}
	return false
}
