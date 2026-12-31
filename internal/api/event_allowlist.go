package api

import (
	"net/http"
	"net/netip"
	"strings"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/policy"
)

const eventAllowlistIDPrefix = "alw_evt_"

// handleEventAllowlist appends an event-derived whitelist rule to the site's
// active configuration and applies it immediately as a new site revision.
func (a *API) handleEventAllowlist(w http.ResponseWriter, r *http.Request) {
	siteID := r.PathValue("site_id")
	setAuditAction(r, "policy.allowlist.add", "policy", siteID)
	eventID := r.PathValue("event_id")
	if err := logd.ValidateEventQuery(logd.EventQuery{EventID: eventID}); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件 ID 无效："+err.Error())
		return
	}
	allowlistID := eventAllowlistIDPrefix + eventID
	setAuditDetailField(r, "event_id", eventID)
	setAuditDetailField(r, "allowlist_id", allowlistID)

	event, err := a.getEvent(r.Context(), eventID)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	if event.SiteID != siteID {
		a.writeProblem(w, r, http.StatusNotFound, "事件不存在")
		return
	}

	cidr, ok := eventAllowlistClientIP(event)
	if !ok {
		a.writeProblem(w, r, http.StatusConflict, "事件缺少可信客户端 IP，无法生成白名单规则")
		return
	}
	input, ok := a.decodeEventRuleRequest(w, r)
	if !ok {
		return
	}
	now := a.now().UTC()
	expiresAt, err := resolveEventRuleExpiry(input, now)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	setAuditDetailField(r, "expires_at", expiresAt)

	rule := buildEventAllowlistRule(event, cidr, allowlistID, expiresAt)
	setAuditDetailField(r, "cidr", rule.CIDR)
	setAuditDetailField(r, "path", rule.Path)
	a.applyEventAllowlist(w, r, siteID, rule)
}

// applyEventAllowlist appends rule to the site's active configuration and
// applies it as a new site revision, under the apply lock.
func (a *API) applyEventAllowlist(
	w http.ResponseWriter,
	r *http.Request,
	siteID string,
	rule policy.AllowlistRule,
) {
	updatedSite, updatedRev, normalized, ok := a.mutateActiveSiteConfig(
		w, r, siteID, store.TriggerKindSite,
		func(current activeSiteState, _ int, _ applyState) (siteRevisionMutation, bool) {
			if eventAllowlistExists(current.Config.Policy, rule.ID) {
				setAuditErrorCode(r, auditErrConflict)
				a.writeProblem(w, r, http.StatusConflict, "该事件已存在白名单规则")
				return siteRevisionMutation{}, false
			}
			doc := current.Config
			doc.Policy.Allowlist.Enabled = true
			doc.Policy.Allowlist.Rules = append(doc.Policy.Allowlist.Rules, rule)
			return siteRevisionMutation{doc: doc}, true
		},
	)
	if !ok {
		return
	}
	a.writeSiteJSON(w, r, http.StatusOK, updatedSite, updatedRev, normalized, nil)
}

func eventAllowlistClientIP(event logd.Event) (string, bool) {
	candidate := strings.TrimSpace(event.TrustedClientIP)
	if candidate == "" && event.Request != nil {
		candidate = strings.TrimSpace(event.Request.ClientIP)
	}
	if candidate == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(candidate)
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func buildEventAllowlistRule(
	event logd.Event,
	cidr string,
	allowlistID string,
	expiresAt string,
) policy.AllowlistRule {
	eventPath := event.Path
	if eventPath == "" && event.Request != nil {
		eventPath = event.Request.Path
	}
	path := policy.PathSelector{Type: policy.PathAny}
	if isValidEventPathSelector(eventPath) {
		path = policy.PathSelector{
			Type:  policy.PathExact,
			Value: eventPath,
		}
	}

	eventMethod := event.Method
	if eventMethod == "" && event.Request != nil {
		eventMethod = event.Request.Method
	}
	methods := []string{}
	if eventMethod != "" {
		if _, err := policy.MethodMask([]string{eventMethod}); err == nil {
			methods = []string{eventMethod}
		}
	}

	expiry := expiresAt
	return policy.AllowlistRule{
		ID:         allowlistID,
		CIDR:       cidr,
		Path:       path,
		Methods:    methods,
		ExpiresAt:  &expiry,
		BypassMask: policy.MaxBypassMask,
		Enabled:    true,
	}
}

func eventAllowlistExists(doc policy.Document, allowlistID string) bool {
	for _, rule := range doc.Allowlist.Rules {
		if rule.ID == allowlistID {
			return true
		}
	}
	return false
}
