package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/ban"
	"github.com/0waf/0waf/pkg/banadmin"
	"github.com/0waf/0waf/pkg/id"
)

const (
	maxBanRequestBytes  = 64 << 10
	defaultBanListLimit = 200
	maxBanListLimit     = 500
)

type optionalNullableString struct {
	Set   bool
	Value *string
}

func (o *optionalNullableString) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Value = nil
		return nil
	}
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("必须是字符串或 null")
	}
	o.Value = &value
	return nil
}

type createBanRequest struct {
	Scope     string                 `json:"scope"`
	SiteID    string                 `json:"site_id"`
	CIDR      string                 `json:"cidr"`
	Note      string                 `json:"note"`
	Enabled   *bool                  `json:"enabled"`
	ExpiresAt optionalNullableString `json:"expires_at"`
}

type patchBanRequest struct {
	Scope     *string                `json:"scope"`
	SiteID    *string                `json:"site_id"`
	CIDR      *string                `json:"cidr"`
	Note      *string                `json:"note"`
	Enabled   *bool                  `json:"enabled"`
	ExpiresAt optionalNullableString `json:"expires_at"`
}

func (a *API) requireBanService(w http.ResponseWriter, r *http.Request) (*banadmin.Service, bool) {
	if a.bans == nil || !a.bans.Configured() {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁管理通道未配置或不可用")
		return nil, false
	}
	return a.bans, true
}

func banRuleETagSource(rule ban.Rule) ban.Rule {
	rule.Expired = false
	return rule
}

func banRuleResponse(rule ban.Rule, now time.Time) ban.Rule {
	rule.Expired = rule.IsExpired(now)
	return rule
}

func (a *API) writeBanRule(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	rule ban.Rule,
	location string,
) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	a.writeJSONWithResourceETag(
		w,
		r,
		status,
		banRuleETagSource(rule),
		banRuleResponse(rule, a.now().UTC()),
		"无法编码封禁规则",
	)
}

func (a *API) writeBanAuditHashes(
	w http.ResponseWriter,
	r *http.Request,
	before *ban.Rule,
	after *ban.Rule,
) bool {
	beforeHash := ""
	afterHash := ""
	if before != nil {
		hash, ok := a.auditHashOrProblem(w, r, banRuleETagSource(*before))
		if !ok {
			return false
		}
		beforeHash = hash
	}
	if after != nil {
		hash, ok := a.auditHashOrProblem(w, r, banRuleETagSource(*after))
		if !ok {
			return false
		}
		afterHash = hash
	}
	setAuditHashes(r, beforeHash, afterHash)
	return true
}

func setBanAuditDetail(r *http.Request, rule ban.Rule) {
	setAuditDetailField(r, "scope", string(rule.Scope))
	if rule.SiteID != "" {
		setAuditDetailField(r, "site_id", rule.SiteID)
	}
	setAuditDetailField(r, "cidr", rule.CIDR)
	setAuditDetailField(r, "enabled", rule.Enabled)
	if rule.ExpiresAt != nil {
		setAuditDetailField(r, "expires_at", *rule.ExpiresAt)
	} else {
		setAuditDetailField(r, "expires_at", "")
	}
}

func (a *API) validateBanSite(
	w http.ResponseWriter,
	r *http.Request,
	rule ban.Rule,
) bool {
	if rule.Scope != ban.ScopeSite {
		return true
	}
	if _, err := a.store.GetSite(r.Context(), rule.SiteID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			a.writeProblem(w, r, http.StatusBadRequest, "站点不存在")
			return false
		}
		a.writeStoreOrApplyError(w, r, err)
		return false
	}
	return true
}

func (a *API) pushBanRules(ctx context.Context, svc *banadmin.Service, rules []ban.Rule) error {
	return svc.PushManualRules(ctx, rules)
}

func (a *API) createManualBanLocked(
	w http.ResponseWriter,
	r *http.Request,
	svc *banadmin.Service,
	rule ban.Rule,
) (ban.Rule, bool) {
	ctx := r.Context()
	existing, err := a.store.ListBanRules(ctx)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return ban.Rule{}, false
	}
	candidate := append(append([]ban.Rule(nil), existing...), rule)
	if err := a.pushBanRules(ctx, svc, candidate); err != nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁数据面不可用："+err.Error())
		return ban.Rule{}, false
	}
	saved, err := a.store.CreateBanRule(ctx, rule)
	if err != nil {
		_ = a.pushBanRules(ctx, svc, existing)
		a.writeStoreOrApplyError(w, r, err)
		return ban.Rule{}, false
	}
	if err := svc.WriteStateFile(ctx); err != nil {
		a.logger.Warn("write ban state file failed", "error", err)
	}
	return saved, true
}

func (a *API) handleBans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.listBanRules(w, r)
	case http.MethodPost:
		a.createBanRule(w, r)
	}
}

func (a *API) listBanRules(w http.ResponseWriter, r *http.Request) {
	rules, err := a.store.ListBanRules(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	now := a.now().UTC()
	responses := make([]ban.Rule, 0, len(rules))
	for _, rule := range rules {
		if scope != "" && string(rule.Scope) != scope {
			continue
		}
		if siteID != "" && rule.SiteID != siteID {
			continue
		}
		responses = append(responses, banRuleResponse(rule, now))
	}
	a.writeJSON(w, http.StatusOK, responses)
}

func (a *API) createBanRule(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "ban.create", "ban", "")
	var input createBanRequest
	if !a.decodeJSONBody(w, r, maxBanRequestBytes, &input) {
		return
	}
	banID, err := id.NewBanID()
	if err != nil {
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成封禁规则 ID")
		return
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	rule := ban.Rule{
		ID:        banID,
		Scope:     ban.Scope(strings.TrimSpace(input.Scope)),
		SiteID:    strings.TrimSpace(input.SiteID),
		CIDR:      input.CIDR,
		Note:      input.Note,
		Enabled:   enabled,
		ExpiresAt: input.ExpiresAt.Value,
	}
	if rule.Scope == ban.ScopeGlobal {
		rule.SiteID = ""
	}
	normalized, err := ban.NormalizeRule(rule)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "封禁规则无效："+err.Error())
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	if !a.validateBanSite(w, r, normalized) {
		return
	}
	created, ok := a.createManualBanLocked(w, r, svc, normalized)
	if !ok {
		return
	}
	setAuditResourceID(r, created.ID)
	setBanAuditDetail(r, created)
	if !a.writeBanAuditHashes(w, r, nil, &created) {
		return
	}
	a.writeBanRule(w, r, http.StatusCreated, created, "/api/v1/bans/"+created.ID)
}

func (a *API) handleBan(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getBanRule(w, r)
	case http.MethodPatch:
		a.patchBanRule(w, r)
	case http.MethodDelete:
		a.deleteBanRule(w, r)
	}
}

func (a *API) getBanRule(w http.ResponseWriter, r *http.Request) {
	rule, err := a.store.GetBanRule(r.Context(), r.PathValue("id"))
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	a.writeBanRule(w, r, http.StatusOK, rule, "")
}

func (a *API) patchBanRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	setAuditAction(r, "ban.update", "ban", ruleID)
	var input patchBanRequest
	if !a.decodeJSONBody(w, r, maxBanRequestBytes, &input) {
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	current, err := a.store.GetBanRule(r.Context(), ruleID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if !a.checkIfMatchResource(w, r, banRuleETagSource(current), "无法编码封禁规则") {
		return
	}
	updated := current
	if input.Scope != nil {
		updated.Scope = ban.Scope(strings.TrimSpace(*input.Scope))
	}
	if input.SiteID != nil {
		updated.SiteID = strings.TrimSpace(*input.SiteID)
	}
	if input.CIDR != nil {
		updated.CIDR = *input.CIDR
	}
	if input.Note != nil {
		updated.Note = *input.Note
	}
	if input.Enabled != nil {
		updated.Enabled = *input.Enabled
	}
	if input.ExpiresAt.Set {
		updated.ExpiresAt = input.ExpiresAt.Value
	}
	if updated.Scope == ban.ScopeGlobal {
		updated.SiteID = ""
	}
	updated.UpdatedAt = ""
	normalized, err := ban.NormalizeRule(updated)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "封禁规则无效："+err.Error())
		return
	}
	if !a.validateBanSite(w, r, normalized) {
		return
	}
	existing, err := a.store.ListBanRules(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	candidate := make([]ban.Rule, 0, len(existing))
	replaced := false
	for _, rule := range existing {
		if rule.ID == ruleID {
			candidate = append(candidate, normalized)
			replaced = true
			continue
		}
		candidate = append(candidate, rule)
	}
	if !replaced {
		candidate = append(candidate, normalized)
	}
	if err := a.pushBanRules(r.Context(), svc, candidate); err != nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁数据面不可用："+err.Error())
		return
	}
	saved, err := a.store.UpdateBanRule(r.Context(), normalized, current.UpdatedAt)
	if err != nil {
		_ = a.pushBanRules(r.Context(), svc, existing)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if err := svc.WriteStateFile(r.Context()); err != nil {
		a.logger.Warn("write ban state file failed", "error", err)
	}
	setBanAuditDetail(r, saved)
	if !a.writeBanAuditHashes(w, r, &current, &saved) {
		return
	}
	a.writeBanRule(w, r, http.StatusOK, saved, "")
}

func (a *API) deleteBanRule(w http.ResponseWriter, r *http.Request) {
	ruleID := r.PathValue("id")
	setAuditAction(r, "ban.delete", "ban", ruleID)

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	current, err := a.store.GetBanRule(r.Context(), ruleID)
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if !a.checkIfMatchResource(w, r, banRuleETagSource(current), "无法编码封禁规则") {
		return
	}
	existing, err := a.store.ListBanRules(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	candidate := make([]ban.Rule, 0, len(existing))
	for _, rule := range existing {
		if rule.ID != ruleID {
			candidate = append(candidate, rule)
		}
	}
	if err := a.pushBanRules(r.Context(), svc, candidate); err != nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁数据面不可用："+err.Error())
		return
	}
	if err := a.store.DeleteBanRule(r.Context(), ruleID, current.UpdatedAt); err != nil {
		_ = a.pushBanRules(r.Context(), svc, existing)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if err := svc.WriteStateFile(r.Context()); err != nil {
		a.logger.Warn("write ban state file failed", "error", err)
	}
	setBanAuditDetail(r, current)
	if !a.writeBanAuditHashes(w, r, &current, nil) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type eventBanRequest struct {
	Scope     string                 `json:"scope"`
	SiteID    string                 `json:"site_id"`
	Note      string                 `json:"note"`
	ExpiresAt optionalNullableString `json:"expires_at"`
}

func (a *API) handleEventBan(w http.ResponseWriter, r *http.Request) {
	eventID := r.PathValue("event_id")
	setAuditAction(r, "ban.create", "ban", "")
	if err := logd.ValidateEventQuery(logd.EventQuery{EventID: eventID}); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件 ID 无效："+err.Error())
		return
	}
	setAuditDetailField(r, "event_id", eventID)
	event, err := a.getEvent(r.Context(), eventID)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	if strings.TrimSpace(event.TrustedClientIP) == "" {
		a.writeProblem(w, r, http.StatusConflict, "事件缺少可信客户端 IP，无法封禁")
		return
	}
	ip, _, err := ban.NormalizeIP(event.TrustedClientIP)
	if err != nil {
		a.writeProblem(w, r, http.StatusConflict, "事件客户端 IP 无效，无法封禁")
		return
	}
	data, ok := a.readJSONBodyBytes(w, r, maxBanRequestBytes)
	if !ok {
		return
	}
	var input eventBanRequest
	if len(bytes.TrimSpace(data)) != 0 {
		if !a.decodeStrictJSON(w, r, data, &input) {
			return
		}
	}
	scope := ban.Scope(strings.TrimSpace(input.Scope))
	if scope == "" {
		scope = ban.ScopeSite
	}
	if scope != ban.ScopeSite && scope != ban.ScopeGlobal {
		a.writeProblem(w, r, http.StatusBadRequest, "scope 必须是 site 或 global")
		return
	}
	siteID := strings.TrimSpace(input.SiteID)
	if scope == ban.ScopeGlobal {
		siteID = ""
	} else if siteID == "" {
		siteID = event.SiteID
	}
	var expiresAt *string
	if input.ExpiresAt.Set {
		expiresAt = input.ExpiresAt.Value
	} else {
		value := a.now().UTC().Add(24 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
		expiresAt = &value
	}
	banID, err := id.NewBanID()
	if err != nil {
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成封禁规则 ID")
		return
	}
	rule := ban.Rule{
		ID:        banID,
		Scope:     scope,
		SiteID:    siteID,
		CIDR:      ip,
		Note:      input.Note,
		Enabled:   true,
		ExpiresAt: expiresAt,
	}
	normalized, err := ban.NormalizeRule(rule)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "封禁规则无效："+err.Error())
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	if !a.validateBanSite(w, r, normalized) {
		return
	}
	created, ok := a.createManualBanLocked(w, r, svc, normalized)
	if !ok {
		return
	}
	setAuditResourceID(r, created.ID)
	setBanAuditDetail(r, created)
	if !a.writeBanAuditHashes(w, r, nil, &created) {
		return
	}
	a.writeBanRule(w, r, http.StatusCreated, created, "/api/v1/bans/"+created.ID)
}

type activeBanEntry struct {
	Scope          ban.Scope `json:"scope"`
	SiteID         string    `json:"site_id,omitempty"`
	IP             string    `json:"ip"`
	Family         uint8     `json:"family"`
	DailyBanCount  uint32    `json:"daily_ban_count"`
	TierIndex      uint32    `json:"tier_index"`
	BanStartedAt   *string   `json:"ban_started_at"`
	BanStartedUnix int64     `json:"ban_started_unix"`
	BanUntil       *string   `json:"ban_until"`
	BanUntilUnix   int64     `json:"ban_until_unix"`
	RemainingSec   int64     `json:"remaining_seconds"`
	Active         bool      `json:"active"`
}

type activeBanListResponse struct {
	Manual     []ban.Rule       `json:"manual"`
	Auto       []activeBanEntry `json:"auto"`
	NextCursor uint32           `json:"next_cursor"`
	AutoTotal  uint32           `json:"auto_total"`
}

func parseBanUint32(value string, fallback uint32) (uint32, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(parsed), nil
}

func unixSeconds(value uint64) int64 {
	if value == 0 || value > uint64(1<<63-1) {
		return 0
	}
	return int64(value)
}

func optionalUnixRFC3339(value uint64) *string {
	seconds := unixSeconds(value)
	if seconds == 0 {
		return nil
	}
	formatted := time.Unix(seconds, 0).UTC().Format(time.RFC3339)
	return &formatted
}

func (a *API) handleActiveBans(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	scopeParam := strings.TrimSpace(query.Get("scope"))
	siteID := strings.TrimSpace(query.Get("site_id"))
	kind := strings.TrimSpace(query.Get("kind"))
	status := strings.TrimSpace(query.Get("status"))
	if status == "" {
		status = "active"
	}
	if scopeParam != "" && scopeParam != string(ban.ScopeSite) && scopeParam != string(ban.ScopeGlobal) {
		a.writeProblem(w, r, http.StatusBadRequest, "scope 必须是 site 或 global")
		return
	}
	if kind != "" && kind != "manual" && kind != "auto" {
		a.writeProblem(w, r, http.StatusBadRequest, "kind 必须是 manual 或 auto")
		return
	}
	if status != "active" && status != "all" {
		a.writeProblem(w, r, http.StatusBadRequest, "status 必须是 active 或 all")
		return
	}
	cursor, err := parseBanUint32(query.Get("cursor"), 0)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "cursor 无效")
		return
	}
	limit, err := parseBanUint32(query.Get("limit"), defaultBanListLimit)
	if err != nil || limit == 0 || limit > maxBanListLimit {
		a.writeProblem(w, r, http.StatusBadRequest, "limit 必须在 1..500 之间")
		return
	}
	now := a.now().UTC()
	response := activeBanListResponse{
		Manual:     make([]ban.Rule, 0),
		Auto:       make([]activeBanEntry, 0),
		NextCursor: 0,
	}

	if kind == "" || kind == "manual" {
		rules, err := a.store.ListBanRules(r.Context())
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		for _, rule := range rules {
			if scopeParam != "" && string(rule.Scope) != scopeParam {
				continue
			}
			if siteID != "" && rule.SiteID != siteID {
				continue
			}
			responseRule := banRuleResponse(rule, now)
			if status == "active" && (!responseRule.Enabled || responseRule.Expired) {
				continue
			}
			response.Manual = append(response.Manual, responseRule)
		}
	}

	if kind == "" || kind == "auto" {
		svc, ok := a.requireBanService(w, r)
		if !ok {
			return
		}
		var scopeFilter ban.Scope
		switch scopeParam {
		case string(ban.ScopeSite):
			scopeFilter = ban.ScopeSite
		case string(ban.ScopeGlobal):
			scopeFilter = ban.ScopeGlobal
		}
		var siteHash uint64
		if siteID != "" {
			siteHash = banadmin.SiteHash(siteID)
		}
		page, err := svc.ListActive(
			r.Context(), scopeFilter, siteHash, cursor, limit, status == "active",
		)
		if err != nil {
			a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁数据面不可用："+err.Error())
			return
		}
		sites, err := a.store.ListSites(r.Context())
		if err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
		siteByHash := make(map[uint64]string, len(sites))
		for _, site := range sites {
			siteByHash[banadmin.SiteHash(site.ID)] = site.ID
		}
		for _, entry := range page.Entries {
			resolvedSite := ""
			if entry.Scope == ban.ScopeSite {
				resolved, exists := siteByHash[entry.SiteHash]
				if !exists {
					continue
				}
				resolvedSite = resolved
			}
			if scopeParam != "" && string(entry.Scope) != scopeParam {
				continue
			}
			if siteID != "" && resolvedSite != siteID {
				continue
			}
			banUntil := unixSeconds(entry.BanUntilSec)
			active := banUntil > now.Unix()
			if status == "active" && !active {
				continue
			}
			remaining := int64(0)
			if active {
				remaining = banUntil - now.Unix()
			}
			response.Auto = append(response.Auto, activeBanEntry{
				Scope:          entry.Scope,
				SiteID:         resolvedSite,
				IP:             entry.IP,
				Family:         entry.Family,
				DailyBanCount:  entry.DailyBanCount,
				TierIndex:      entry.TierIndex,
				BanStartedAt:   optionalUnixRFC3339(entry.LastTriggerSec),
				BanStartedUnix: unixSeconds(entry.LastTriggerSec),
				BanUntil:       optionalUnixRFC3339(entry.BanUntilSec),
				BanUntilUnix:   banUntil,
				RemainingSec:   remaining,
				Active:         active,
			})
		}
		response.NextCursor = page.Next
		response.AutoTotal = page.Total
	}
	a.writeJSON(w, http.StatusOK, response)
}

type unbanAutoRequest struct {
	Scope  string `json:"scope"`
	SiteID string `json:"site_id"`
	IP     string `json:"ip"`
}

func (a *API) handleActiveBanUnban(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "ban.unban", "ban", "")
	var input unbanAutoRequest
	if !a.decodeJSONBody(w, r, maxBanRequestBytes, &input) {
		return
	}
	scope := ban.Scope(strings.TrimSpace(input.Scope))
	if scope != ban.ScopeSite && scope != ban.ScopeGlobal {
		a.writeProblem(w, r, http.StatusBadRequest, "scope 必须是 site 或 global")
		return
	}
	ip, _, err := ban.NormalizeIP(input.IP)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "IP 无效："+err.Error())
		return
	}
	siteID := strings.TrimSpace(input.SiteID)
	if scope == ban.ScopeGlobal {
		siteID = ""
	} else if siteID == "" {
		a.writeProblem(w, r, http.StatusBadRequest, "站点级解封需要 site_id")
		return
	}
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	if err := svc.UnbanAuto(r.Context(), scope, siteID, ip); err != nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "解封失败："+err.Error())
		return
	}
	setAuditDetailField(r, "scope", string(scope))
	if siteID != "" {
		setAuditDetailField(r, "site_id", siteID)
	}
	setAuditDetailField(r, "ip", ip)
	w.WriteHeader(http.StatusNoContent)
}
