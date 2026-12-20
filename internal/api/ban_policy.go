package api

import (
	"net/http"
	"strings"

	"github.com/0waf/0waf/pkg/ban"
)

type banPolicyUpdateRequest struct {
	Enabled       *bool   `json:"enabled"`
	Threshold     *int    `json:"threshold"`
	WindowSeconds *int    `json:"window_seconds"`
	TiersSeconds  *[]int  `json:"tiers_seconds"`
	BanScope      *string `json:"ban_scope"`
}

func (a *API) handleBanPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getBanPolicy(w, r)
	case http.MethodPut:
		a.updateBanPolicy(w, r)
	}
}

func (a *API) getBanPolicy(w http.ResponseWriter, r *http.Request) {
	policy, err := a.store.GetBanPolicy(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	a.writeJSONWithResourceETag(
		w, r, http.StatusOK, policy, policy, "无法编码封禁配置",
	)
}

func (a *API) updateBanPolicy(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "ban_policy.update", "ban_policy", "default")
	var input banPolicyUpdateRequest
	if !a.decodeJSONBody(w, r, maxBanRequestBytes, &input) {
		return
	}

	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	svc, ok := a.requireBanService(w, r)
	if !ok {
		return
	}
	current, err := a.store.GetBanPolicy(r.Context())
	if err != nil {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if !a.checkIfMatchResource(w, r, current, "无法编码封禁配置") {
		return
	}
	updated := current
	if input.Enabled != nil {
		updated.Enabled = *input.Enabled
	}
	if input.Threshold != nil {
		updated.Threshold = *input.Threshold
	}
	if input.WindowSeconds != nil {
		updated.WindowSeconds = *input.WindowSeconds
	}
	if input.TiersSeconds != nil {
		updated.TiersSeconds = append([]int(nil), (*input.TiersSeconds)...)
	}
	if input.BanScope != nil {
		updated.BanScope = ban.Scope(strings.TrimSpace(*input.BanScope))
	}
	updated.UpdatedAt = ""
	updated = ban.NormalizePolicy(updated)
	if err := ban.ValidatePolicy(updated); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "封禁配置无效："+err.Error())
		return
	}
	if err := svc.PushPolicy(r.Context(), updated); err != nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "封禁数据面不可用："+err.Error())
		return
	}
	saved, err := a.store.UpdateBanPolicy(r.Context(), updated, current.UpdatedAt)
	if err != nil {
		_ = svc.PushPolicy(r.Context(), current)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	if !saved.Enabled {
		if err := a.store.ClearBanRuntimeStates(r.Context()); err != nil {
			a.writeStoreOrApplyError(w, r, err)
			return
		}
	}
	if err := svc.WriteStateFile(r.Context()); err != nil {
		a.logger.Warn("write ban state file failed", "error", err)
	}
	beforeHash, ok := a.auditHashOrProblem(w, r, current)
	if !ok {
		return
	}
	afterHash, ok := a.auditHashOrProblem(w, r, saved)
	if !ok {
		return
	}
	setAuditHashes(r, beforeHash, afterHash)
	setAuditDetailField(r, "enabled", saved.Enabled)
	setAuditDetailField(r, "scope", string(saved.BanScope))
	setAuditDetailField(r, "threshold", saved.Threshold)
	setAuditDetailField(r, "window_seconds", saved.WindowSeconds)
	setAuditDetailField(r, "tiers_seconds", saved.TiersSeconds)
	a.writeJSONWithResourceETag(
		w, r, http.StatusOK, saved, saved, "无法编码封禁配置",
	)
}
