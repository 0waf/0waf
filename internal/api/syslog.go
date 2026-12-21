package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

const (
	maxSyslogRequestBytes = 16 << 10
	syslogStatusTimeout   = 2 * time.Second
	syslogTestInterval    = time.Second
)

type syslogResponse struct {
	Config        config.SyslogConfig     `json:"config"`
	Source        string                  `json:"source"`
	HasOverride   bool                    `json:"has_override"`
	OverrideError string                  `json:"override_error,omitempty"`
	Baseline      config.SyslogConfig     `json:"baseline"`
	Runtime       syslogfwd.RuntimeStatus `json:"runtime"`
}

type syslogTestResponse struct {
	OK       bool   `json:"ok"`
	TestedAt string `json:"tested_at"`
}

type syslogStatusResponse struct {
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Configured  bool   `json:"configured"`
	Enabled     bool   `json:"enabled"`
	Connected   bool   `json:"connected"`
	HasOverride bool   `json:"has_override"`
	Dropped     uint64 `json:"dropped"`
}

type syslogOverrideState struct {
	Config  *config.SyslogConfig
	Exists  bool
	Invalid error
}

func (a *API) loadSyslogOverride(ctx context.Context) (syslogOverrideState, error) {
	record, err := a.store.GetSyslogConfig(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return syslogOverrideState{}, nil
	}
	if err != nil {
		return syslogOverrideState{}, err
	}
	state := syslogOverrideState{Exists: true}
	if !strings.EqualFold(sha256Hex([]byte(record.ConfigJSON)), record.SHA256) {
		state.Invalid = errors.New("persisted syslog config checksum mismatch")
		return state, nil
	}
	cfg, err := syslogfwd.DecodeConfig([]byte(record.ConfigJSON))
	if err != nil {
		state.Invalid = err
		return state, nil
	}
	state.Config = &cfg
	return state, nil
}

func (a *API) effectiveSyslog(
	state syslogOverrideState,
) (config.SyslogConfig, string, string) {
	if state.Exists && state.Invalid == nil && state.Config != nil {
		return *state.Config, "override", ""
	}
	if state.Exists && state.Invalid != nil {
		return a.syslog.baseline, "override_invalid",
			syslogfwd.SanitizeText(state.Invalid.Error(), 256)
	}
	return a.syslog.baseline, "config", ""
}

func (a *API) fetchSyslogRuntime(ctx context.Context) syslogfwd.RuntimeStatus {
	runtime := syslogfwd.RuntimeStatus{Available: false}
	if a.syslog.admin == nil {
		runtime.LastError = "logd syslog control socket is unavailable"
		return runtime
	}
	statusCtx, cancel := context.WithTimeout(ctx, syslogStatusTimeout)
	defer cancel()
	status, err := a.syslog.admin.Status(statusCtx)
	if err != nil {
		runtime.LastError = syslogfwd.SanitizeText(err.Error(), 256)
		return runtime
	}
	status.Available = true
	return status
}

func (a *API) handleSyslog(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getSyslog(w, r)
	case http.MethodPut:
		a.updateSyslog(w, r)
	case http.MethodDelete:
		a.resetSyslog(w, r)
	}
}

func (a *API) getSyslog(w http.ResponseWriter, r *http.Request) {
	state, err := a.loadSyslogOverride(r.Context())
	if err != nil {
		a.logger.Error("load syslog override", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法加载 syslog 配置")
		return
	}
	effective, source, overrideErr := a.effectiveSyslog(state)
	a.writeJSON(w, http.StatusOK, syslogResponse{
		Config:        effective,
		Source:        source,
		HasOverride:   state.Exists,
		OverrideError: overrideErr,
		Baseline:      a.syslog.baseline,
		Runtime:       a.fetchSyslogRuntime(r.Context()),
	})
}

func (a *API) updateSyslog(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "syslog.configure", "syslog", "config")
	state, err := a.loadSyslogOverride(r.Context())
	if err != nil {
		setAuditErrorCode(r, auditErrSyslogPersistenceFailed)
		a.logger.Error("load syslog override before update", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取 syslog 配置")
		return
	}
	previous, _, _ := a.effectiveSyslog(state)

	cfg := config.DefaultSyslogConfig()
	if !a.decodeJSONBody(w, r, maxSyslogRequestBytes, &cfg) {
		setAuditErrorCode(r, auditErrValidationFailed)
		return
	}
	if err := cfg.Validate(); err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "syslog 配置无效："+err.Error())
		return
	}
	if cfg.Sources.Ops.NginxLogFile != a.syslog.baseline.Sources.Ops.NginxLogFile {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusBadRequest,
			"syslog.sources.ops.nginx_log_file 由部署配置固定，不能通过控制台修改",
		)
		return
	}
	if a.syslog.admin == nil {
		setAuditErrorCode(r, auditErrSyslogUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "syslog 控制通道不可用")
		return
	}

	status, err := a.syslog.admin.Apply(r.Context(), cfg)
	if err != nil {
		a.writeSyslogOperationError(w, r, err, auditErrSyslogApplyFailed)
		return
	}
	status.Available = true

	encoded, digest, err := syslogfwd.EncodeConfig(cfg)
	if err != nil {
		setAuditErrorCode(r, auditErrSyslogApplyFailed)
		a.revertSyslog(previous)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码 syslog 配置")
		return
	}
	if _, err := a.store.SaveSyslogConfig(
		r.Context(),
		string(encoded),
		digest,
		a.utcNowNano(),
	); err != nil {
		setAuditErrorCode(r, auditErrSyslogPersistenceFailed)
		a.revertSyslog(previous)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	recordSyslogAuditDetail(r, cfg)
	a.writeJSON(w, http.StatusOK, syslogResponse{
		Config:      cfg,
		Source:      "override",
		HasOverride: true,
		Baseline:    a.syslog.baseline,
		Runtime:     status,
	})
}

func (a *API) resetSyslog(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "syslog.reset", "syslog", "config")
	state, err := a.loadSyslogOverride(r.Context())
	if err != nil {
		setAuditErrorCode(r, auditErrSyslogPersistenceFailed)
		a.logger.Error("load syslog override before reset", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取 syslog 配置")
		return
	}
	previous, _, _ := a.effectiveSyslog(state)
	if a.syslog.admin == nil {
		setAuditErrorCode(r, auditErrSyslogUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "syslog 控制通道不可用")
		return
	}
	status, err := a.syslog.admin.Apply(r.Context(), a.syslog.baseline)
	if err != nil {
		a.writeSyslogOperationError(w, r, err, auditErrSyslogApplyFailed)
		return
	}
	status.Available = true
	if err := a.store.DeleteSyslogConfig(r.Context()); err != nil {
		setAuditErrorCode(r, auditErrSyslogPersistenceFailed)
		a.revertSyslog(previous)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	recordSyslogAuditDetail(r, a.syslog.baseline)
	a.writeJSON(w, http.StatusOK, syslogResponse{
		Config:      a.syslog.baseline,
		Source:      "config",
		HasOverride: false,
		Baseline:    a.syslog.baseline,
		Runtime:     status,
	})
}

func (a *API) revertSyslog(previous config.SyslogConfig) {
	if a.syslog.admin == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := a.syslog.admin.Apply(ctx, previous); err != nil {
		a.logger.Error(
			"revert syslog configuration after persistence failure",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
	}
}

func (a *API) writeSyslogOperationError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
	auditCode string,
) {
	if errors.Is(err, syslogfwd.ErrAdminUnavailable) {
		setAuditErrorCode(r, auditErrSyslogUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "syslog 控制通道不可用")
		return
	}
	var adminErr *syslogfwd.AdminError
	if errors.As(err, &adminErr) {
		setAuditErrorCode(r, auditCode)
		a.writeProblem(
			w,
			r,
			http.StatusUnprocessableEntity,
			"无法应用 syslog 配置："+syslogfwd.SanitizeText(adminErr.Detail, 256),
		)
		return
	}
	setAuditErrorCode(r, auditCode)
	a.logger.Error(
		"syslog operation failed",
		"error", syslogfwd.SanitizeText(err.Error(), 256),
	)
	a.writeProblem(w, r, http.StatusBadGateway, "syslog 操作失败")
}

func (a *API) handleSyslogTest(w http.ResponseWriter, r *http.Request) {
	if a.syslog.admin == nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "syslog 控制通道不可用")
		return
	}
	now := a.now()
	a.syslog.testMu.Lock()
	if !a.syslog.lastTest.IsZero() && now.Sub(a.syslog.lastTest) < syslogTestInterval {
		a.syslog.testMu.Unlock()
		w.Header().Set("Retry-After", "1")
		a.writeProblem(w, r, http.StatusTooManyRequests, "测试发送过于频繁，请稍后再试")
		return
	}
	a.syslog.lastTest = now
	a.syslog.testMu.Unlock()

	testedAt, err := a.syslog.admin.Test(r.Context())
	if err != nil {
		if errors.Is(err, syslogfwd.ErrDisabled) {
			a.writeProblem(w, r, http.StatusBadRequest, "日志外发未启用")
			return
		}
		if errors.Is(err, syslogfwd.ErrAdminUnavailable) {
			a.writeProblem(w, r, http.StatusServiceUnavailable, "syslog 控制通道不可用")
			return
		}
		var adminErr *syslogfwd.AdminError
		if errors.As(err, &adminErr) {
			a.writeProblem(
				w,
				r,
				http.StatusBadGateway,
				"测试发送失败："+syslogfwd.SanitizeText(adminErr.Detail, 256),
			)
			return
		}
		a.writeProblem(w, r, http.StatusBadGateway, "测试发送失败")
		return
	}
	a.writeJSON(w, http.StatusOK, syslogTestResponse{
		OK:       true,
		TestedAt: testedAt.UTC().Format(time.RFC3339Nano),
	})
}

func recordSyslogAuditDetail(r *http.Request, cfg config.SyslogConfig) {
	setAuditDetailField(r, "enabled", cfg.Enabled)
	setAuditDetailField(r, "transport", cfg.Transport)
	setAuditDetailField(r, "sources_events", cfg.Sources.Events)
	setAuditDetailField(r, "sources_audit", cfg.Sources.Audit)
	setAuditDetailField(r, "sources_ops", cfg.Sources.Ops.Enabled)
	setAuditDetailField(r, "ops_min_level", cfg.Sources.Ops.MinLevel)
	setAuditDetailField(r, "tls_configured", cfg.TLS != (config.SyslogTLSConfig{}))
	setAuditDetailField(r, "tls_insecure_skip_verify", cfg.TLS.InsecureSkipVerify)
}

func (a *API) syslogStatus(ctx context.Context) syslogStatusResponse {
	state, err := a.loadSyslogOverride(ctx)
	if err != nil {
		a.logger.Error("load syslog status", "error", err)
		return syslogStatusResponse{
			Status:     "degraded",
			Detail:     "无法读取 syslog 配置",
			Configured: a.syslog.baseline.Address != "",
			Enabled:    a.syslog.baseline.Enabled,
		}
	}
	effective, _, overrideErr := a.effectiveSyslog(state)
	response := syslogStatusResponse{
		Configured:  effective.Address != "" && effective.Transport != "",
		Enabled:     effective.Enabled,
		HasOverride: state.Exists,
	}
	if state.Exists && overrideErr != "" {
		response.Status = "degraded"
		response.Detail = "已保存的 syslog 覆盖配置无效"
		return response
	}
	if !effective.Enabled {
		response.Status = "disabled"
		response.Detail = "日志外发未启用"
		return response
	}
	runtime := a.fetchSyslogRuntime(ctx)
	if !runtime.Available {
		response.Status = "unavailable"
		response.Detail = "logd syslog 控制通道不可用"
		return response
	}
	response.Connected = runtime.Connected
	response.Dropped = runtime.ConfigChangeDropped +
		runtime.Lanes.Events.QueueDropped +
		runtime.Lanes.Audit.QueueDropped +
		runtime.Lanes.Ops.QueueDropped +
		runtime.Lanes.Events.OversizedDropped +
		runtime.Lanes.Audit.OversizedDropped +
		runtime.Lanes.Ops.OversizedDropped
	if !runtime.Enabled {
		response.Status = "degraded"
		response.Detail = "syslog 配置尚未在 logd 生效"
		return response
	}
	if runtime.Connected {
		response.Status = "ok"
		response.Detail = "已连接 syslog 目标"
		return response
	}
	response.Status = "degraded"
	if runtime.LastError != "" {
		response.Detail = syslogfwd.SanitizeText(runtime.LastError, 256)
	} else {
		response.Detail = "syslog 外发已启用但尚未连接目标"
	}
	return response
}
