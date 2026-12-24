package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

const (
	maxEventRetentionRequestBytes = 4 << 10
	eventRetentionStatusTimeout   = 2 * time.Second
)

type eventRetentionResponse struct {
	Config        config.EventRetentionConfig   `json:"config"`
	Source        string                        `json:"source"`
	HasOverride   bool                          `json:"has_override"`
	OverrideError string                        `json:"override_error,omitempty"`
	UpdatedAt     string                        `json:"updated_at,omitempty"`
	Baseline      config.EventRetentionConfig   `json:"baseline"`
	Runtime       eventRetentionRuntimeResponse `json:"runtime"`
}

type eventRetentionRuntimeResponse struct {
	Available            bool   `json:"available"`
	RetentionDays        int    `json:"retention_days"`
	ArchiveRetentionDays int    `json:"archive_retention_days"`
	LastError            string `json:"last_error,omitempty"`
}

type eventRetentionRequest struct {
	RetentionDays        *int `json:"retention_days"`
	ArchiveRetentionDays *int `json:"archive_retention_days"`
}

type eventRetentionOverrideState struct {
	Config    *config.EventRetentionConfig
	Exists    bool
	UpdatedAt string
	Invalid   error
}

func (a *API) loadEventRetentionOverride(
	ctx context.Context,
) (eventRetentionOverrideState, error) {
	record, err := a.store.GetEventRetentionConfig(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return eventRetentionOverrideState{}, nil
	}
	if err != nil {
		return eventRetentionOverrideState{}, err
	}
	state := eventRetentionOverrideState{
		Exists:    true,
		UpdatedAt: record.UpdatedAt,
	}
	cfg := config.EventRetentionConfig{
		RetentionDays:        record.RetentionDays,
		ArchiveRetentionDays: record.ArchiveRetentionDays,
	}
	if err := cfg.Validate(); err != nil {
		state.Invalid = err
		return state, nil
	}
	state.Config = &cfg
	return state, nil
}

func (a *API) effectiveEventRetention(
	state eventRetentionOverrideState,
) (config.EventRetentionConfig, string, string) {
	if state.Exists && state.Invalid == nil && state.Config != nil {
		return *state.Config, "override", ""
	}
	if state.Exists && state.Invalid != nil {
		return a.eventRetention.baseline, "override_invalid",
			syslogfwd.SanitizeText(state.Invalid.Error(), 256)
	}
	return a.eventRetention.baseline, "config", ""
}

func (a *API) fetchEventRetentionRuntime(
	ctx context.Context,
) eventRetentionRuntimeResponse {
	runtime := eventRetentionRuntimeResponse{Available: false}
	if a.eventRetention.admin == nil {
		runtime.LastError = "logd retention control socket is unavailable"
		return runtime
	}
	statusCtx, cancel := context.WithTimeout(ctx, eventRetentionStatusTimeout)
	defer cancel()
	cfg, err := a.eventRetention.admin.RetentionStatus(statusCtx)
	if err != nil {
		runtime.LastError = syslogfwd.SanitizeText(err.Error(), 256)
		return runtime
	}
	runtime.Available = true
	runtime.RetentionDays = cfg.RetentionDays
	runtime.ArchiveRetentionDays = cfg.ArchiveRetentionDays
	return runtime
}

func (a *API) handleEventRetention(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getEventRetention(w, r)
	case http.MethodPut:
		a.updateEventRetention(w, r)
	case http.MethodDelete:
		a.resetEventRetention(w, r)
	}
}

func (a *API) getEventRetention(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		a.writeProblem(w, r, http.StatusBadRequest, "保留设置接口不接受查询参数")
		return
	}
	state, err := a.loadEventRetentionOverride(r.Context())
	if err != nil {
		a.logger.Error("load event retention override", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法加载攻击日志保留设置")
		return
	}
	effective, source, overrideErr := a.effectiveEventRetention(state)
	a.writeJSON(w, http.StatusOK, eventRetentionResponse{
		Config:        effective,
		Source:        source,
		HasOverride:   state.Exists,
		OverrideError: overrideErr,
		UpdatedAt:     state.UpdatedAt,
		Baseline:      a.eventRetention.baseline,
		Runtime:       a.fetchEventRetentionRuntime(r.Context()),
	})
}

func (a *API) updateEventRetention(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "event_retention.configure", "event_retention", "config")
	state, err := a.loadEventRetentionOverride(r.Context())
	if err != nil {
		setAuditErrorCode(r, auditErrEventRetentionPersistenceFailed)
		a.logger.Error("load event retention override before update", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取攻击日志保留设置")
		return
	}
	previous, _, _ := a.effectiveEventRetention(state)

	var request eventRetentionRequest
	if !a.decodeJSONBody(w, r, maxEventRetentionRequestBytes, &request) {
		setAuditErrorCode(r, auditErrValidationFailed)
		return
	}
	if request.RetentionDays == nil || request.ArchiveRetentionDays == nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(
			w,
			r,
			http.StatusBadRequest,
			"攻击日志保留设置无效：retention_days 和 archive_retention_days 都必须提供",
		)
		return
	}
	cfg := config.EventRetentionConfig{
		RetentionDays:        *request.RetentionDays,
		ArchiveRetentionDays: *request.ArchiveRetentionDays,
	}
	if err := cfg.Validate(); err != nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "攻击日志保留设置无效："+err.Error())
		return
	}
	if a.eventRetention.admin == nil {
		setAuditErrorCode(r, auditErrEventRetentionUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "攻击日志保留控制通道不可用")
		return
	}
	applied, err := a.eventRetention.admin.ApplyRetention(r.Context(), cfg)
	if err != nil {
		a.writeEventRetentionOperationError(
			w,
			r,
			err,
			auditErrEventRetentionApplyFailed,
		)
		return
	}
	record, err := a.store.SaveEventRetentionConfig(
		r.Context(),
		cfg.RetentionDays,
		cfg.ArchiveRetentionDays,
		a.utcNowNano(),
	)
	if err != nil {
		setAuditErrorCode(r, auditErrEventRetentionPersistenceFailed)
		a.revertEventRetention(previous)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	recordEventRetentionAuditDetail(r, cfg)
	a.writeJSON(w, http.StatusOK, eventRetentionResponse{
		Config:      cfg,
		Source:      "override",
		HasOverride: true,
		UpdatedAt:   record.UpdatedAt,
		Baseline:    a.eventRetention.baseline,
		Runtime: eventRetentionRuntimeResponse{
			Available:            true,
			RetentionDays:        applied.RetentionDays,
			ArchiveRetentionDays: applied.ArchiveRetentionDays,
		},
	})
}

func (a *API) resetEventRetention(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "event_retention.reset", "event_retention", "config")
	state, err := a.loadEventRetentionOverride(r.Context())
	if err != nil {
		setAuditErrorCode(r, auditErrEventRetentionPersistenceFailed)
		a.logger.Error("load event retention override before reset", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法读取攻击日志保留设置")
		return
	}
	previous, _, _ := a.effectiveEventRetention(state)
	if a.eventRetention.admin == nil {
		setAuditErrorCode(r, auditErrEventRetentionUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "攻击日志保留控制通道不可用")
		return
	}
	applied, err := a.eventRetention.admin.ApplyRetention(
		r.Context(),
		a.eventRetention.baseline,
	)
	if err != nil {
		a.writeEventRetentionOperationError(
			w,
			r,
			err,
			auditErrEventRetentionApplyFailed,
		)
		return
	}
	if err := a.store.DeleteEventRetentionConfig(r.Context()); err != nil {
		setAuditErrorCode(r, auditErrEventRetentionPersistenceFailed)
		a.revertEventRetention(previous)
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	recordEventRetentionAuditDetail(r, a.eventRetention.baseline)
	a.writeJSON(w, http.StatusOK, eventRetentionResponse{
		Config:      a.eventRetention.baseline,
		Source:      "config",
		HasOverride: false,
		Baseline:    a.eventRetention.baseline,
		Runtime: eventRetentionRuntimeResponse{
			Available:            true,
			RetentionDays:        applied.RetentionDays,
			ArchiveRetentionDays: applied.ArchiveRetentionDays,
		},
	})
}

func (a *API) revertEventRetention(previous config.EventRetentionConfig) {
	if a.eventRetention.admin == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := a.eventRetention.admin.ApplyRetention(ctx, previous); err != nil {
		a.logger.Error(
			"revert event retention configuration after persistence failure",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
	}
}

func (a *API) writeEventRetentionOperationError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
	auditCode string,
) {
	if errors.Is(err, syslogfwd.ErrAdminUnavailable) {
		setAuditErrorCode(r, auditErrEventRetentionUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, "攻击日志保留控制通道不可用")
		return
	}
	var adminErr *syslogfwd.AdminError
	if errors.As(err, &adminErr) {
		setAuditErrorCode(r, auditCode)
		a.writeProblem(
			w,
			r,
			http.StatusUnprocessableEntity,
			"无法应用攻击日志保留设置："+syslogfwd.SanitizeText(adminErr.Detail, 256),
		)
		return
	}
	setAuditErrorCode(r, auditCode)
	a.logger.Error(
		"event retention operation failed",
		"error", syslogfwd.SanitizeText(err.Error(), 256),
	)
	a.writeProblem(w, r, http.StatusBadGateway, "攻击日志保留设置操作失败")
}

func recordEventRetentionAuditDetail(
	r *http.Request,
	cfg config.EventRetentionConfig,
) {
	setAuditDetailField(r, "retention_days", cfg.RetentionDays)
	setAuditDetailField(r, "archive_retention_days", cfg.ArchiveRetentionDays)
}
