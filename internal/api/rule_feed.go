package api

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/0waf/0waf/internal/rulefeed"
	"github.com/0waf/0waf/internal/store"
)

const (
	maxRuleFeedRequestBytes = 16 << 10
	ruleFeedAuditResource   = "rule_feed"
)

type ruleFeedPutRequest struct {
	URL   *string `json:"url"`
	Token *string `json:"token"`
}

type ruleFeedRollbackRequest struct {
	HistoryID string `json:"history_id"`
	ID        string `json:"id"`
	Sequence  *int64 `json:"sequence"`
}

// ApplyRuleFeed implements rulefeed.Applier by routing a validated catalog
// snapshot through the same compile/deployer/commit pipeline as other runtime
// changes.
func (a *API) ApplyRuleFeed(ctx context.Context, req rulefeed.ApplyRequest) error {
	if err := req.Catalog.Validate(); err != nil {
		return newApplyError(
			http.StatusConflict,
			"validation_failed",
			"规则目录无效："+err.Error(),
			err,
		)
	}
	a.apply.mu.Lock()
	defer a.apply.mu.Unlock()
	state, err := a.loadActiveState(ctx)
	if err != nil {
		return err
	}
	candidate := state.copy()
	candidate.ruleCatalog = req.Catalog
	return a.applyStateAndCommit(
		ctx,
		applyTrigger{kind: req.TriggerKind},
		candidate,
		func(ctx context.Context, record store.ApplyRecord) error {
			_, err := a.store.CommitRuleFeedApply(
				ctx,
				store.RuleFeedApply{
					PackageJSON:   req.PackageJSON,
					PackageSHA256: req.PackageSHA256,
					UpdatedAt:     record.CreatedAt,
					Metadata:      req.Metadata,
					State:         req.State,
					History:       req.History,
				},
				&record,
			)
			return err
		},
	)
}

func (a *API) ruleFeedUnavailable(w http.ResponseWriter, r *http.Request) {
	a.writeProblem(w, r, http.StatusServiceUnavailable, "规则 feed 服务不可用")
}

func (a *API) handleRuleFeed(w http.ResponseWriter, r *http.Request) {
	if a.ruleFeed == nil {
		a.ruleFeedUnavailable(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		status, err := a.ruleFeed.Status(r.Context())
		if err != nil {
			a.logger.Error("load rule feed status", "error", err)
			a.writeProblem(w, r, http.StatusInternalServerError, "无法加载规则 feed 状态")
			return
		}
		a.writeJSON(w, http.StatusOK, status)
	case http.MethodPut:
		setAuditAction(r, "rule_feed.configure", ruleFeedAuditResource, "feed")
		data, ok := a.readJSONBodyBytes(w, r, maxRuleFeedRequestBytes)
		if !ok {
			return
		}
		var input ruleFeedPutRequest
		if !a.decodeStrictJSON(w, r, data, &input) {
			return
		}
		if input.URL == nil && input.Token == nil {
			setAuditErrorCode(r, auditErrValidationFailed)
			a.writeProblem(w, r, http.StatusBadRequest, "请求必须至少包含 url 或 token")
			return
		}
		status, err := a.ruleFeed.Configure(
			r.Context(),
			rulefeed.ConfigureInput{URL: input.URL, Token: input.Token},
		)
		if err != nil {
			a.writeRuleFeedError(w, r, err)
			return
		}
		setAuditDetailField(r, "url_configured", status.Configured)
		setAuditDetailField(r, "has_token", status.HasToken)
		if input.URL != nil {
			setAuditDetailField(r, "url_updated", true)
		}
		if input.Token != nil {
			setAuditDetailField(r, "token_updated", *input.Token != "")
			setAuditDetailField(r, "token_cleared", *input.Token == "")
		}
		a.writeJSON(w, http.StatusOK, status)
	}
}

func (a *API) handleRuleFeedToken(w http.ResponseWriter, r *http.Request) {
	if a.ruleFeed == nil {
		a.ruleFeedUnavailable(w, r)
		return
	}
	setAuditAction(r, "rule_feed.token_clear", ruleFeedAuditResource, "token")
	status, err := a.ruleFeed.ClearToken(r.Context())
	if err != nil {
		a.writeRuleFeedError(w, r, err)
		return
	}
	setAuditDetailField(r, "has_token", status.HasToken)
	a.writeJSON(w, http.StatusOK, status)
}

func (a *API) handleRuleFeedCheck(w http.ResponseWriter, r *http.Request) {
	if a.ruleFeed == nil {
		a.ruleFeedUnavailable(w, r)
		return
	}
	setAuditAction(r, "rule_feed.check", ruleFeedAuditResource, "check")
	result, err := a.ruleFeed.Check(r.Context())
	if err != nil {
		a.writeRuleFeedError(w, r, err)
		return
	}
	setAuditDetailField(r, "changed", result.Changed)
	setAuditDetailField(r, "sequence", result.Sequence)
	setAuditDetailField(r, "channel", result.Channel)
	setAuditDetailField(r, "rule_count", result.RuleCount)
	setAuditDetailField(r, "ruleset_version", result.RulesetVersion)
	if result.HistoryID != "" {
		setAuditDetailField(r, "history_id", result.HistoryID)
	}
	a.writeJSON(w, http.StatusOK, result)
}

func (a *API) handleRuleFeedRollback(w http.ResponseWriter, r *http.Request) {
	if a.ruleFeed == nil {
		a.ruleFeedUnavailable(w, r)
		return
	}
	setAuditAction(r, "rule_feed.rollback", ruleFeedAuditResource, "rollback")
	data, ok := a.readJSONBodyBytes(w, r, maxRuleFeedRequestBytes)
	if !ok {
		return
	}
	var input ruleFeedRollbackRequest
	if !a.decodeStrictJSON(w, r, data, &input) {
		return
	}
	historyID := strings.TrimSpace(input.HistoryID)
	aliasID := strings.TrimSpace(input.ID)
	if historyID != "" && aliasID != "" && historyID != aliasID {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "history_id 与 id 不一致")
		return
	}
	if historyID == "" {
		historyID = aliasID
	}
	if historyID == "" && input.Sequence == nil {
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, "需要提供 history_id 或 sequence")
		return
	}
	result, err := a.ruleFeed.Rollback(r.Context(), rulefeed.RollbackInput{
		HistoryID: historyID,
		Sequence:  input.Sequence,
	})
	if err != nil {
		a.writeRuleFeedError(w, r, err)
		return
	}
	setAuditResourceID(r, result.Restored.ID)
	setAuditDetailField(r, "restored_history_id", result.Restored.ID)
	setAuditDetailField(r, "restored_sequence", result.Restored.Sequence)
	setAuditDetailField(r, "restored_channel", result.Restored.Channel)
	setAuditDetailField(r, "restored_source", result.Restored.Source)
	setAuditDetailField(r, "restored_ruleset_version", result.Restored.RulesetVersion)
	a.writeJSON(w, http.StatusOK, result)
}

func (a *API) writeRuleFeedError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
) {
	safeDetail := rulefeed.SanitizeErrorDetail(err)
	var applyErr *applyError
	if errors.As(err, &applyErr) {
		a.writeStoreOrApplyError(w, r, err)
		return
	}
	switch {
	case errors.Is(err, rulefeed.ErrUnconfigured):
		setAuditErrorCode(r, auditErrRuleFeedUnconfigured)
		a.writeProblem(w, r, http.StatusBadRequest, safeDetail)
	case errors.Is(err, rulefeed.ErrInvalidInput), errors.Is(err, store.ErrInvalidInput):
		setAuditErrorCode(r, auditErrValidationFailed)
		a.writeProblem(w, r, http.StatusBadRequest, safeDetail)
	case errors.Is(err, rulefeed.ErrPublicKeyUnavailable):
		setAuditErrorCode(r, auditErrRuleFeedKeyUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, safeDetail)
	case errors.Is(err, rulefeed.ErrTokenKeyUnavailable):
		setAuditErrorCode(r, auditErrRuleFeedTokenKeyUnavailable)
		a.writeProblem(w, r, http.StatusServiceUnavailable, safeDetail)
	case errors.Is(err, rulefeed.ErrUpstream):
		setAuditErrorCode(r, auditErrRuleFeedUpstream)
		a.writeProblem(w, r, http.StatusBadGateway, safeDetail)
	case errors.Is(err, rulefeed.ErrReplay):
		setAuditErrorCode(r, auditErrRuleFeedReplay)
		a.writeProblem(w, r, http.StatusUnprocessableEntity, safeDetail)
	case errors.Is(err, rulefeed.ErrDowngrade):
		setAuditErrorCode(r, auditErrRuleFeedDowngrade)
		a.writeProblem(w, r, http.StatusUnprocessableEntity, safeDetail)
	case errors.Is(err, rulefeed.ErrInvalidFeed):
		setAuditErrorCode(r, auditErrRuleFeedInvalid)
		a.writeProblem(w, r, http.StatusUnprocessableEntity, safeDetail)
	case errors.Is(err, rulefeed.ErrHistoryNotFound):
		setAuditErrorCode(r, auditErrRuleFeedHistoryNotFound)
		a.writeProblem(w, r, http.StatusNotFound, safeDetail)
	case errors.Is(err, rulefeed.ErrAlreadyActive):
		setAuditErrorCode(r, auditErrRuleFeedHistoryActive)
		a.writeProblem(w, r, http.StatusConflict, safeDetail)
	case errors.Is(err, rulefeed.ErrHistoryInvalid):
		setAuditErrorCode(r, auditErrRuleFeedHistoryInvalid)
		a.writeProblem(w, r, http.StatusConflict, safeDetail)
	default:
		setAuditErrorCode(r, auditErrRuleFeedApplyFailed)
		a.logger.Error("rule feed operation failed", "error", safeDetail, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, "规则 feed 操作失败")
	}
}
