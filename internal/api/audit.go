package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/store"
)

const (
	auditTimestampLayout = "2006-01-02T15:04:05.000000000Z07:00"

	auditExportFormatCSV     = "csv"
	auditExportFormatJSONL   = "jsonl"
	defaultAuditExportFormat = auditExportFormatJSONL
)

// Audit error codes. Values are part of the stored audit record and the web
// console's label mapping, so they are kept stable and referenced by name.
const (
	auditErrInvalidRequest                    = "invalid_request"
	auditErrUnauthenticated                   = "unauthenticated"
	auditErrForbidden                         = "forbidden"
	auditErrNotFound                          = "not_found"
	auditErrMethodNotAllowed                  = "method_not_allowed"
	auditErrConflict                          = "conflict"
	auditErrPreconditionFailed                = "precondition_failed"
	auditErrRequestTooLarge                   = "request_too_large"
	auditErrUnsupportedMediaType              = "unsupported_media_type"
	auditErrRateLimited                       = "rate_limited"
	auditErrValidationFailed                  = "validation_failed"
	auditErrStorageFailed                     = "storage_failed"
	auditErrInternalError                     = "internal_error"
	auditErrServerError                       = "server_error"
	auditErrUnauthorized                      = "unauthorized"
	auditErrRequestFailed                     = "request_failed"
	auditErrInvalidPolicy                     = "invalid_policy"
	auditErrMaterializationUnsafe             = "materialization_unsafe"
	auditErrMaterializationConflict           = "materialization_conflict"
	auditErrMaterializationFailed             = "materialization_failed"
	auditErrCertificateMaterializationUnavail = "certificate_materialization_unavailable"
	auditErrCertificateKeyUnavailable         = "certificate_key_unavailable"
	auditErrStoredCertificateInvalid          = "stored_certificate_invalid"
	auditErrStoredCertificateMismatch         = "stored_certificate_mismatch"
	auditErrEncryptionFailed                  = "encryption_failed"
	auditErrDecryptionFailed                  = "decryption_failed"
	auditErrKeyMismatch                       = "key_mismatch"
	auditErrRuleFeedUnconfigured              = "rule_feed_unconfigured"
	auditErrRuleFeedKeyUnavailable            = "rule_feed_public_key_unavailable"
	auditErrRuleFeedUpstream                  = "rule_feed_upstream"
	auditErrRuleFeedInvalid                   = "rule_feed_invalid"
	auditErrRuleFeedReplay                    = "rule_feed_replay"
	auditErrRuleFeedDowngrade                 = "rule_feed_downgrade"
	auditErrRuleFeedTokenKeyUnavailable       = "rule_feed_token_key_unavailable"
	auditErrRuleFeedHistoryNotFound           = "rule_feed_history_not_found"
	auditErrRuleFeedHistoryActive             = "rule_feed_history_active"
	auditErrRuleFeedHistoryInvalid            = "rule_feed_history_invalid"
	auditErrRuleFeedApplyFailed               = "rule_feed_apply_failed"
	auditErrSyslogUnavailable                 = "syslog_unavailable"
	auditErrSyslogApplyFailed                 = "syslog_apply_failed"
	auditErrSyslogPersistenceFailed           = "syslog_persistence_failed"
	auditErrEventRetentionUnavailable         = "event_retention_unavailable"
	auditErrEventRetentionApplyFailed         = "event_retention_apply_failed"
	auditErrEventRetentionPersistenceFailed   = "event_retention_persistence_failed"
)

type auditCSVColumn struct {
	header string
	cell   func(store.AuditEntry) string
}

var auditCSVColumns = []auditCSVColumn{
	{"id", func(entry store.AuditEntry) string { return strconv.FormatInt(entry.ID, 10) }},
	{"ts", func(entry store.AuditEntry) string { return csvSafeCell(entry.TS) }},
	{"actor", func(entry store.AuditEntry) string { return csvSafeCell(entry.Actor) }},
	{"action", func(entry store.AuditEntry) string { return csvSafeCell(entry.Action) }},
	{"resource_type", func(entry store.AuditEntry) string { return csvSafeCell(entry.ResourceType) }},
	{"resource_id", func(entry store.AuditEntry) string { return csvSafeCell(entry.ResourceID) }},
	{"request_id", func(entry store.AuditEntry) string { return csvSafeCell(entry.RequestID) }},
	{"client_ip", func(entry store.AuditEntry) string { return csvSafeCell(entry.ClientIP) }},
	{"user_agent", func(entry store.AuditEntry) string { return csvSafeCell(entry.UserAgent) }},
	{"result", func(entry store.AuditEntry) string { return csvSafeCell(entry.Result) }},
	{"error_code", func(entry store.AuditEntry) string { return csvSafeCell(entry.ErrorCode) }},
	{"before_hash", func(entry store.AuditEntry) string { return csvSafeCell(entry.BeforeHash) }},
	{"after_hash", func(entry store.AuditEntry) string { return csvSafeCell(entry.AfterHash) }},
	{"detail", func(entry store.AuditEntry) string { return csvSafeCell(string(entry.Detail)) }},
}

var auditCSVHeader = func() []string {
	header := make([]string, len(auditCSVColumns))
	for i, column := range auditCSVColumns {
		header[i] = column.header
	}
	return header
}()

type auditExportQuery struct {
	Format string
	Query  store.AuditQuery
}

type auditState struct {
	actor        string
	action       string
	resourceType string
	resourceID   string
	beforeHash   string
	afterHash    string
	errorCode    string
	detail       map[string]any
	panicked     bool
}

type auditStateKey struct{}

func auditStateFrom(r *http.Request) *auditState {
	state, _ := r.Context().Value(auditStateKey{}).(*auditState)
	return state
}

func setAuditAction(r *http.Request, action, resourceType, resourceID string) {
	state := auditStateFrom(r)
	if state == nil {
		return
	}
	state.action = action
	state.resourceType = resourceType
	state.resourceID = resourceID
}

func setAuditResourceID(r *http.Request, resourceID string) {
	state := auditStateFrom(r)
	if state == nil {
		return
	}
	state.resourceID = resourceID
}

func setAuditHashes(r *http.Request, beforeHash, afterHash string) {
	state := auditStateFrom(r)
	if state == nil {
		return
	}
	state.beforeHash = beforeHash
	state.afterHash = afterHash
}

func setAuditErrorCode(r *http.Request, errorCode string) {
	state := auditStateFrom(r)
	if state == nil {
		return
	}
	state.errorCode = errorCode
}

func setAuditDetailField(r *http.Request, key string, value any) {
	state := auditStateFrom(r)
	if state == nil {
		return
	}
	if state.detail == nil {
		state.detail = make(map[string]any)
	}
	state.detail[key] = value
}

func (a *API) auditNow() string {
	return a.now().UTC().Format(auditTimestampLayout)
}

func (a *API) auditActor(r *http.Request) string {
	if session, ok := authContextFrom(r); ok {
		return session.Session.Actor
	}
	if a.auth.enabled {
		return anonymousActor
	}
	return localActor
}

func (a *API) recordAudit(r *http.Request, entry store.AuditEntry) {
	meta := requestMetaFrom(r.Context())
	if entry.TS == "" {
		entry.TS = a.auditNow()
	}
	if entry.RequestID == "" {
		entry.RequestID = meta.RequestID
	}
	if entry.ClientIP == "" {
		entry.ClientIP = meta.ClientIP
	}
	if entry.UserAgent == "" {
		entry.UserAgent = r.UserAgent()
	}
	if len(entry.Detail) == 0 {
		entry.Detail = json.RawMessage(`{}`)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	if _, err := a.store.RecordAudit(ctx, entry); err != nil {
		a.logger.Error(
			"record audit log",
			"error",
			err,
			"action",
			entry.Action,
			"request_id",
			entry.RequestID,
		)
	}
}

func (a *API) recordAuthAudit(
	r *http.Request,
	actor string,
	action string,
	resourceType string,
	result string,
	errorCode string,
	detail map[string]any,
) {
	entry := store.AuditEntry{
		TS:           a.auditNow(),
		Actor:        actor,
		Action:       action,
		ResourceType: resourceType,
		Result:       result,
		ErrorCode:    errorCode,
		Detail:       json.RawMessage(`{}`),
	}
	if detail != nil {
		if raw, err := json.Marshal(detail); err == nil {
			entry.Detail = raw
		}
	}
	a.recordAudit(r, entry)
}

// recordRateLimitedAuthAudit coalesces unauthenticated failures and no-session
// logout requests. Successful logins, authenticated logouts, and all
// authenticated management operations continue to use recordAuthAudit/finishAudit
// without loss.
func (a *API) recordRateLimitedAuthAudit(
	r *http.Request,
	actor string,
	action string,
	resourceType string,
	result string,
	errorCode string,
	detail map[string]any,
) {
	meta := requestMetaFrom(r.Context())
	category := action
	if errorCode != "" {
		category += ":" + errorCode
	}
	allowed, suppressed := a.auditNoise.allow(category, meta.ClientIP, a.now())
	if !allowed {
		return
	}
	if suppressed > 0 {
		copied := make(map[string]any, len(detail)+1)
		for key, value := range detail {
			copied[key] = value
		}
		copied["suppressed_since_last"] = suppressed
		detail = copied
	}
	a.recordAuthAudit(r, actor, action, resourceType, result, errorCode, detail)
}

func (a *API) finishAudit(r *http.Request, status int, state *auditState) {
	if state == nil {
		return
	}
	entry := store.AuditEntry{
		TS:           a.auditNow(),
		Actor:        state.actor,
		Action:       state.action,
		ResourceType: state.resourceType,
		ResourceID:   state.resourceID,
		BeforeHash:   state.beforeHash,
		AfterHash:    state.afterHash,
		ErrorCode:    state.errorCode,
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{}`),
	}
	if entry.Actor == "" {
		entry.Actor = a.auditActor(r)
	}
	if entry.Action == "" {
		entry.Action = "http." + strings.ToLower(r.Method)
		entry.ResourceType = "api"
		if entry.ResourceID == "" {
			entry.ResourceID = r.URL.Path
		}
	}
	if state.detail != nil {
		if raw, err := json.Marshal(state.detail); err == nil {
			entry.Detail = raw
		}
	}
	if status >= 400 || state.panicked {
		entry.Result = store.AuditResultFailure
		if state.panicked {
			entry.ErrorCode = "internal_error"
		} else if entry.ErrorCode == "" {
			entry.ErrorCode = auditErrorCodeForStatus(status)
		}
	} else {
		entry.ErrorCode = ""
	}
	a.recordAudit(r, entry)
}

func auditErrorCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return auditErrInvalidRequest
	case http.StatusUnauthorized:
		return auditErrUnauthenticated
	case http.StatusForbidden:
		return auditErrForbidden
	case http.StatusNotFound:
		return auditErrNotFound
	case http.StatusMethodNotAllowed:
		return auditErrMethodNotAllowed
	case http.StatusConflict:
		return auditErrConflict
	case http.StatusPreconditionFailed:
		return auditErrPreconditionFailed
	case http.StatusRequestEntityTooLarge:
		return auditErrRequestTooLarge
	case http.StatusUnsupportedMediaType:
		return auditErrUnsupportedMediaType
	case http.StatusTooManyRequests:
		return auditErrRateLimited
	case http.StatusInternalServerError:
		return auditErrInternalError
	case http.StatusServiceUnavailable:
		return statusUnavailable
	default:
		if status >= 500 {
			return auditErrServerError
		}
		return auditErrRequestFailed
	}
}

type auditStatusResponse struct {
	Available bool   `json:"available"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
}

func (a *API) auditStatus(ctx context.Context) auditStatusResponse {
	if err := a.store.AuditAvailable(ctx); err != nil {
		a.logger.Error("audit log availability check", "error", err)
		return auditStatusResponse{
			Available: false,
			Status:    statusUnavailable,
			Detail:    "append-only audit logging is unavailable",
		}
	}
	return auditStatusResponse{
		Available: true,
		Status:    statusOK,
		Detail:    "append-only audit logging is available",
	}
}

func (a *API) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	query, err := parseAuditQuery(r)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	query, err = store.NormalizeAuditQuery(query)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "审计查询参数无效："+err.Error())
		return
	}
	page, err := a.store.QueryAuditLogsNormalized(r.Context(), query)
	if err != nil {
		if errors.Is(err, store.ErrInvalidAuditQuery) {
			a.writeProblem(w, r, http.StatusBadRequest, "审计查询参数无效："+err.Error())
			return
		}
		a.logger.Error("query audit logs", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法查询审计日志")
		return
	}
	a.writeJSON(w, http.StatusOK, page)
}

// handleAuditExport streams a bounded audit export as CSV or JSONL. The
// format query parameter defaults to jsonl when omitted; only csv and jsonl
// are accepted. Each successful export appends an audit.export entry after the
// query completes, containing only request/filter metadata and the returned
// count, never exported row contents.
func (a *API) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	exportQuery, err := parseAuditExportQuery(r)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	exportQuery.Query, err = store.NormalizeAuditExportQuery(exportQuery.Query)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "审计导出查询参数无效："+err.Error())
		return
	}

	page, err := a.store.QueryAuditLogsExportNormalized(r.Context(), exportQuery.Query)
	if err != nil {
		if errors.Is(err, store.ErrInvalidAuditQuery) {
			a.writeProblem(w, r, http.StatusBadRequest, "审计查询参数无效："+err.Error())
			return
		}
		if auditErr := a.store.AuditAvailable(r.Context()); auditErr != nil {
			a.logger.Error("export audit logs: audit store unavailable", "error", err)
			a.writeProblem(w, r, http.StatusServiceUnavailable, "审计日志存储不可用")
			return
		}
		a.logger.Error("export audit logs", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法导出审计日志")
		return
	}

	var (
		payload     []byte
		contentType string
		extension   string
	)
	switch exportQuery.Format {
	case auditExportFormatCSV:
		payload, err = encodeAuditCSV(page.AuditLogs)
		contentType = "text/csv; charset=utf-8"
		extension = "csv"
	case auditExportFormatJSONL:
		payload, err = encodeAuditJSONL(page.AuditLogs)
		contentType = "application/x-ndjson"
		extension = "jsonl"
	default:
		// parseAuditExportQuery guarantees one of the supported formats.
		a.writeProblem(w, r, http.StatusBadRequest, "format 必须为 csv 或 jsonl")
		return
	}
	if err != nil {
		a.logger.Error("encode audit export", "error", err, "format", exportQuery.Format)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码审计导出内容")
		return
	}

	a.recordAuditLogExport(r, exportQuery, page)

	w.Header().Set("Content-Type", contentType)
	w.Header().Set(
		"Content-Disposition",
		`attachment; filename="audit-logs.`+extension+`"`,
	)
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		a.logger.Error("write audit export", "error", err, "format", exportQuery.Format)
	}
}

type auditExportDetail struct {
	Format       string `json:"format"`
	Returned     int    `json:"returned"`
	HasMore      bool   `json:"has_more"`
	Action       string `json:"action,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
	Actor        string `json:"actor,omitempty"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	Cursor       string `json:"cursor,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

func optionalAuditTime(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano)
}

func (a *API) writeExportAudit(
	r *http.Request,
	action, resourceType, resourceID, logMessage string,
	detail any,
) {
	encoded, err := json.Marshal(detail)
	if err != nil {
		a.logger.Error(logMessage, "error", err)
		encoded = []byte(`{}`)
	}
	a.recordAudit(r, store.AuditEntry{
		Actor:        a.auditActor(r),
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(encoded),
	})
}

func (a *API) recordAuditLogExport(
	r *http.Request,
	exportQuery auditExportQuery,
	page store.AuditPage,
) {
	query := exportQuery.Query
	detail := auditExportDetail{
		Format:       exportQuery.Format,
		Returned:     len(page.AuditLogs),
		HasMore:      page.HasMore,
		Action:       query.Action,
		ResourceType: query.ResourceType,
		Actor:        query.Actor,
		From:         optionalAuditTime(query.From),
		To:           optionalAuditTime(query.To),
		Cursor:       query.Cursor,
		Limit:        query.Limit,
	}
	a.writeExportAudit(
		r,
		"audit.export",
		"audit",
		"",
		"encode audit export detail",
		detail,
	)
}

func encodeAuditCSV(entries []store.AuditEntry) ([]byte, error) {
	rows := make([][]string, 0, len(entries))
	for _, entry := range entries {
		entry = translateAuditEntryForExport(entry)
		row := make([]string, len(auditCSVColumns))
		for i, column := range auditCSVColumns {
			row[i] = column.cell(entry)
		}
		rows = append(rows, row)
	}
	return encodeCSV(auditCSVHeader, rows)
}

func encodeAuditJSONL(entries []store.AuditEntry) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	for _, entry := range entries {
		entry = translateAuditEntryForExport(entry)
		if err := encoder.Encode(entry); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func parseAuditQuery(r *http.Request) (store.AuditQuery, error) {
	values, err := parseQueryValues(r.URL.RawQuery, auditListQueryParams, true)
	if err != nil {
		return store.AuditQuery{}, err
	}
	return decodeAuditQueryValues(values, store.MaxAuditQueryLimit)
}

func parseAuditExportQuery(r *http.Request) (auditExportQuery, error) {
	values, err := parseQueryValues(r.URL.RawQuery, auditExportQueryParams, true)
	if err != nil {
		return auditExportQuery{}, err
	}

	format := defaultAuditExportFormat
	if value, ok := values["format"]; ok {
		format = value[0]
		if format != auditExportFormatCSV && format != auditExportFormatJSONL {
			return auditExportQuery{}, errors.New("format 必须为 csv 或 jsonl")
		}
	}

	query, err := decodeAuditQueryValues(values, store.MaxAuditExportLimit)
	if err != nil {
		return auditExportQuery{}, err
	}
	if _, ok := values["limit"]; !ok {
		query.Limit = store.DefaultAuditExportLimit
	}
	return auditExportQuery{Format: format, Query: query}, nil
}

var auditListQueryParams = map[string]bool{
	"action":        true,
	"resource_type": true,
	"actor":         true,
	"from":          true,
	"to":            true,
	"cursor":        true,
	"limit":         true,
}

var auditExportQueryParams = extendQueryParams(auditListQueryParams, "format")

func decodeAuditQueryValues(
	values url.Values,
	maxLimit int,
) (store.AuditQuery, error) {
	query := store.AuditQuery{}
	if value, ok := values["action"]; ok {
		query.Action = value[0]
	}
	if value, ok := values["resource_type"]; ok {
		query.ResourceType = value[0]
	}
	if value, ok := values["actor"]; ok {
		query.Actor = value[0]
	}
	from, to, err := parseQueryTimeRange(values)
	if err != nil {
		return store.AuditQuery{}, err
	}
	query.From, query.To = from, to
	if value, ok := values["cursor"]; ok {
		query.Cursor = value[0]
	}
	if value, ok := values["limit"]; ok {
		limit, err := parseQueryLimit(value[0], maxLimit)
		if err != nil {
			return store.AuditQuery{}, err
		}
		query.Limit = limit
	}
	return query, nil
}
