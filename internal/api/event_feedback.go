package api

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	feedbackclient "github.com/0waf/0waf/internal/feedback"
	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	maxFeedbackControlRequestBytes = 4 << 10
	maxFeedbackEmailBytes          = 254
)

var (
	feedbackPreviewDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	feedbackIdempotencyPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
)

type feedbackPreviewRequest struct {
	Email string `json:"email,omitempty"`
}

type feedbackPreviewResponse struct {
	Payload     feedbackclient.Payload `json:"payload"`
	Digest      string                 `json:"preview_digest"`
	Destination string                 `json:"destination"`
	HostRemoved bool                   `json:"host_removed"`
}

type feedbackSubmitRequest struct {
	Email          string `json:"email,omitempty"`
	PreviewDigest  string `json:"preview_digest"`
	IdempotencyKey string `json:"idempotency_key"`
	Confirmed      bool   `json:"confirmed"`
}

func (a *API) handleEventFeedbackPreview(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "feedback.preview", "event", r.PathValue("event_id"))
	event, ok := a.feedbackEvent(w, r)
	if !ok {
		return
	}
	if a.feedback == nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "误报反馈服务不可用")
		return
	}
	var input feedbackPreviewRequest
	if !a.decodeOptionalFeedbackInput(w, r, &input) {
		return
	}
	email, err := normalizeFeedbackEmail(input.Email)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "联系邮箱格式无效")
		return
	}
	payload := feedbackclient.Build(event, email)
	_, digest, err := feedbackclient.CanonicalPayload(payload)
	if err != nil {
		a.logger.Error("build feedback preview", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成反馈预览")
		return
	}
	setAuditDetailField(r, "host_removed", true)
	a.writeJSON(w, http.StatusOK, feedbackPreviewResponse{
		Payload:     payload,
		Digest:      digest,
		Destination: a.feedback.Destination(),
		HostRemoved: true,
	})
}

func (a *API) handleEventFeedbackSubmit(w http.ResponseWriter, r *http.Request) {
	setAuditAction(r, "feedback.submit", "event", r.PathValue("event_id"))
	event, ok := a.feedbackEvent(w, r)
	if !ok {
		return
	}
	if a.feedback == nil {
		a.writeProblem(w, r, http.StatusServiceUnavailable, "误报反馈服务不可用")
		return
	}
	var input feedbackSubmitRequest
	if !a.decodeOptionalFeedbackInput(w, r, &input) {
		return
	}
	if !input.Confirmed {
		a.writeProblem(w, r, http.StatusBadRequest, "提交前必须确认预览内容")
		return
	}
	if !feedbackPreviewDigestPattern.MatchString(input.PreviewDigest) {
		a.writeProblem(w, r, http.StatusBadRequest, "反馈预览摘要无效，请重新预览")
		return
	}
	if !feedbackIdempotencyPattern.MatchString(input.IdempotencyKey) {
		a.writeProblem(w, r, http.StatusBadRequest, "反馈幂等标识无效")
		return
	}
	email, err := normalizeFeedbackEmail(input.Email)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "联系邮箱格式无效")
		return
	}
	payload := feedbackclient.Build(event, email)
	_, digest, err := feedbackclient.CanonicalPayload(payload)
	if err != nil {
		a.logger.Error("build feedback submission", "error", err)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法生成反馈内容")
		return
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(input.PreviewDigest)) != 1 {
		setAuditErrorCode(r, auditErrConflict)
		a.writeProblem(w, r, http.StatusConflict, "反馈内容与已确认预览不一致，请重新预览")
		return
	}
	receipt, err := a.feedback.Submit(r.Context(), payload, input.IdempotencyKey)
	if err != nil {
		a.writeFeedbackUpstreamError(w, r, err)
		return
	}
	setAuditAction(r, "feedback.submit", "feedback", receipt.ID)
	setAuditDetailField(r, "event_id", event.EventID)
	a.writeJSON(w, http.StatusCreated, receipt)
}

func (a *API) feedbackEvent(
	w http.ResponseWriter,
	r *http.Request,
) (logd.Event, bool) {
	siteID := r.PathValue("site_id")
	eventID := r.PathValue("event_id")
	if err := logd.ValidateEventQuery(logd.EventQuery{EventID: eventID}); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件 ID 无效："+err.Error())
		return logd.Event{}, false
	}
	event, err := a.getEvent(r.Context(), eventID)
	if err != nil {
		a.writeEventError(w, r, err)
		return logd.Event{}, false
	}
	if event.SiteID != siteID {
		a.writeProblem(w, r, http.StatusNotFound, "事件不存在")
		return logd.Event{}, false
	}
	if !feedbackclient.Eligible(event) {
		a.writeProblem(w, r, http.StatusConflict, "该事件没有可用于误报反馈的规则信息")
		return logd.Event{}, false
	}
	return event, true
}

func (a *API) decodeOptionalFeedbackInput(
	w http.ResponseWriter,
	r *http.Request,
	target any,
) bool {
	data, ok := a.readJSONBodyBytes(w, r, maxFeedbackControlRequestBytes)
	if !ok {
		return false
	}
	if len(data) == 0 {
		data = []byte("{}")
	}
	if err := jsonstrict.Decode(data, target); err != nil {
		a.writeJSONDecodeProblem(w, r, err)
		return false
	}
	return true
}

func normalizeFeedbackEmail(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if len(value) > maxFeedbackEmailBytes || strings.ContainsAny(value, "\r\n<>") {
		return "", errors.New("invalid email")
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return "", errors.New("invalid email")
	}
	return address.Address, nil
}

func (a *API) writeFeedbackUpstreamError(
	w http.ResponseWriter,
	r *http.Request,
	err error,
) {
	var upstream *feedbackclient.UpstreamError
	if errors.As(err, &upstream) {
		switch upstream.Status {
		case http.StatusTooManyRequests:
			retryAfter := upstream.RetryAfter
			if retryAfter <= 0 {
				retryAfter = time.Minute
			}
			setRetryAfter(w.Header(), retryAfter)
			setAuditErrorCode(r, auditErrRateLimited)
			a.writeProblem(w, r, http.StatusTooManyRequests, "误报反馈提交过于频繁，请稍后重试")
			return
		case http.StatusServiceUnavailable:
			setAuditErrorCode(r, "upstream_unavailable")
			a.writeProblem(w, r, http.StatusServiceUnavailable, "误报反馈服务暂时不可用，请稍后重试")
			return
		case http.StatusConflict:
			setAuditErrorCode(r, auditErrConflict)
			a.writeProblem(w, r, http.StatusConflict, "该反馈标识已用于不同内容")
			return
		case http.StatusRequestEntityTooLarge:
			setAuditErrorCode(r, auditErrInvalidRequest)
			a.writeProblem(w, r, http.StatusRequestEntityTooLarge, "反馈内容超过大小限制")
			return
		default:
			setAuditErrorCode(r, "upstream_error")
			a.writeProblem(w, r, http.StatusBadGateway, "误报反馈服务返回异常")
			return
		}
	}
	a.logger.Warn("submit feedback upstream failed", "error", err)
	setAuditErrorCode(r, "upstream_error")
	a.writeProblem(w, r, http.StatusBadGateway, "无法连接误报反馈服务")
}
