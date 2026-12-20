package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/0waf/0waf/internal/logd"
)

func (a *API) handleEvents(w http.ResponseWriter, r *http.Request) {
	a.handleEventList(w, r, "")
}

func (a *API) handleSiteEvents(w http.ResponseWriter, r *http.Request) {
	a.handleEventList(w, r, r.PathValue("site_id"))
}

func (a *API) handleEventList(w http.ResponseWriter, r *http.Request, siteID string) {
	query, err := parseEventQuery(r, siteID)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	a.serveEventQuery(w, r, query)
}

func (a *API) handleEvent(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		a.writeProblem(w, r, http.StatusBadRequest, "事件详情接口不接受查询参数")
		return
	}
	eventID := r.PathValue("id")
	if err := logd.ValidateEventQuery(logd.EventQuery{EventID: eventID}); err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件 ID 无效："+err.Error())
		return
	}

	event, err := a.getEvent(r.Context(), eventID)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, event)
}

func (a *API) serveEventQuery(w http.ResponseWriter, r *http.Request, query logd.EventQuery) {
	normalized, err := logd.NormalizeEventQuery(query)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件查询参数无效："+err.Error())
		return
	}

	page, err := a.queryEvents(r.Context(), normalized)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}
	a.writeJSON(w, http.StatusOK, page)
}

func (a *API) writeEventUnavailable(w http.ResponseWriter, r *http.Request) {
	detail := "事件查询不可用：事件数据库不可用"
	if a.events.database == "" {
		detail = "事件查询不可用：未配置事件数据库"
	}
	a.writeProblem(w, r, http.StatusServiceUnavailable, detail)
}

func (a *API) writeEventError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, logd.ErrInvalidEventQuery):
		a.writeProblem(w, r, http.StatusBadRequest, "事件查询参数无效："+err.Error())
	case errors.Is(err, logd.ErrEventNotFound):
		a.writeProblem(w, r, http.StatusNotFound, "事件不存在")
	case errors.Is(err, logd.ErrEventQueryUnavailable):
		a.writeEventUnavailable(w, r)
	default:
		a.logger.Error("event query", "error", err, "path", r.URL.Path)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法查询事件")
	}
}

func (a *API) eventsStatus() eventsStatusResponse {
	if a.events.database == "" {
		return eventsStatusResponse{
			Status: statusUnavailable,
			Detail: "event database is not configured; event query endpoints are unavailable",
		}
	}

	a.events.mu.Lock()
	_, err := a.ensureEventReaderLocked()
	a.events.mu.Unlock()
	if err == nil {
		return eventsStatusResponse{
			Status: statusOK,
			Detail: "read-only event queries are available",
		}
	}
	return eventsStatusResponse{
		Status: statusUnavailable,
		Detail: "event database is unavailable; event query endpoints are unavailable",
	}
}

var eventListQueryParams = map[string]bool{
	"site_id":    true,
	"from":       true,
	"to":         true,
	"action":     true,
	"rule_id":    true,
	"event_type": true,
	"event_id":   true,
	"stage":      true,
	"family":     true,
	"client_ip":  true,
	"request_id": true,
	"cursor":     true,
	"limit":      true,
}

func parseEventQuery(r *http.Request, siteID string) (logd.EventQuery, error) {
	values, err := parseEventQueryValues(r, siteID, eventListQueryParams)
	if err != nil {
		return logd.EventQuery{}, err
	}
	query, err := decodeEventFilterQuery(values, siteID)
	if err != nil {
		return logd.EventQuery{}, err
	}
	if value, ok := values["limit"]; ok {
		limit, err := parseQueryLimit(value[0], logd.MaxEventQueryLimit)
		if err != nil {
			return logd.EventQuery{}, err
		}
		query.Limit = limit
	}
	return query, nil
}

func parseEventQueryValues(
	r *http.Request,
	siteID string,
	allowed map[string]bool,
) (url.Values, error) {
	values, err := parseQueryValues(r.URL.RawQuery, allowed, false)
	if err != nil {
		return nil, err
	}
	if siteID != "" && values.Has("site_id") {
		return nil, errors.New("站点事件接口不允许使用 site_id 过滤参数")
	}
	return values, nil
}

func decodeEventFilterQuery(values url.Values, siteID string) (logd.EventQuery, error) {
	query := logd.EventQuery{SiteID: siteID}
	if siteID == "" {
		value, err := nonEmptyEventQueryValue(values, "site_id")
		if err != nil {
			return logd.EventQuery{}, err
		}
		query.SiteID = value
	}
	from, to, err := parseQueryTimeRange(values)
	if err != nil {
		return logd.EventQuery{}, err
	}
	query.From, query.To = from, to
	for _, field := range []struct {
		key string
		dst *string
	}{
		{"action", &query.Action},
		{"rule_id", &query.RuleID},
		{"event_type", &query.EventType},
		{"stage", &query.Stage},
		{"family", &query.Family},
		{"client_ip", &query.ClientIP},
		{"request_id", &query.RequestID},
		{"cursor", &query.Cursor},
	} {
		*field.dst, err = nonEmptyEventQueryValue(values, field.key)
		if err != nil {
			return logd.EventQuery{}, err
		}
	}
	if query.EventID, err = nonEmptyEventQueryValue(values, "event_id"); err != nil {
		return logd.EventQuery{}, err
	}
	return query, nil
}

func nonEmptyEventQueryValue(values url.Values, key string) (string, error) {
	list, ok := values[key]
	if !ok {
		return "", nil
	}
	if list[0] == "" {
		return "", fmt.Errorf("查询参数 %q 不能为空", key)
	}
	return list[0], nil
}

type eventsStatusResponse struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}
