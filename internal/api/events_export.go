package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/0waf/0waf/internal/logd"
)

const (
	eventExportFormatCSV     = "csv"
	eventExportFormatJSONL   = "jsonl"
	defaultEventExportFormat = eventExportFormatJSONL
)

type eventCSVColumn struct {
	header string
	cell   func(logd.Event) string
}

// eventCSVColumns is the fixed, documented column order for event CSV
// exports. Header and row generation both derive from this single list.
var eventCSVColumns = buildEventCSVColumns()

var eventCSVHeader = func() []string {
	header := make([]string, len(eventCSVColumns))
	for i, column := range eventCSVColumns {
		header[i] = column.header
	}
	return header
}()

func buildEventCSVColumns() []eventCSVColumn {
	columns := []eventCSVColumn{
		{"event_id", func(e logd.Event) string { return csvSafeCell(e.EventID) }},
		{"ts", func(e logd.Event) string { return csvSafeCell(e.Timestamp) }},
		{"event_type", func(e logd.Event) string { return csvSafeCell(e.EventType) }},
		{"site_id", func(e logd.Event) string { return csvSafeCell(e.SiteID) }},
		{"request_id", func(e logd.Event) string { return csvSafeCell(e.RequestID) }},
		{"exception_id", func(e logd.Event) string { return csvSafeCell(e.ExceptionID) }},
		{"policy_revision", func(e logd.Event) string { return strconv.FormatInt(e.PolicyRevision, 10) }},
		{"pack_id", func(e logd.Event) string { return csvSafeCell(e.PackID) }},
		{"action", func(e logd.Event) string { return csvSafeCell(e.Action) }},
		{"would_block", func(e logd.Event) string { return eventBoolExportLabel(e.WouldBlock) }},
		{"status", func(e logd.Event) string { return strconv.Itoa(e.Status) }},
		{"stage", func(e logd.Event) string { return csvSafeCell(e.Stage) }},
		{"rule_set", func(e logd.Event) string { return csvSafeCell(e.RuleSet) }},
		{"rule_id", func(e logd.Event) string { return csvSafeCell(e.RuleID) }},
		{"family", func(e logd.Event) string { return csvSafeCell(e.Family) }},
		{"field", func(e logd.Event) string { return csvSafeCell(e.Field) }},
		{"field_offset", func(e logd.Event) string { return strconv.FormatInt(e.FieldOffset, 10) }},
		{"confidence", func(e logd.Event) string { return csvSafeCell(e.Confidence) }},
		{"decode_path", func(e logd.Event) string { return csvSafeCell(strings.Join(e.DecodePath, " → ")) }},
		{"trusted_client_ip", func(e logd.Event) string { return csvSafeCell(e.TrustedClientIP) }},
		{"country", func(e logd.Event) string { return csvSafeCell(e.Country) }},
		{"host", func(e logd.Event) string { return csvSafeCell(e.Host) }},
		{"method", func(e logd.Event) string { return csvSafeCell(e.Method) }},
		{"path", func(e logd.Event) string { return csvSafeCell(e.Path) }},
		{"decision_reason", func(e logd.Event) string { return csvSafeCell(e.DecisionReason) }},
		{"bytes_inspected", func(e logd.Event) string { return strconv.FormatInt(e.BytesInspected, 10) }},
		{"hits_truncated", func(e logd.Event) string { return strconv.Itoa(e.HitsTruncated) }},
	}
	columns = append(columns, eventRequestCSVColumns()...)
	columns = append(columns, eventCSVColumn{
		"hits_matched_text",
		func(e logd.Event) string { return csvSafeCell(joinHitMatchedText(e.Hits)) },
	})
	return columns
}

func eventRequestCSVColumns() []eventCSVColumn {
	return []eventCSVColumn{
		requestCSVColumn("request_scheme", func(req *logd.Request) string { return req.Scheme }),
		requestCSVColumn("request_http_version", func(req *logd.Request) string { return req.HTTPVersion }),
		requestCSVColumn("request_method", func(req *logd.Request) string { return req.Method }),
		requestCSVColumn("request_host", func(req *logd.Request) string { return req.Host }),
		requestCSVColumn("request_path", func(req *logd.Request) string { return req.Path }),
		requestCSVColumn("request_query", func(req *logd.Request) string { return req.Query }),
		requestCSVColumn("request_user_agent", func(req *logd.Request) string { return req.UserAgent }),
		requestCSVColumn("request_referer", func(req *logd.Request) string { return req.Referer }),
		requestCSVColumn("request_content_type", func(req *logd.Request) string { return req.ContentType }),
		requestCSVColumn("request_content_length", func(req *logd.Request) string {
			if req.ContentLength == nil {
				return ""
			}
			return strconv.FormatInt(*req.ContentLength, 10)
		}),
		requestCSVColumn("request_client_ip", func(req *logd.Request) string { return req.ClientIP }),
		requestCSVColumn("request_country", func(req *logd.Request) string { return req.Country }),
		requestCSVColumn("request_headers", func(req *logd.Request) string {
			headers := make([]string, 0, len(req.Headers))
			for _, header := range req.Headers {
				headers = append(headers, header.Name+": "+header.Value)
			}
			return strings.Join(headers, " | ")
		}),
		requestCSVColumn("request_body_bytes", func(req *logd.Request) string {
			return strconv.FormatInt(req.BodyBytes, 10)
		}),
		requestCSVColumn("request_body_truncated", func(req *logd.Request) string {
			return eventBoolExportLabel(req.BodyTruncated)
		}),
		requestCSVColumn("request_body_excerpt", func(req *logd.Request) string { return req.BodyExcerpt }),
		requestCSVColumn("request_truncated", func(req *logd.Request) string {
			return eventBoolExportLabel(req.Truncated)
		}),
	}
}

func requestCSVColumn(header string, value func(*logd.Request) string) eventCSVColumn {
	return eventCSVColumn{
		header: header,
		cell: func(event logd.Event) string {
			if event.Request == nil {
				return ""
			}
			return csvSafeCell(value(event.Request))
		},
	}
}

var eventExportQueryParams = extendQueryParams(eventListQueryParams, "format")

type eventExportQuery struct {
	Format string
	Query  logd.EventQuery
}

func (a *API) handleEventsExport(w http.ResponseWriter, r *http.Request) {
	exportQuery, err := parseEventExportQuery(r, "")
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	a.serveEventExport(w, r, exportQuery)
}

func (a *API) handleSiteEventsExport(w http.ResponseWriter, r *http.Request) {
	exportQuery, err := parseEventExportQuery(r, r.PathValue("site_id"))
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, err.Error())
		return
	}
	a.serveEventExport(w, r, exportQuery)
}

// serveEventExport streams one bounded, read-only CSV or JSONL export of the
// stored event database. Each successful export appends an event.export audit
// entry containing only format/filter/count metadata, never exported rows.
func (a *API) serveEventExport(
	w http.ResponseWriter,
	r *http.Request,
	exportQuery eventExportQuery,
) {
	normalized, err := logd.NormalizeEventExportQuery(exportQuery.Query)
	if err != nil {
		a.writeProblem(w, r, http.StatusBadRequest, "事件导出查询参数无效："+err.Error())
		return
	}
	exportQuery.Query = normalized

	page, err := a.queryEventsExport(r.Context(), normalized)
	if err != nil {
		a.writeEventError(w, r, err)
		return
	}

	var (
		payload     []byte
		contentType string
		filename    string
	)
	switch exportQuery.Format {
	case eventExportFormatCSV:
		payload, err = encodeEventsCSV(page.Events)
		contentType = "text/csv; charset=utf-8"
		filename = "waf-events.csv"
	case eventExportFormatJSONL:
		payload, err = encodeEventsJSONL(page.Events)
		contentType = "application/x-ndjson; charset=utf-8"
		filename = "waf-events.jsonl"
	default:
		// parseEventExportQuery guarantees one of the supported formats.
		a.writeProblem(w, r, http.StatusBadRequest, "format 必须为 csv 或 jsonl")
		return
	}
	if err != nil {
		a.logger.Error("encode event export", "error", err, "format", exportQuery.Format)
		a.writeProblem(w, r, http.StatusInternalServerError, "无法编码事件导出内容")
		return
	}

	a.recordEventExport(r, exportQuery, page)

	w.Header().Set("Content-Type", contentType)
	w.Header().Set(
		"Content-Disposition",
		`attachment; filename="`+filename+`"`,
	)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(payload); err != nil {
		a.logger.Error("write event export", "error", err, "format", exportQuery.Format)
	}
}

func (a *API) queryEventsExport(
	ctx context.Context,
	query logd.EventQuery,
) (logd.EventExportPage, error) {
	return eventReaderRetry(
		a,
		ctx,
		invalidEventQueryError,
		func(reader *logd.EventReader) (logd.EventExportPage, error) {
			return reader.QueryEventsExportNormalized(ctx, query)
		},
	)
}

type eventExportDetail struct {
	Format    string `json:"format"`
	Returned  int    `json:"returned"`
	HasMore   bool   `json:"has_more"`
	Limit     int    `json:"limit"`
	SiteID    string `json:"site_id,omitempty"`
	From      string `json:"from,omitempty"`
	To        string `json:"to,omitempty"`
	Action    string `json:"action,omitempty"`
	RuleID    string `json:"rule_id,omitempty"`
	EventType string `json:"event_type,omitempty"`
	EventID   string `json:"event_id,omitempty"`
	Stage     string `json:"stage,omitempty"`
	Family    string `json:"family,omitempty"`
	ClientIP  string `json:"client_ip,omitempty"`
	RequestID string `json:"request_id,omitempty"`
	Cursor    string `json:"cursor,omitempty"`
}

func (a *API) recordEventExport(
	r *http.Request,
	exportQuery eventExportQuery,
	page logd.EventExportPage,
) {
	query := exportQuery.Query
	detail := eventExportDetail{
		Format:    exportQuery.Format,
		Returned:  len(page.Events),
		HasMore:   page.HasMore,
		Limit:     query.Limit,
		SiteID:    query.SiteID,
		From:      optionalAuditTime(query.From),
		To:        optionalAuditTime(query.To),
		Action:    query.Action,
		RuleID:    query.RuleID,
		EventType: query.EventType,
		EventID:   query.EventID,
		Stage:     query.Stage,
		Family:    query.Family,
		ClientIP:  query.ClientIP,
		RequestID: query.RequestID,
		Cursor:    query.Cursor,
	}
	a.writeExportAudit(
		r,
		"event.export",
		"event",
		query.SiteID,
		"encode event export audit detail",
		detail,
	)
}

func parseEventExportQuery(r *http.Request, siteID string) (eventExportQuery, error) {
	values, err := parseEventQueryValues(r, siteID, eventExportQueryParams)
	if err != nil {
		return eventExportQuery{}, err
	}
	query, err := decodeEventFilterQuery(values, siteID)
	if err != nil {
		return eventExportQuery{}, err
	}

	format := defaultEventExportFormat
	if value, ok := values["format"]; ok {
		format = value[0]
		if format != eventExportFormatCSV && format != eventExportFormatJSONL {
			return eventExportQuery{}, errors.New("format 必须为 csv 或 jsonl")
		}
	}

	query.Limit = logd.DefaultEventExportLimit
	if value, ok := values["limit"]; ok {
		limit, err := parseQueryLimit(value[0], logd.MaxEventExportLimit)
		if err != nil {
			return eventExportQuery{}, err
		}
		query.Limit = limit
	}
	return eventExportQuery{Format: format, Query: query}, nil
}

func encodeEventsCSV(events []logd.Event) ([]byte, error) {
	rows := make([][]string, 0, len(events))
	for _, event := range events {
		event = logd.RedactEventForExport(event)
		event = translateEventForExport(event)
		row := make([]string, len(eventCSVColumns))
		for i, column := range eventCSVColumns {
			row[i] = column.cell(event)
		}
		rows = append(rows, row)
	}
	return encodeCSV(eventCSVHeader, rows)
}

func joinHitMatchedText(hits []logd.Hit) string {
	parts := make([]string, 0, len(hits))
	for _, hit := range hits {
		if hit.MatchedText != "" {
			parts = append(parts, hit.MatchedText)
		}
	}
	return strings.Join(parts, " | ")
}

// encodeEventsJSONL encodes one stored event per line. Request and hit
// evidence is re-redacted before encoding so unredacted credentials are never
// exported, even if a stored database row was written without the current
// decode-time redaction.
func encodeEventsJSONL(events []logd.Event) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	for _, event := range events {
		event = logd.RedactEventForExport(event)
		event = translateEventForExport(event)
		if err := encoder.Encode(event); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
