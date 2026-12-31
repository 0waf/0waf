package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
)

type eventAPITestEnv struct {
	ts *httptest.Server
	st *store.Store
}

func newEventAPITestEnv(
	t *testing.T,
	dbPath string,
	now time.Time,
	auth AuthOptions,
) *eventAPITestEnv {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Events: EventQueryOptions{Database: dbPath},
		Now:    func() time.Time { return now },
		Auth:   auth,
	}))
	t.Cleanup(ts.Close)
	return &eventAPITestEnv{ts: ts, st: st}
}

func parseEventJSONLLines(t *testing.T, body []byte) []logd.Event {
	t.Helper()
	trimmed := strings.TrimSuffix(string(body), "\n")
	if trimmed == "" {
		return []logd.Event{}
	}
	lines := strings.Split(trimmed, "\n")
	events := make([]logd.Event, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			t.Fatalf("empty event JSONL line in %q", body)
		}
		if strings.Contains(line, "\r") {
			t.Fatalf("carriage return in event JSONL line %q", line)
		}
		var event logd.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode event JSONL line %q: %v", line, err)
		}
		events = append(events, event)
	}
	return events
}

func queryEventExportAudits(t *testing.T, st *store.Store) []store.AuditEntry {
	t.Helper()
	page, err := st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "event.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs event.export: %v", err)
	}
	return page.AuditLogs
}

func TestEventExportDefaultJSONLAndAuditEntry(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	e1 := apiTestEvent("evt_export_01", "site_a", base, "block", "r1", "attack")
	e1 = withAPIEventEvidence(e1)
	e1.Stage = "waf_common"
	e1.Family = "sqli"
	e1.TrustedClientIP = "203.0.113.9"
	e1.RequestID = "req_export_01"
	e1.Host = "shop.example"
	e1.Path = "/api/login"
	e2 := apiTestEvent("evt_export_02", "site_a", base.Add(time.Minute), "allow", "r2", "attack")
	e2.WouldBlock = true
	e2.Stage = "waf_vuln"
	e2.Family = "xss"
	e2.TrustedClientIP = "2001:db8::1"
	e2.RequestID = "req_export_02"
	e3 := apiTestEvent("evt_export_03", "site_b", base.Add(2*time.Minute), "allow", "", "request")
	e3.Stage = "http"
	e3.Family = ""
	e3.RequestID = "req_export_03"
	dbPath := seedAPIEventStore(t, e1, e2, e3)
	before := hashAPITestFile(t, dbPath)

	env := newEventAPITestEnv(t, dbPath, base.Add(3*time.Minute), AuthOptions{})
	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/export",
		"",
		nil,
		"",
		map[string]string{
			"X-Request-ID": "req_event_export_default",
			"User-Agent":   "event-export-agent/1",
		},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/x-ndjson; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="waf-events.jsonl"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}

	events := parseEventJSONLLines(t, body)
	if got := apiEventIDs(events); !reflect.DeepEqual(got, []string{
		"evt_export_03", "evt_export_02", "evt_export_01",
	}) {
		t.Fatalf("exported event ids = %v", got)
	}
	if events[2].EventType != "攻击事件" ||
		events[2].Action != "阻断" ||
		events[2].Stage != "通用规则检测" ||
		events[2].Family != "SQL 注入" ||
		events[2].Field != "查询串" ||
		events[2].Confidence != "高" ||
		!reflect.DeepEqual(events[2].DecodePath, []string{"URL 解码"}) ||
		events[2].TrustedClientIP != "203.0.113.9" ||
		events[2].RequestID != "req_export_01" {
		t.Fatalf("exported event = %+v", events[2])
	}
	if events[1].Action != "仅观察" ||
		events[1].Stage != "漏洞防护规则检测" ||
		events[1].Family != "跨站脚本" {
		t.Fatalf("observe exported event = %+v", events[1])
	}
	if events[0].EventType != "请求事件" ||
		events[0].Action != "允许" ||
		events[0].Stage != "HTTP 限制" {
		t.Fatalf("request exported event = %+v", events[0])
	}
	for _, removed := range []string{"request_sample", "deployment_id"} {
		if strings.Contains(string(body), removed) {
			t.Fatalf("JSONL export included removed field %s: %s", removed, body)
		}
	}
	for _, secret := range []string{
		"QUERY_SECRET", "REF_SECRET", "AUTH_SECRET", "COOKIE_SECRET",
		"API_KEY_SECRET", "BODY_SECRET",
	} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("JSONL export leaked %q: %s", secret, body)
		}
	}
	if events[2].Request == nil ||
		events[2].Request.Query != "x=1&token=[REDACTED]&q=keep" ||
		events[2].Request.BodyExcerpt != "user=bob&password=[REDACTED]&q=union%20select" ||
		events[2].Request.UserAgent != "api-event-agent/1" ||
		events[2].Request.Country != "新加坡" ||
		len(events[2].Hits) != 1 || events[2].Hits[0].Offset == nil ||
		*events[2].Hits[0].Offset != 17 ||
		events[2].Hits[0].Family != "SQL 注入" ||
		events[2].Hits[0].Confidence != "高" ||
		events[2].Hits[0].Field != "查询串" ||
		events[2].Hits[0].Stage != "通用规则检测" ||
		events[2].Hits[0].MatchedText != "1 union select password=[REDACTED]" {
		t.Fatalf("JSONL export request evidence = %+v", events[2])
	}
	for _, header := range events[2].Request.Headers {
		switch strings.ToLower(header.Name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			t.Fatalf("JSONL export retained sensitive header %+v", header)
		}
	}
	if len(events) != 3 {
		t.Fatalf("JSONL lines = %d, want 3", len(events))
	}

	audits := queryEventExportAudits(t, env.st)
	if len(audits) != 1 {
		t.Fatalf("event.export audit entries = %+v", audits)
	}
	exportEntry := audits[0]
	if exportEntry.Actor != "local" ||
		exportEntry.ResourceType != "event" ||
		exportEntry.Result != store.AuditResultSuccess ||
		exportEntry.RequestID != "req_event_export_default" ||
		exportEntry.UserAgent != "event-export-agent/1" {
		t.Fatalf("event.export entry = %+v", exportEntry)
	}
	if strings.Contains(string(exportEntry.Detail), "evt_export_") ||
		strings.Contains(string(exportEntry.Detail), "shop.example") {
		t.Fatalf("event.export detail leaked row contents: %s", exportEntry.Detail)
	}
	var detail map[string]any
	if err := json.Unmarshal(exportEntry.Detail, &detail); err != nil {
		t.Fatalf("decode event.export detail: %v", err)
	}
	if detail["format"] != "jsonl" ||
		detail["returned"] != float64(3) ||
		detail["has_more"] != false ||
		detail["limit"] != float64(logd.DefaultEventExportLimit) {
		t.Fatalf("event.export detail = %v", detail)
	}

	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("event database changed after JSONL export")
	}

	// Direct encoder check: request and hit evidence is re-redacted even if a
	// stored event carries unredacted values.
	directOffset := int64(3)
	payload, err := encodeEventsJSONL([]logd.Event{{
		SchemaVersion: logd.SchemaVersion,
		EventID:       "evt_direct_redaction",
		Timestamp:     base.Format(time.RFC3339Nano),
		SiteID:        "site_a",
		Action:        "block",
		Request: &logd.Request{
			Method: "GET",
			Query:  "q=union%20select&token=direct-query-secret",
			Headers: []logd.RequestHeader{
				{Name: "Host", Value: "shop.example"},
				{Name: "Authorization", Value: "Bearer direct-header-secret"},
				{Name: "Cookie", Value: "sid=direct-cookie-secret"},
			},
			BodyExcerpt: "password=direct-body-secret&q=union%20select",
		},
		Hits: []logd.Hit{{
			RuleID:      "r1",
			Offset:      &directOffset,
			MatchedText: "Bearer direct-hit-secret union select",
		}},
	}})
	if err != nil {
		t.Fatalf("encodeEventsJSONL: %v", err)
	}
	for _, removed := range []string{"request_sample", "deployment_id"} {
		if strings.Contains(string(payload), removed) {
			t.Fatalf("JSONL export included removed field %s: %s", removed, payload)
		}
	}
	for _, secret := range []string{
		"direct-query-secret", "direct-header-secret", "direct-cookie-secret",
		"direct-body-secret", "direct-hit-secret", "Authorization",
		"Cookie",
	} {
		if strings.Contains(string(payload), secret) {
			t.Fatalf("JSONL export leaked %q: %s", secret, payload)
		}
	}
	directEvents := parseEventJSONLLines(t, payload)
	if len(directEvents) != 1 || directEvents[0].Request == nil ||
		directEvents[0].Request.Query != "q=union%20select&token=[REDACTED]" ||
		directEvents[0].Request.BodyExcerpt != "password=[REDACTED]&q=union%20select" ||
		len(directEvents[0].Hits) != 1 ||
		directEvents[0].Hits[0].MatchedText != "Bearer [REDACTED] union select" {
		t.Fatalf("direct JSONL export evidence = %+v", directEvents)
	}
}

func TestEventExportCSVQuotingInjectionAndColumns(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	formula := apiTestEvent("evt_csv_01", "site_a", base.Add(time.Minute), "block", "r1", "attack")
	formula.Stage = "waf_common"
	formula.RuleSet = "common"
	formula.RuleID = "r1"
	formula.Family = "sqli"
	formula.Field = `query,"quoted"`
	formula.Confidence = "high"
	formula.DecodePath = []string{"url", "html"}
	formula.TrustedClientIP = "203.0.113.9"
	formula.Country = "SG"
	formula.Host = "=cmd|' /C calc'!A0"
	formula.Method = "POST"
	formula.Path = "-danger?x=1"
	formula.DecisionReason = "+SUM(1,2)"
	formula.RequestID = "req_csv_01"
	formula.ExceptionID = "exc_csv"
	formula.PackID = "sha256:pack"
	formula.PolicyRevision = 7
	formula.BytesInspected = 123
	formula.HitsTruncated = 0
	formula.Status = 403
	formula.WouldBlock = true
	formulaContentLength := int64(9)
	formulaOffset := int64(7)
	formula.Hits[0].Offset = &formulaOffset
	formula.Hits[0].MatchedText = "=cmd|'/C calc'!A0 union select"
	formula.Request = &logd.Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "POST",
		Host:          "shop.example",
		Path:          "/api/login",
		Query:         "=cmd?token=CSV_QUERY_SECRET&q=union%20select",
		UserAgent:     "-csv-agent",
		Referer:       "+https://example.test/?token=CSV_REF_SECRET",
		ContentType:   "@csv/type",
		ContentLength: &formulaContentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		Headers: []logd.RequestHeader{
			{Name: "Host", Value: "shop.example"},
			{Name: "Accept", Value: "*/*"},
			{Name: "Authorization", Value: "Bearer CSV_HEADER_SECRET"},
			{Name: "Cookie", Value: "sid=CSV_COOKIE_SECRET"},
		},
		BodyExcerpt:   "=SUM(1,2)&password=CSV_BODY_SECRET&q=union%20select",
		BodyBytes:     321,
		BodyTruncated: true,
		Truncated:     true,
	}

	plain := apiTestEvent("evt_csv_02", "site_b", base, "allow", "", "request")
	plain.Stage = "http"
	plain.Family = ""
	plain.RuleID = ""
	plain.Hits = nil
	plain.Host = "-host"
	plain.Path = "@path"
	plain.DecisionReason = "plain"
	plain.WouldBlock = false
	plain.Status = 200

	dbPath := seedAPIEventStore(t, formula, plain)
	env := newEventAPITestEnv(t, dbPath, base.Add(2*time.Minute), AuthOptions{})
	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/export?format=csv",
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/csv; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="waf-events.csv"` {
		t.Fatalf("Content-Disposition = %q", got)
	}

	raw := string(body)
	for _, removed := range []string{"request_sample", "deployment_id"} {
		if strings.Contains(raw, removed) {
			t.Fatalf("CSV export included removed field %s: %s", removed, raw)
		}
	}
	for _, secret := range []string{
		"CSV_QUERY_SECRET", "CSV_REF_SECRET", "CSV_HEADER_SECRET",
		"CSV_COOKIE_SECRET", "CSV_BODY_SECRET",
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("CSV export leaked %q: %s", secret, raw)
		}
	}
	if !strings.Contains(raw, `"query,""quoted"""`) {
		t.Fatalf("CSV did not apply RFC 4180 quoting: %s", raw)
	}

	records, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("CSV records = %d, want 3: %s", len(records), raw)
	}
	if !reflect.DeepEqual(records[0], eventCSVHeader) {
		t.Fatalf("CSV header = %v, want %v", records[0], eventCSVHeader)
	}
	for _, record := range records {
		if len(record) != len(eventCSVHeader) {
			t.Fatalf("CSV record column count = %d, want %d: %v", len(record), len(eventCSVHeader), record)
		}
	}
	for _, column := range eventCSVHeader {
		if column == "request_sample" || column == "deployment_id" {
			t.Fatalf("CSV header must not include %s", column)
		}
	}

	columnIndex := make(map[string]int, len(eventCSVHeader))
	for i, column := range eventCSVHeader {
		columnIndex[column] = i
	}
	var formulaRow []string
	for _, record := range records[1:] {
		if record[columnIndex["event_id"]] == "evt_csv_01" {
			formulaRow = record
		}
	}
	if formulaRow == nil {
		t.Fatal("formula CSV row not found")
	}
	cell := func(name string) string {
		return formulaRow[columnIndex[name]]
	}
	if cell("host") != `'=cmd|' /C calc'!A0` ||
		cell("path") != `'-danger?x=1` ||
		cell("decision_reason") != `'+SUM(1,2)` {
		t.Fatalf("formula injection cells were not prefixed: %v", formulaRow)
	}
	if cell("field") != `query,"quoted"` ||
		cell("event_type") != "攻击事件" ||
		cell("action") != "阻断" ||
		cell("decode_path") != "URL 解码 → HTML 解码" ||
		cell("would_block") != "是" ||
		cell("status") != "403" ||
		cell("policy_revision") != "7" ||
		cell("bytes_inspected") != "123" ||
		cell("hits_truncated") != "0" ||
		cell("request_id") != "req_csv_01" ||
		cell("trusted_client_ip") != "203.0.113.9" ||
		cell("country") != "新加坡" ||
		cell("site_id") != "site_a" ||
		cell("rule_id") != "r1" ||
		cell("family") != "SQL 注入" ||
		cell("stage") != "通用规则检测" ||
		cell("confidence") != "高" {
		t.Fatalf("formula CSV row = %v", formulaRow)
	}
	if cell("request_scheme") != "https" ||
		cell("request_http_version") != "1.1" ||
		cell("request_method") != "POST" ||
		cell("request_host") != "shop.example" ||
		cell("request_path") != "/api/login" ||
		cell("request_query") != "'=cmd?token=[REDACTED]&q=union%20select" ||
		cell("request_user_agent") != "'-csv-agent" ||
		cell("request_referer") != "'+https://example.test/?token=[REDACTED]" ||
		cell("request_content_type") != "'@csv/type" ||
		cell("request_content_length") != "9" ||
		cell("request_client_ip") != "203.0.113.9" ||
		cell("request_country") != "新加坡" ||
		cell("request_headers") != "Host: shop.example | Accept: */*" ||
		cell("request_body_bytes") != "321" ||
		cell("request_body_truncated") != "是" ||
		cell("request_body_excerpt") != "'=SUM(1,2)&password=[REDACTED]&q=union%20select" ||
		cell("request_truncated") != "是" ||
		cell("hits_matched_text") != "'=cmd|'/C calc'!A0 union select" {
		t.Fatalf("request/evidence CSV row = %v", formulaRow)
	}

	audits := queryEventExportAudits(t, env.st)
	if len(audits) != 1 {
		t.Fatalf("event.export audit entries = %+v", audits)
	}
	var detail map[string]any
	if err := json.Unmarshal(audits[0].Detail, &detail); err != nil {
		t.Fatalf("decode event.export detail: %v", err)
	}
	if detail["format"] != "csv" || detail["returned"] != float64(2) {
		t.Fatalf("event.export detail = %v", detail)
	}
}

func TestEventExportFiltersLimitsCursorAndSiteScoping(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	withFields := func(
		event logd.Event,
		stage string,
		family string,
		clientIP string,
		requestID string,
	) logd.Event {
		event.Stage = stage
		event.Family = family
		event.TrustedClientIP = clientIP
		event.RequestID = requestID
		return event
	}
	evtExp02 := apiTestEvent("evt_exp_02", "site_a", base.Add(time.Minute), "allow", "r2", "attack")
	evtExp02.WouldBlock = true
	dbPath := seedAPIEventStore(t,
		withFields(
			apiTestEvent("evt_exp_01", "site_a", base, "block", "r1", "attack"),
			"waf_common", "sqli", "203.0.113.9", "req_exp_01",
		),
		withFields(evtExp02, "waf_vuln", "xss", "2001:db8::1", "req_exp_02"),
		withFields(
			apiTestEvent("evt_exp_03", "site_b", base.Add(2*time.Minute), "block", "r1", "attack"),
			"waf_common", "sqli", "203.0.113.9", "req_exp_03",
		),
		withFields(
			apiTestEvent("evt_exp_04", "site_a", base.Add(3*time.Minute), "allow", "", "request"),
			"http", "", "203.0.113.10", "req_exp_04",
		),
		withFields(
			apiTestEvent("evt_exp_05", "site_a", base.Add(4*time.Minute), "block", "r1", "attack"),
			"waf_common", "sqli", "203.0.113.9", "req_exp_05",
		),
		withFields(
			apiTestEvent("evt_exp_06", "site_b", base.Add(5*time.Minute), "block", "r1", "attack"),
			"waf_common", "xss", "203.0.113.11", "req_exp_06",
		),
	)
	before := hashAPITestFile(t, dbPath)
	env := newEventAPITestEnv(t, dbPath, base.Add(6*time.Minute), AuthOptions{})

	export := func(path string) (*http.Response, []byte) {
		t.Helper()
		return doAPIRequest(t, http.MethodGet, env.ts.URL+path, "", nil, "", nil)
	}
	jsonlIDs := func(body []byte) []string {
		t.Helper()
		events := parseEventJSONLLines(t, body)
		return apiEventIDs(events)
	}

	resp, body := export("/api/v1/events/export")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("default export status = %d, body = %s", resp.StatusCode, body)
	}
	if got := jsonlIDs(body); !reflect.DeepEqual(got, []string{
		"evt_exp_06", "evt_exp_05", "evt_exp_04", "evt_exp_03", "evt_exp_02", "evt_exp_01",
	}) {
		t.Fatalf("default export ids = %v", got)
	}

	resp, body = export(
		"/api/v1/events/export?stage=waf_common&family=sqli&client_ip=203.0.113.9" +
			"&request_id=req_exp_05",
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("combined filter status = %d, body = %s", resp.StatusCode, body)
	}
	if got := jsonlIDs(body); !reflect.DeepEqual(got, []string{"evt_exp_05"}) {
		t.Fatalf("combined filter ids = %v", got)
	}

	resp, body = export("/api/v1/events/export?site_id=site_a&stage=waf_common&limit=1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("site filter status = %d, body = %s", resp.StatusCode, body)
	}
	if got := jsonlIDs(body); !reflect.DeepEqual(got, []string{"evt_exp_05"}) {
		t.Fatalf("site filter ids = %v", got)
	}

	resp, body = export("/api/v1/sites/site_a/events/export?stage=waf_common")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("site endpoint status = %d, body = %s", resp.StatusCode, body)
	}
	if got := jsonlIDs(body); !reflect.DeepEqual(got, []string{"evt_exp_05", "evt_exp_01"}) {
		t.Fatalf("site endpoint ids = %v", got)
	}

	resp, body = export("/api/v1/sites/site_a/events/export?site_id=site_b")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("site endpoint with site_id query status = %d, body = %s", resp.StatusCode, body)
	}
	assertEventProblemStatus(t, resp, body, http.StatusBadRequest)

	// Cursor pagination works with exports using the same opaque cursor.
	status, page, raw := getEventPage(t, env.ts, "/api/v1/events?stage=waf_common&limit=2")
	if status != http.StatusOK {
		t.Fatalf("list cursor status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, page.Events, "evt_exp_06", "evt_exp_05")
	if !page.HasMore || page.NextCursor == "" {
		t.Fatalf("list first page = %+v, want next cursor", page)
	}
	cursorQuery := url.Values{
		"stage":  {"waf_common"},
		"limit":  {"2"},
		"cursor": {page.NextCursor},
	}
	resp, body = export("/api/v1/events/export?" + cursorQuery.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cursor export status = %d, body = %s", resp.StatusCode, body)
	}
	if got := jsonlIDs(body); !reflect.DeepEqual(got, []string{"evt_exp_03", "evt_exp_01"}) {
		t.Fatalf("cursor export ids = %v", got)
	}

	// Export limit accepts 10000 and defaults to 1000 when omitted.
	resp, body = export("/api/v1/events/export?limit=10000")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit=10000 status = %d, body = %s", resp.StatusCode, body)
	}
	if got := len(parseEventJSONLLines(t, body)); got != 6 {
		t.Fatalf("limit=10000 returned %d events, want 6", got)
	}

	// No-match JSONL is empty; no-match CSV still contains the fixed header.
	resp, body = export("/api/v1/events/export?request_id=req_missing")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no-match JSONL status = %d, body = %s", resp.StatusCode, body)
	}
	if len(body) != 0 {
		t.Fatalf("no-match JSONL body = %q, want empty", body)
	}
	resp, body = export("/api/v1/events/export?request_id=req_missing&format=csv")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no-match CSV status = %d, body = %s", resp.StatusCode, body)
	}
	records, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if err != nil {
		t.Fatalf("parse no-match CSV: %v", err)
	}
	if len(records) != 1 || !reflect.DeepEqual(records[0], eventCSVHeader) {
		t.Fatalf("no-match CSV records = %v", records)
	}

	// Rejected queries must not append event.export audit entries or modify
	// the event database.
	auditBeforeInvalid := len(queryEventExportAudits(t, env.st))
	badQueries := []string{
		"format=xml",
		"format=",
		"format=CSV",
		"format=csv&format=jsonl",
		"limit=0",
		"limit=-1",
		"limit=10001",
		"limit=abc",
		"limit=",
		"limit=1&limit=2",
		"unknown=1",
		"stage=WAF_COMMON",
		"family=bad%2Ffamily",
		"client_ip=not-an-ip",
		"request_id=bad%2Fid",
		"from=not-a-time",
		"from=2026-12-15T10%3A05%3A00Z&to=2026-12-15T10%3A00%3A00Z",
		"cursor=not-a-cursor",
	}
	for _, rawQuery := range badQueries {
		resp, body = export("/api/v1/events/export?" + rawQuery)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("export?%s status = %d, body = %s", rawQuery, resp.StatusCode, body)
		}
		assertEventProblemStatus(t, resp, body, http.StatusBadRequest)
	}
	for _, rawQuery := range []string{
		"client_ip=999.1.1.1",
		"stage=WAF_COMMON",
		"format=xml",
		"site_id=site_b",
	} {
		resp, body = export("/api/v1/sites/site_a/events/export?" + rawQuery)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("site export?%s status = %d, body = %s", rawQuery, resp.StatusCode, body)
		}
		assertEventProblemStatus(t, resp, body, http.StatusBadRequest)
	}
	if audits := queryEventExportAudits(t, env.st); len(audits) != auditBeforeInvalid {
		t.Fatalf("rejected exports appended audit entries: got %d, want %d", len(audits), auditBeforeInvalid)
	}

	audits := queryEventExportAudits(t, env.st)
	if len(audits) != auditBeforeInvalid {
		t.Fatalf("event.export audit count = %d, want %d", len(audits), auditBeforeInvalid)
	}
	var sawFilteredDetail, sawLimitDetail bool
	for _, entry := range audits {
		encoded := string(entry.Detail)
		if strings.Contains(encoded, "evt_exp_") {
			t.Fatalf("event.export audit detail leaked event ids: %s", encoded)
		}
		var detail map[string]any
		if err := json.Unmarshal(entry.Detail, &detail); err != nil {
			t.Fatalf("decode event.export detail: %v", err)
		}
		if detail["returned"] == float64(1) &&
			detail["stage"] == "waf_common" &&
			detail["family"] == "sqli" &&
			detail["client_ip"] == "203.0.113.9" &&
			detail["request_id"] == "req_exp_05" {
			sawFilteredDetail = true
		}
		if detail["limit"] == float64(10000) && detail["returned"] == float64(6) {
			sawLimitDetail = true
		}
	}
	if !sawFilteredDetail || !sawLimitDetail {
		t.Fatalf("event.export audit details missing expected metadata: %+v", audits)
	}

	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("event database changed after exports")
	}
}

func TestEventExportAuthMethodsAndUnavailable(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	dbPath := seedAPIEventStore(t, apiTestEvent("evt_auth_export", "site_a", base, "block", "r1", "attack"))
	env := newEventAPITestEnv(t, dbPath, base.Add(time.Minute), AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "export-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 3,
		LockoutDuration:   5 * time.Minute,
	})

	for _, path := range []string{
		"/api/v1/events/export",
		"/api/v1/sites/site_a/events/export",
	} {
		resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+path, "", nil, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s status = %d, body = %s", path, resp.StatusCode, body)
		}
		assertEventProblemStatus(t, resp, body, http.StatusUnauthorized)
	}

	cookie, session := loginAs(t, env.ts.URL, "admin", "export-pass")
	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/export",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated export status = %d, body = %s", resp.StatusCode, body)
	}
	if got := apiEventIDs(parseEventJSONLLines(t, body)); !reflect.DeepEqual(got, []string{"evt_auth_export"}) {
		t.Fatalf("authenticated export ids = %v", got)
	}
	if strings.Contains(string(body), "export-pass") || strings.Contains(string(body), cookie.Value) {
		t.Fatalf("export leaked auth secret: %s", body)
	}
	audits := queryEventExportAudits(t, env.st)
	if len(audits) != 1 || audits[0].Actor != "admin" || audits[0].Result != store.AuditResultSuccess {
		t.Fatalf("authenticated event.export audits = %+v", audits)
	}

	// Auth and CSRF middleware still run before the method check.
	resp, body = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/events/export", "", nil, "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(t, http.MethodPost, env.ts.URL+"/api/v1/events/export", "", cookie, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/events/export",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST with CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Allow"); got != http.MethodGet {
		t.Fatalf("POST Allow = %q, want GET", got)
	}
	if got := len(queryEventExportAudits(t, env.st)); got != 1 {
		t.Fatalf("rejected export writes appended audit entries: %d", got)
	}

	t.Run("unavailable and lazy database", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "missing-events.db")
		missingEnv := newEventAPITestEnv(t, missingPath, base, AuthOptions{})
		for _, path := range []string{
			"/api/v1/events/export",
			"/api/v1/sites/site_a/events/export",
		} {
			resp, body := doAPIRequest(t, http.MethodGet, missingEnv.ts.URL+path, "", nil, "", nil)
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("unavailable %s status = %d, body = %s", path, resp.StatusCode, body)
			}
			assertEventProblemStatus(t, resp, body, http.StatusServiceUnavailable)
			if !strings.Contains(string(body), "不可用") {
				t.Fatalf("unavailable body = %s", body)
			}
		}
		if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
			t.Fatalf("export created missing event database: %v", err)
		}
		if audits := queryEventExportAudits(t, missingEnv.st); len(audits) != 0 {
			t.Fatalf("unavailable exports recorded audits: %+v", audits)
		}

		seedAPIEventStoreAt(
			t,
			missingPath,
			apiTestEvent("evt_lazy_export", "site_a", base, "block", "r1", "attack"),
		)
		resp, body := doAPIRequest(
			t,
			http.MethodGet,
			missingEnv.ts.URL+"/api/v1/events/export",
			"",
			nil,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("lazy export status = %d, body = %s", resp.StatusCode, body)
		}
		if got := apiEventIDs(parseEventJSONLLines(t, body)); !reflect.DeepEqual(got, []string{"evt_lazy_export"}) {
			t.Fatalf("lazy export ids = %v", got)
		}
	})
}

func assertEventProblemStatus(
	t *testing.T,
	resp *http.Response,
	body []byte,
	want int,
) {
	t.Helper()
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("Content-Type = %q, want problem+json; body = %s", got, body)
	}
	problem := decodeProblem(t, body)
	if problem.Status != want {
		t.Fatalf("problem status = %d, want %d: %+v", problem.Status, want, problem)
	}
}
