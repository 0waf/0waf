package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

func recordAuditForExport(
	t *testing.T,
	st *store.Store,
	entry store.AuditEntry,
) store.AuditEntry {
	t.Helper()
	recorded, err := st.RecordAudit(t.Context(), entry)
	if err != nil {
		t.Fatalf("RecordAudit(%s): %v", entry.RequestID, err)
	}
	return recorded
}

func parseAuditJSONLLines(t *testing.T, body []byte) []store.AuditEntry {
	t.Helper()
	trimmed := strings.TrimSuffix(string(body), "\n")
	if trimmed == "" {
		return []store.AuditEntry{}
	}
	lines := strings.Split(trimmed, "\n")
	entries := make([]store.AuditEntry, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			t.Fatalf("empty JSONL line in %q", body)
		}
		if strings.Contains(line, "\r") {
			t.Fatalf("carriage return in JSONL line %q", line)
		}
		var entry store.AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode JSONL line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestAuditExportDefaultJSONLAndAuditEntry(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{}, base)
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Format(time.RFC3339Nano),
		Actor:        "local",
		Action:       "site.create",
		ResourceType: "site",
		ResourceID:   "site_1",
		RequestID:    "req_1",
		ClientIP:     "127.0.0.1",
		UserAgent:    "seed-agent/1",
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{"password":"jsonl-secret","note":"ROW-CONTENT-MARKER-JSONL"}`),
	})
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Add(time.Minute).Format(time.RFC3339Nano),
		Actor:        "local",
		Action:       "listener.create",
		ResourceType: "listener",
		ResourceID:   "listener_1",
		RequestID:    "req_2",
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{"port":443}`),
	})
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Add(2 * time.Minute).Format(time.RFC3339Nano),
		Actor:        "local",
		Action:       "policy.validate",
		ResourceType: "policy",
		ResourceID:   "site_1",
		RequestID:    "req_3",
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{"safe":"visible"}`),
	})
	env.clock.Advance(3 * time.Minute)

	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs/export",
		"",
		nil,
		"",
		map[string]string{
			"X-Request-ID": "req_export_default",
			"User-Agent":   "export-agent/1",
		},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/x-ndjson" {
		t.Fatalf("Content-Type = %q, want application/x-ndjson", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="audit-logs.jsonl"` {
		t.Fatalf("Content-Disposition = %q", got)
	}

	entries := parseAuditJSONLLines(t, body)
	if len(entries) != 3 {
		t.Fatalf("JSONL entries = %d, want 3: %s", len(entries), body)
	}
	if entries[0].Action != "策略操作" ||
		entries[1].Action != "创建监听器" ||
		entries[2].Action != "创建站点" {
		t.Fatalf("JSONL order = %s, %s, %s", entries[0].Action, entries[1].Action, entries[2].Action)
	}
	if entries[0].ResourceType != "策略" ||
		entries[1].ResourceType != "监听器" ||
		entries[2].ResourceType != "站点" ||
		entries[2].Result != "成功" ||
		!strings.Contains(string(entries[1].Detail), `"端口":443`) ||
		!strings.Contains(string(entries[2].Detail), `"备注"`) ||
		!strings.Contains(string(entries[2].Detail), `"密码"`) ||
		strings.Contains(string(entries[2].Detail), `"password"`) {
		t.Fatalf("JSONL translated entries = %+v", entries)
	}
	if !strings.Contains(string(entries[2].Detail), "[REDACTED]") ||
		strings.Contains(string(entries[2].Detail), "jsonl-secret") {
		t.Fatalf("stored redaction was not preserved: %s", entries[2].Detail)
	}
	if !strings.Contains(string(entries[2].Detail), "ROW-CONTENT-MARKER-JSONL") {
		t.Fatalf("exported row content missing: %s", entries[2].Detail)
	}

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "audit.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs audit.export: %v", err)
	}
	if len(page.AuditLogs) != 1 {
		t.Fatalf("audit.export entries = %+v", page.AuditLogs)
	}
	exportEntry := page.AuditLogs[0]
	if exportEntry.Actor != "local" ||
		exportEntry.ResourceType != "audit" ||
		exportEntry.Result != store.AuditResultSuccess ||
		exportEntry.RequestID != "req_export_default" ||
		exportEntry.UserAgent != "export-agent/1" {
		t.Fatalf("audit.export entry = %+v", exportEntry)
	}
	if strings.Contains(string(exportEntry.Detail), "ROW-CONTENT-MARKER-JSONL") ||
		strings.Contains(string(exportEntry.Detail), "jsonl-secret") {
		t.Fatalf("audit.export detail leaked row contents: %s", exportEntry.Detail)
	}
	var detail map[string]any
	if err := json.Unmarshal(exportEntry.Detail, &detail); err != nil {
		t.Fatalf("decode audit.export detail: %v", err)
	}
	if detail["format"] != "jsonl" ||
		detail["returned"] != float64(3) ||
		detail["has_more"] != false ||
		detail["limit"] != float64(store.DefaultAuditExportLimit) {
		t.Fatalf("audit.export detail = %v", detail)
	}
}

func TestAuditExportCSVQuotingAndInjection(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{}, base)
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Format(time.RFC3339Nano),
		Actor:        "=SUM(A1:A2)",
		Action:       "+action",
		ResourceType: "-res",
		ResourceID:   "@cmd",
		RequestID:    "req,2",
		ClientIP:     "192.0.2.1",
		UserAgent:    `agent,"quoted"`,
		Result:       store.AuditResultFailure,
		ErrorCode:    "conflict",
		BeforeHash:   "before",
		AfterHash:    "after",
		Detail: json.RawMessage(
			`{"password":"csv-secret","note":"ROW-CONTENT-MARKER-CSV","comma":"a,b","quote":"he said \"hi\""}`,
		),
	})
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Add(time.Minute).Format(time.RFC3339Nano),
		Actor:        "attempted",
		Action:       "site.create",
		ResourceType: "site",
		ResourceID:   "site_1",
		RequestID:    "req_1",
		Result:       store.AuditResultFailure,
		ErrorCode:    "invalid_request",
		Detail:       json.RawMessage(`{}`),
	})
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Add(2 * time.Minute).Format(time.RFC3339Nano),
		Actor:        "local",
		Action:       "listener.create",
		ResourceType: "listener",
		ResourceID:   "listener_1",
		RequestID:    "req_3",
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{}`),
	})
	env.clock.Advance(3 * time.Minute)

	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs/export?format=csv",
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
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="audit-logs.csv"` {
		t.Fatalf("Content-Disposition = %q", got)
	}

	raw := string(body)
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("CSV lines = %d, want 4:\n%s", len(lines), raw)
	}
	wantHeader := "id,ts,actor,action,resource_type,resource_id,request_id,client_ip,user_agent,result,error_code,before_hash,after_hash,detail"
	if lines[0] != wantHeader {
		t.Fatalf("CSV header = %q, want %q", lines[0], wantHeader)
	}
	for _, required := range []string{
		`'=SUM(A1:A2)`,
		`'@cmd`,
		`"req,2"`,
		`"agent,""quoted"""`,
		`[REDACTED]`,
		`其他操作`,
		`创建站点`,
		`创建监听器`,
		`内容冲突`,
	} {
		if !strings.Contains(raw, required) {
			t.Fatalf("CSV output missing %q:\n%s", required, raw)
		}
	}
	for _, removedRaw := range []string{`'+action`, `'-res`, "csv-secret"} {
		if strings.Contains(raw, removedRaw) {
			t.Fatalf("CSV output retained raw value %q:\n%s", removedRaw, raw)
		}
	}
	if strings.Contains(raw, "csv-secret") {
		t.Fatalf("CSV output leaked secret:\n%s", raw)
	}

	records, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("CSV records = %d, want 4", len(records))
	}
	if !reflect.DeepEqual(records[0], auditCSVHeader) {
		t.Fatalf("parsed header = %v, want %v", records[0], auditCSVHeader)
	}
	var formulaRecord []string
	for _, record := range records[1:] {
		if len(record) != len(auditCSVHeader) {
			t.Fatalf("CSV record column count = %d, want %d: %v", len(record), len(auditCSVHeader), record)
		}
		if _, err := strconv.ParseInt(record[0], 10, 64); err != nil {
			t.Fatalf("CSV id %q is not an integer", record[0])
		}
		if record[6] == "req,2" {
			formulaRecord = record
		}
	}
	if formulaRecord == nil {
		t.Fatal("formula CSV row not found")
	}
	if formulaRecord[2] != `'=SUM(A1:A2)` ||
		formulaRecord[3] != "其他操作" ||
		formulaRecord[4] != "其他" ||
		formulaRecord[5] != `'@cmd` ||
		formulaRecord[7] != "192.0.2.1" ||
		formulaRecord[8] != `agent,"quoted"` ||
		formulaRecord[9] != "失败" ||
		formulaRecord[10] != "内容冲突" ||
		formulaRecord[11] != "before" ||
		formulaRecord[12] != "after" {
		t.Fatalf("formula CSV row = %v", formulaRecord)
	}
	var formulaDetail map[string]any
	if err := json.Unmarshal([]byte(formulaRecord[13]), &formulaDetail); err != nil {
		t.Fatalf("formula CSV detail is not translated JSON: %q: %v", formulaRecord[13], err)
	}
	if formulaDetail["密码"] != "[REDACTED]" ||
		formulaDetail["备注"] != "ROW-CONTENT-MARKER-CSV" ||
		formulaDetail["comma"] != "a,b" ||
		formulaDetail["quote"] != `he said "hi"` ||
		formulaDetail["password"] != nil {
		t.Fatalf("formula CSV detail = %#v", formulaDetail)
	}

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "audit.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs audit.export: %v", err)
	}
	if len(page.AuditLogs) != 1 {
		t.Fatalf("audit.export entries = %+v", page.AuditLogs)
	}
	if strings.Contains(string(page.AuditLogs[0].Detail), "ROW-CONTENT-MARKER-CSV") ||
		strings.Contains(string(page.AuditLogs[0].Detail), "req,2") {
		t.Fatalf("audit.export detail leaked rows: %s", page.AuditLogs[0].Detail)
	}
	var exportDetail map[string]any
	if err := json.Unmarshal(page.AuditLogs[0].Detail, &exportDetail); err != nil {
		t.Fatalf("decode audit.export detail: %v", err)
	}
	if exportDetail["format"] != "csv" || exportDetail["returned"] != float64(3) {
		t.Fatalf("audit.export detail = %v", exportDetail)
	}
}

func TestAuditExportFiltersLimitBoundsAndCursor(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{}, base)
	seeds := []struct {
		offset  time.Duration
		request string
		actor   string
		action  string
		resType string
		resID   string
		detail  string
		result  string
	}{
		{0, "req_e1", "seed-actor", "site.create", "site", "site_1", `{"marker":"ROW-CONTENT-MARKER"}`, store.AuditResultSuccess},
		{time.Minute, "req_e2", "seed-actor", "site.create", "site", "site_2", `{}`, store.AuditResultFailure},
		{2 * time.Minute, "req_e3", "seed-actor", "listener.create", "listener", "listener_1", `{}`, store.AuditResultSuccess},
		{3 * time.Minute, "req_e4", "other-actor", "site.create", "site", "site_4", `{}`, store.AuditResultSuccess},
		{4 * time.Minute, "req_e5", "seed-actor", "site.create", "site", "site_5", `{}`, store.AuditResultSuccess},
		{5 * time.Minute, "req_e6", "seed-actor", "listener.create", "listener", "listener_2", `{}`, store.AuditResultSuccess},
	}
	for _, seed := range seeds {
		recordAuditForExport(t, env.st, store.AuditEntry{
			TS:           base.Add(seed.offset).Format(time.RFC3339Nano),
			Actor:        seed.actor,
			Action:       seed.action,
			ResourceType: seed.resType,
			ResourceID:   seed.resID,
			RequestID:    seed.request,
			Result:       seed.result,
			Detail:       json.RawMessage(seed.detail),
		})
	}
	env.clock.Advance(6 * time.Minute)

	export := func(rawQuery string) (*http.Response, []byte) {
		t.Helper()
		path := env.ts.URL + "/api/v1/audit-logs/export"
		if rawQuery != "" {
			path += "?" + rawQuery
		}
		return doAPIRequest(t, http.MethodGet, path, "", nil, "", nil)
	}
	requestIDs := func(entries []store.AuditEntry) []string {
		ids := make([]string, 0, len(entries))
		for _, entry := range entries {
			ids = append(ids, entry.RequestID)
		}
		return ids
	}

	// Omitting format defaults to JSONL.
	resp, body := export("actor=seed-actor&limit=1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("default format status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/x-ndjson" {
		t.Fatalf("default format Content-Type = %q", got)
	}
	entries := parseAuditJSONLLines(t, body)
	if got := requestIDs(entries); !reflect.DeepEqual(got, []string{"req_e6"}) {
		t.Fatalf("default export request ids = %v", got)
	}

	// Combined filters.
	resp, body = export("format=jsonl&actor=seed-actor&action=site.create&resource_type=site")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered status = %d, body = %s", resp.StatusCode, body)
	}
	entries = parseAuditJSONLLines(t, body)
	if got := requestIDs(entries); !reflect.DeepEqual(got, []string{"req_e5", "req_e2", "req_e1"}) {
		t.Fatalf("filtered request ids = %v", got)
	}

	// Time range is inclusive and excludes other actors.
	rangeValues := url.Values{
		"format": {"jsonl"},
		"actor":  {"seed-actor"},
		"from":   {base.Add(time.Minute).Format(time.RFC3339Nano)},
		"to":     {base.Add(4 * time.Minute).Format(time.RFC3339Nano)},
	}
	resp, body = export(rangeValues.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("range status = %d, body = %s", resp.StatusCode, body)
	}
	entries = parseAuditJSONLLines(t, body)
	if got := requestIDs(entries); !reflect.DeepEqual(got, []string{"req_e5", "req_e3", "req_e2"}) {
		t.Fatalf("range request ids = %v", got)
	}

	// The export cap accepts 10000 and the default 1000 is used when limit is
	// omitted.
	resp, body = export("format=jsonl&actor=seed-actor&limit=10000")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit=10000 status = %d, body = %s", resp.StatusCode, body)
	}
	if got := len(parseAuditJSONLLines(t, body)); got != 5 {
		t.Fatalf("limit=10000 returned %d, want 5", got)
	}

	// Limit truncation only returns the requested number of rows.
	resp, body = export("format=jsonl&actor=seed-actor&limit=2")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("limit=2 status = %d, body = %s", resp.StatusCode, body)
	}
	entries = parseAuditJSONLLines(t, body)
	if got := requestIDs(entries); !reflect.DeepEqual(got, []string{"req_e6", "req_e5"}) {
		t.Fatalf("truncated request ids = %v", got)
	}

	// Cursor pagination works with the shared list cursor encoding.
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs?actor=seed-actor&limit=2",
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list cursor status = %d, body = %s", resp.StatusCode, body)
	}
	var page store.AuditPage
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode list page: %v", err)
	}
	if !page.HasMore || page.NextCursor == "" {
		t.Fatalf("list first page = %+v, want next cursor", page)
	}
	cursorQuery := url.Values{
		"format": {"jsonl"},
		"actor":  {"seed-actor"},
		"limit":  {"2"},
		"cursor": {page.NextCursor},
	}
	resp, body = export(cursorQuery.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cursor export status = %d, body = %s", resp.StatusCode, body)
	}
	entries = parseAuditJSONLLines(t, body)
	if got := requestIDs(entries); !reflect.DeepEqual(got, []string{"req_e3", "req_e2"}) {
		t.Fatalf("cursor export request ids = %v", got)
	}

	// Every successful export appends audit.export with filter metadata and
	// returned count, never exported row contents.
	exportPage, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "audit.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs audit.export: %v", err)
	}
	if len(exportPage.AuditLogs) != 6 {
		t.Fatalf("audit.export count = %d, want 6", len(exportPage.AuditLogs))
	}
	var sawFilteredDetail, sawLimitDetail bool
	for _, entry := range exportPage.AuditLogs {
		encoded := string(entry.Detail)
		if strings.Contains(encoded, "ROW-CONTENT-MARKER") ||
			strings.Contains(encoded, "req_e") {
			t.Fatalf("audit.export detail leaked rows: %s", encoded)
		}
		var detail map[string]any
		if err := json.Unmarshal(entry.Detail, &detail); err != nil {
			t.Fatalf("decode audit.export detail: %v", err)
		}
		if detail["format"] != "jsonl" {
			t.Fatalf("audit.export format = %v", detail["format"])
		}
		if detail["returned"] == float64(3) &&
			detail["action"] == "site.create" &&
			detail["resource_type"] == "site" &&
			detail["actor"] == "seed-actor" {
			sawFilteredDetail = true
		}
		if detail["limit"] == float64(10000) && detail["returned"] == float64(5) {
			sawLimitDetail = true
		}
	}
	if !sawFilteredDetail || !sawLimitDetail {
		t.Fatalf("audit.export details missing expected metadata: %+v", exportPage.AuditLogs)
	}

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
		"action=site.create&action=site.create",
		"action=",
		"from=not-a-time",
		"from=" + url.QueryEscape(base.Add(5*time.Minute).Format(time.RFC3339Nano)) +
			"&to=" + url.QueryEscape(base.Add(time.Minute).Format(time.RFC3339Nano)),
		"cursor=not-a-cursor",
	}
	for _, rawQuery := range badQueries {
		resp, body = export(rawQuery)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("export?%s status = %d, body = %s", rawQuery, resp.StatusCode, body)
		}
		if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
			t.Fatalf("export?%s Content-Type = %q", rawQuery, got)
		}
	}
}

func TestAuditExportAuthRequirementAndCSRF(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	env := newAuthTestEnv(t, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "export-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 3,
		LockoutDuration:   5 * time.Minute,
	}, base)
	recordAuditForExport(t, env.st, store.AuditEntry{
		TS:           base.Format(time.RFC3339Nano),
		Actor:        "local",
		Action:       "site.create",
		ResourceType: "site",
		ResourceID:   "site_auth_export",
		RequestID:    "req_seed",
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{}`),
	})
	env.clock.Advance(time.Minute)

	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs/export",
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, body = %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("unauthenticated Content-Type = %q", got)
	}

	cookie, session := loginAs(t, env.ts.URL, "admin", "export-pass")
	env.clock.Advance(time.Minute)
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/audit-logs/export?format=jsonl",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated status = %d, body = %s", resp.StatusCode, body)
	}
	entries := parseAuditJSONLLines(t, body)
	if len(entries) != 2 {
		t.Fatalf("authenticated export entries = %d, want 2", len(entries))
	}
	if strings.Contains(string(body), "export-pass") || strings.Contains(string(body), cookie.Value) {
		t.Fatalf("export leaked auth secret: %s", body)
	}

	page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "audit.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs audit.export: %v", err)
	}
	if len(page.AuditLogs) != 1 || page.AuditLogs[0].Actor != "admin" ||
		page.AuditLogs[0].Result != store.AuditResultSuccess {
		t.Fatalf("audit.export entries = %+v", page.AuditLogs)
	}
	var detail map[string]any
	if err := json.Unmarshal(page.AuditLogs[0].Detail, &detail); err != nil {
		t.Fatalf("decode audit.export detail: %v", err)
	}
	if detail["returned"] != float64(2) || detail["format"] != "jsonl" {
		t.Fatalf("audit.export detail = %v", detail)
	}

	// Auth and CSRF middleware still run before the method check.
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/audit-logs/export",
		"",
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/audit-logs/export",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/audit-logs/export",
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

	page, err = env.st.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "audit.export",
		Limit:  200,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs audit.export after writes: %v", err)
	}
	if len(page.AuditLogs) != 1 {
		t.Fatalf("rejected export writes appended audit.export entries: %+v", page.AuditLogs)
	}
}

func TestAuditExportMethodsAndUnavailability(t *testing.T) {
	t.Parallel()

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

	t.Run("non-GET methods", func(t *testing.T) {
		t.Parallel()
		env := newAuthTestEnv(t, AuthOptions{}, base)
		for _, method := range []string{
			http.MethodPost,
			http.MethodPut,
			http.MethodPatch,
			http.MethodDelete,
		} {
			resp, body := doAPIRequest(
				t,
				method,
				env.ts.URL+"/api/v1/audit-logs/export",
				"",
				nil,
				"",
				nil,
			)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s status = %d, body = %s", method, resp.StatusCode, body)
			}
			if got := resp.Header.Get("Allow"); got != http.MethodGet {
				t.Fatalf("%s Allow = %q, want GET", method, got)
			}
			if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
				t.Fatalf("%s Content-Type = %q", method, got)
			}
		}
		page, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Limit: 200})
		if err != nil {
			t.Fatalf("QueryAuditLogs: %v", err)
		}
		if len(page.AuditLogs) != 0 {
			t.Fatalf("rejected export methods appended audit entries: %+v", page.AuditLogs)
		}
	})

	t.Run("audit store unavailable", func(t *testing.T) {
		t.Parallel()
		env := newAuthTestEnv(t, AuthOptions{}, base)
		if err := env.st.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}
		resp, body := doAPIRequest(
			t,
			http.MethodGet,
			env.ts.URL+"/api/v1/audit-logs/export",
			"",
			nil,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("unavailable status = %d, body = %s", resp.StatusCode, body)
		}
		if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
			t.Fatalf("unavailable Content-Type = %q", got)
		}
		problem := decodeProblem(t, body)
		if problem.Status != http.StatusServiceUnavailable ||
			!strings.Contains(problem.Detail, "不可用") {
			t.Fatalf("problem = %+v", problem)
		}
	})
}
