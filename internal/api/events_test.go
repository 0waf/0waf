package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
)

func TestEventQueryAPI(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	evidenced := withAPIEventEvidence(apiTestEvent(
		"evt_api_01", "site_a", base, "block", "r1", "attack",
	))
	exceptionEvidenced := withAPIEventEvidence(apiTestEvent(
		"evt_api_04", "site_a", base.Add(3*time.Minute), "block", "r1", "waf_exception_hit",
	))
	allowlistEvent := apiTestEvent(
		"evt_api_allowlist", "site_a", base.Add(4*time.Minute), "allow", "", "attack",
	)
	allowlistEvent.Stage = "allowlist"
	dbPath := seedAPIEventStore(t,
		evidenced,
		apiTestEvent("evt_api_02", "site_a", base.Add(time.Minute), "allow", "r2", "request"),
		apiTestEvent("evt_api_03", "site_b", base.Add(2*time.Minute), "block", "r1", "attack"),
		exceptionEvidenced,
		apiTestEvent("evt_api_05", "site_a", base.Add(3*time.Minute), "block", "r1", "attack"),
		allowlistEvent,
	)
	ts := newEventTestServer(t, dbPath)

	status, page, rawPage := getEventPage(t, ts, "/api/v1/events")
	if status != http.StatusOK {
		t.Fatalf("GET events status = %d", status)
	}
	assertAPIEventIDs(t, page.Events, "evt_api_05", "evt_api_04", "evt_api_03", "evt_api_02", "evt_api_01")
	if page.Total != 5 {
		t.Fatalf("default page total = %d, want 5", page.Total)
	}
	if page.HasMore || page.NextCursor != "" {
		t.Fatalf("default page = %+v, want no more", page)
	}
	for _, secret := range []string{
		"QUERY_SECRET", "REF_SECRET", "AUTH_SECRET", "COOKIE_SECRET",
		"API_KEY_SECRET", "BODY_SECRET",
	} {
		if strings.Contains(string(rawPage), secret) {
			t.Fatalf("event list leaked %q: %s", secret, rawPage)
		}
	}
	listed := page.Events[len(page.Events)-1]
	if listed.Request == nil || listed.Request.Query != "x=1&token=[REDACTED]&q=keep" ||
		len(listed.Hits) != 1 || listed.Hits[0].Offset == nil ||
		*listed.Hits[0].Offset != 17 || listed.Hits[0].MatchedText == "" {
		t.Fatalf("event list missing/unsafe request evidence: %+v", listed)
	}

	status, first, _ := getEventPage(t, ts, "/api/v1/events?limit=2")
	if status != http.StatusOK {
		t.Fatalf("first page status = %d", status)
	}
	assertAPIEventIDs(t, first.Events, "evt_api_05", "evt_api_04")
	if first.Total != 5 {
		t.Fatalf("first page total = %d, want 5", first.Total)
	}
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first page = %+v, want next cursor", first)
	}
	cursorQuery := url.Values{"limit": {"2"}, "cursor": {first.NextCursor}}
	status, second, _ := getEventPage(t, ts, "/api/v1/events?"+cursorQuery.Encode())
	if status != http.StatusOK {
		t.Fatalf("second page status = %d", status)
	}
	assertAPIEventIDs(t, second.Events, "evt_api_03", "evt_api_02")
	if second.Total != 5 {
		t.Fatalf("second page total = %d, want 5", second.Total)
	}
	if !second.HasMore || second.NextCursor == "" {
		t.Fatalf("second page = %+v, want next cursor", second)
	}
	cursorQuery.Set("cursor", second.NextCursor)
	status, last, _ := getEventPage(t, ts, "/api/v1/events?"+cursorQuery.Encode())
	if status != http.StatusOK {
		t.Fatalf("last page status = %d", status)
	}
	assertAPIEventIDs(t, last.Events, "evt_api_01")
	if last.Total != 5 {
		t.Fatalf("last page total = %d, want 5", last.Total)
	}
	if last.HasMore || last.NextCursor != "" {
		t.Fatalf("last page = %+v, want no more", last)
	}

	tests := []struct {
		name string
		path string
		want []string
	}{
		{
			name: "site filter",
			path: "/api/v1/events?site_id=site_a",
			want: []string{"evt_api_05", "evt_api_04", "evt_api_02", "evt_api_01"},
		},
		{
			name: "combined filters",
			path: "/api/v1/events?site_id=site_a&action=block&rule_id=r1&event_type=attack",
			want: []string{"evt_api_05", "evt_api_01"},
		},
		{
			name: "time range",
			path: "/api/v1/events?from=2026-12-14T10%3A01%3A00Z&to=2026-12-14T10%3A03%3A00Z",
			want: []string{"evt_api_03", "evt_api_02"},
		},
		{
			name: "event id filter",
			path: "/api/v1/events?event_id=evt_api_03",
			want: []string{"evt_api_03"},
		},
		{
			name: "site endpoint",
			path: "/api/v1/sites/site_a/events",
			want: []string{"evt_api_05", "evt_api_04", "evt_api_02", "evt_api_01"},
		},
		{
			name: "site endpoint filters",
			path: "/api/v1/sites/site_a/events?action=block&event_type=waf_exception_hit",
			want: []string{"evt_api_04"},
		},
		{
			name: "no match",
			path: "/api/v1/events?rule_id=missing",
			want: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, page, _ := getEventPage(t, ts, test.path)
			if status != http.StatusOK {
				t.Fatalf("status = %d", status)
			}
			assertAPIEventIDs(t, page.Events, test.want...)
			if page.Total != int64(len(test.want)) {
				t.Fatalf("page total = %d, want %d", page.Total, len(test.want))
			}
			if page.Events == nil {
				t.Fatal("events must be an empty array, not null")
			}
		})
	}

	status, raw := getAPIResponse(t, ts, "/api/v1/events/evt_api_04")
	if status != http.StatusOK {
		t.Fatalf("GET event status = %d", status)
	}
	var event logd.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatalf("decode event detail: %v", err)
	}
	if event.EventID != "evt_api_04" || event.SiteID != "site_a" ||
		event.EventType != "waf_exception_hit" {
		t.Fatalf("event detail = %+v", event)
	}
	if len(event.Hits) != 1 || len(event.Hits[0].DecodePath) != 1 ||
		event.Hits[0].DecodePath[0] != "url" {
		t.Fatalf("event detail hits = %+v", event.Hits)
	}
	for _, removed := range []string{"request_sample", "deployment_id"} {
		if strings.Contains(string(raw), `"`+removed+`"`) {
			t.Fatalf("event detail exposed removed field %q", removed)
		}
	}
	if event.Request == nil {
		t.Fatal("event detail omitted request context")
	}
	if event.Request.Scheme != "https" || event.Request.HTTPVersion != "1.1" ||
		event.Request.Method != "POST" || event.Request.Host != "shop.example" ||
		event.Request.Query != "x=1&token=[REDACTED]&q=keep" ||
		event.Request.BodyExcerpt != "user=bob&password=[REDACTED]&q=union%20select" ||
		event.Request.BodyBytes != 321 || !event.Request.BodyTruncated {
		t.Fatalf("event detail request = %+v", event.Request)
	}
	for _, header := range event.Request.Headers {
		switch strings.ToLower(header.Name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			t.Fatalf("event detail retained sensitive header %+v", header)
		}
	}
	if len(event.Request.Headers) != 3 {
		t.Fatalf("event detail request headers = %+v", event.Request.Headers)
	}
	if len(event.Hits) != 1 || event.Hits[0].Offset == nil ||
		*event.Hits[0].Offset != 17 ||
		event.Hits[0].MatchedText != "1 union select password=[REDACTED]" {
		t.Fatalf("event detail hit evidence = %+v", event.Hits)
	}
	for _, secret := range []string{
		"QUERY_SECRET", "REF_SECRET", "AUTH_SECRET", "COOKIE_SECRET",
		"API_KEY_SECRET", "BODY_SECRET",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("event detail leaked %q: %s", secret, raw)
		}
	}
	for _, sensitiveName := range []string{
		"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie",
		"X-Api-Key", "X-Auth-Token",
	} {
		if strings.Contains(string(raw), sensitiveName) {
			t.Fatalf("event detail exposed sensitive header %q: %s", sensitiveName, raw)
		}
	}
}

func TestEventQueryAPIValidation(t *testing.T) {
	dbPath := seedAPIEventStore(t,
		apiTestEvent(
			"evt_api_01",
			"site_a",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
	)
	ts := newEventTestServer(t, dbPath)

	paths := []string{
		"/api/v1/events?unknown=1",
		"/api/v1/events?limit=0",
		"/api/v1/events?limit=201",
		"/api/v1/events?limit=abc",
		"/api/v1/events?limit=1&limit=2",
		"/api/v1/events?limit=",
		"/api/v1/events?cursor=not-base64",
		"/api/v1/events?from=yesterday",
		"/api/v1/events?from=2026-12-14T10%3A02%3A00Z&to=2026-12-14T10%3A01%3A00Z",
		"/api/v1/events?action=delete",
		"/api/v1/events?site_id=..%2Fsite",
		"/api/v1/events?site_id=",
		"/api/v1/events?rule_id=bad%2Frule",
		"/api/v1/events?rule_id=",
		"/api/v1/events?event_type=bad%20event",
		"/api/v1/events?event_type=",
		"/api/v1/events?event_id=bad%2Fid",
		"/api/v1/events?event_id=",
		"/api/v1/events?id=bad%2Fid",
		"/api/v1/events?id=",
		"/api/v1/events?id=evt_api_01&event_id=evt_api_01",
		"/api/v1/events?stage=WAF_COMMON",
		"/api/v1/events?stage=",
		"/api/v1/events?stage=bad%20stage",
		"/api/v1/events?stage=" + strings.Repeat("a", 65),
		"/api/v1/events?family=SQLI",
		"/api/v1/events?family=",
		"/api/v1/events?family=bad%2Ffamily",
		"/api/v1/events?family=" + strings.Repeat("a", 65),
		"/api/v1/events?client_ip=999.1.1.1",
		"/api/v1/events?client_ip=not-an-ip",
		"/api/v1/events?client_ip=",
		"/api/v1/events?request_id=bad%2Fid",
		"/api/v1/events?request_id=",
		"/api/v1/events?request_id=" + strings.Repeat("r", 129),
		"/api/v1/sites/site_a/events?site_id=site_b",
		"/api/v1/sites/site_a/events?client_ip=not-an-ip",
		"/api/v1/sites/site_a/events?stage=WAF_COMMON",
		"/api/v1/events/evt_api_01?limit=1",
		"/api/v1/events/bad!id",
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			status, raw := getAPIResponse(t, ts, path)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", status, raw)
			}
			var problem problemResponse
			if err := json.Unmarshal(raw, &problem); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if problem.Status != http.StatusBadRequest {
				t.Fatalf("problem = %+v", problem)
			}
		})
	}

	handler := ts.Config.Handler
	request := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	request.URL.RawQuery = "%zz"
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("malformed query status = %d, body = %s", recorder.Code, recorder.Body)
	}
}

func TestEventQueryAPIUnknownAndMethods(t *testing.T) {
	dbPath := seedAPIEventStore(t,
		apiTestEvent(
			"evt_api_01",
			"site_a",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
	)
	ts := newEventTestServer(t, dbPath)

	status, raw := getAPIResponse(t, ts, "/api/v1/events/evt_missing")
	if status != http.StatusNotFound {
		t.Fatalf("unknown event status = %d, body = %s", status, raw)
	}

	for _, path := range []string{
		"/api/v1/events",
		"/api/v1/events/evt_api_01",
		"/api/v1/sites/site_a/events",
		"/api/v1/events/export",
		"/api/v1/events/stats",
		"/api/v1/sites/site_a/events/export",
		"/api/v1/sites/site_a/events/stats",
	} {
		resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		if resp.StatusCode != http.StatusMethodNotAllowed {
			resp.Body.Close()
			t.Fatalf("POST %s status = %d, want 405", path, resp.StatusCode)
		}
		if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
			resp.Body.Close()
			t.Fatalf("POST %s Allow = %q", path, allow)
		}
		resp.Body.Close()
	}
}

func TestEventQueryAPIUnavailable(t *testing.T) {
	t.Run("not configured", func(t *testing.T) {
		ts := newEventTestServer(t, "")
		assertEventEndpointsUnavailable(t, ts)

		status, raw := getAPIResponse(t, ts, "/api/v1/system/status")
		if status != http.StatusOK {
			t.Fatalf("system status = %d", status)
		}
		var body systemStatusResponse
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode system status: %v", err)
		}
		if body.Events.Status != "unavailable" ||
			!strings.Contains(body.Events.Detail, "not configured") {
			t.Fatalf("events status = %+v", body.Events)
		}
	})

	t.Run("missing database", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "missing.db")
		ts := newEventTestServer(t, dbPath)
		assertEventEndpointsUnavailable(t, ts)
		if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
			t.Fatalf("missing event database was created: %v", err)
		}

		status, raw := getAPIResponse(t, ts, "/api/v1/system/status")
		if status != http.StatusOK {
			t.Fatalf("system status = %d", status)
		}
		if strings.Contains(string(raw), dbPath) {
			t.Fatalf("system status exposed the event database path: %s", raw)
		}
		var body systemStatusResponse
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode system status: %v", err)
		}
		if body.Events.Status != "unavailable" ||
			!strings.Contains(body.Events.Detail, "unavailable") {
			t.Fatalf("events status = %+v", body.Events)
		}
	})
}

func TestEventQueryAPIAvailabilityAndReadOnly(t *testing.T) {
	dbPath := seedAPIEventStore(t,
		apiTestEvent(
			"evt_api_01",
			"site_a",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
	)
	before := hashAPITestFile(t, dbPath)
	ts := newEventTestServer(t, dbPath)

	status, raw := getAPIResponse(t, ts, "/api/v1/system/status")
	if status != http.StatusOK {
		t.Fatalf("system status = %d", status)
	}
	var body systemStatusResponse
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	if body.Events.Status != "ok" {
		t.Fatalf("events status = %+v", body.Events)
	}
	if strings.Contains(string(raw), dbPath) {
		t.Fatalf("system status exposed the event database path: %s", raw)
	}

	for _, path := range []string{
		"/api/v1/events",
		"/api/v1/events?site_id=site_a&limit=10",
		"/api/v1/events/evt_api_01",
		"/api/v1/sites/site_a/events",
		"/api/v1/events/export",
		"/api/v1/events/stats",
		"/api/v1/sites/site_a/events/export",
		"/api/v1/sites/site_a/events/stats",
	} {
		status, raw := getAPIResponse(t, ts, path)
		if status != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", path, status, raw)
		}
	}

	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("event database changed after API queries")
	}
}

func TestEventQueryAPISiteScoping(t *testing.T) {
	dbPath := seedAPIEventStore(t,
		apiTestEvent(
			"evt_api_01",
			"site_a",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
		apiTestEvent(
			"evt_api_02",
			"site_b",
			time.Date(2026, 12, 14, 10, 1, 0, 0, time.UTC),
			"block", "r1", "attack",
		),
	)
	ts := newEventTestServer(t, dbPath)

	status, page, _ := getEventPage(t, ts, "/api/v1/sites/site_a/events")
	if status != http.StatusOK {
		t.Fatalf("site events status = %d", status)
	}
	assertAPIEventIDs(t, page.Events, "evt_api_01")
	for _, event := range page.Events {
		if event.SiteID != "site_a" {
			t.Fatalf("site endpoint leaked event from %q", event.SiteID)
		}
	}

	status, page, _ = getEventPage(t, ts, "/api/v1/events?site_id=site_a")
	if status != http.StatusOK {
		t.Fatalf("filtered events status = %d", status)
	}
	assertAPIEventIDs(t, page.Events, "evt_api_01")
	for _, event := range page.Events {
		if event.SiteID != "site_a" {
			t.Fatalf("site filter leaked event from %q", event.SiteID)
		}
	}
}

func assertEventEndpointsUnavailable(t *testing.T, ts *httptest.Server) {
	t.Helper()
	for _, path := range []string{
		"/api/v1/events",
		"/api/v1/events/evt_api_01",
		"/api/v1/events/export",
		"/api/v1/events/stats",
		"/api/v1/sites/site_a/events",
		"/api/v1/sites/site_a/events/export",
		"/api/v1/sites/site_a/events/stats",
	} {
		status, raw := getAPIResponse(t, ts, path)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("GET %s status = %d, body = %s", path, status, raw)
		}
		var problem problemResponse
		if err := json.Unmarshal(raw, &problem); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		if problem.Status != http.StatusServiceUnavailable ||
			!strings.Contains(problem.Detail, "不可用") {
			t.Fatalf("problem = %+v", problem)
		}
	}
}

func TestEventQueryAPIExtendedFiltersAndPagination(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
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
	evtExt02 := apiTestEvent("evt_ext_02", "site_a", base.Add(time.Minute), "allow", "r2", "attack")
	evtExt02.WouldBlock = true
	dbPath := seedAPIEventStore(t,
		withFields(
			apiTestEvent("evt_ext_01", "site_a", base, "block", "r1", "attack"),
			"waf_common", "sqli", "203.0.113.9", "req_api_ext_01",
		),
		withFields(evtExt02, "waf_vuln", "xss", "2001:db8::1", "req_api_ext_02"),
		withFields(
			apiTestEvent("evt_ext_03", "site_b", base.Add(2*time.Minute), "block", "r1", "request"),
			"http", "sqli", "203.0.113.9", "req_api_ext_03",
		),
		withFields(
			apiTestEvent("evt_ext_04", "site_a", base.Add(2*time.Minute), "block", "r1", "attack"),
			"waf_common", "xss", "203.0.113.10", "req_api_ext_04",
		),
	)
	ts := newEventTestServer(t, dbPath)

	tests := []struct {
		name string
		path string
		want []string
	}{
		{
			name: "stage",
			path: "/api/v1/events?stage=waf_common",
			want: []string{"evt_ext_04", "evt_ext_01"},
		},
		{
			name: "family",
			path: "/api/v1/events?family=xss",
			want: []string{"evt_ext_04", "evt_ext_02"},
		},
		{
			name: "client ip ipv4",
			path: "/api/v1/events?client_ip=203.0.113.9",
			want: []string{"evt_ext_03", "evt_ext_01"},
		},
		{
			name: "client ip ipv6 canonicalized",
			path: "/api/v1/events?client_ip=2001%3A0db8%3A%3A1",
			want: []string{"evt_ext_02"},
		},
		{
			name: "request id",
			path: "/api/v1/events?request_id=req_api_ext_04",
			want: []string{"evt_ext_04"},
		},
		{
			name: "action observe",
			path: "/api/v1/events?action=observe",
			want: []string{"evt_ext_02"},
		},
		{
			name: "action allow excludes observe",
			path: "/api/v1/events?action=allow",
			want: nil,
		},
		{
			name: "combined",
			path: "/api/v1/events?site_id=site_a&action=block&stage=waf_common" +
				"&family=sqli&client_ip=203.0.113.9&request_id=req_api_ext_01",
			want: []string{"evt_ext_01"},
		},
		{
			name: "site endpoint",
			path: "/api/v1/sites/site_a/events?stage=waf_common&family=xss",
			want: []string{"evt_ext_04"},
		},
		{
			name: "no match",
			path: "/api/v1/events?request_id=req_missing&client_ip=198.51.100.1",
			want: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, page, raw := getEventPage(t, ts, test.path)
			if status != http.StatusOK {
				t.Fatalf("status = %d, body = %s", status, raw)
			}
			assertAPIEventIDs(t, page.Events, test.want...)
			if page.Events == nil {
				t.Fatal("events must be an empty array, not null")
			}
		})
	}

	status, first, raw := getEventPage(t, ts, "/api/v1/events?stage=waf_common&limit=1")
	if status != http.StatusOK {
		t.Fatalf("first filtered page status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, first.Events, "evt_ext_04")
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first filtered page = %+v, want next cursor", first)
	}
	cursorQuery := url.Values{
		"stage":  {"waf_common"},
		"limit":  {"1"},
		"cursor": {first.NextCursor},
	}
	status, second, raw := getEventPage(t, ts, "/api/v1/events?"+cursorQuery.Encode())
	if status != http.StatusOK {
		t.Fatalf("second filtered page status = %d, body = %s", status, raw)
	}
	assertAPIEventIDs(t, second.Events, "evt_ext_01")
	if second.HasMore || second.NextCursor != "" {
		t.Fatalf("second filtered page = %+v, want no more", second)
	}
}

func newEventTestServer(t *testing.T, eventDatabase string) *httptest.Server {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})

	ts := httptest.NewServer(NewWithOptions(st, nil, Options{
		Events: EventQueryOptions{Database: eventDatabase},
	}))
	t.Cleanup(ts.Close)
	return ts
}

func seedAPIEventStore(t *testing.T, events ...logd.Event) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "events.db")
	seedAPIEventStoreAt(t, dbPath, events...)
	return dbPath
}

func seedAPIEventStoreAt(t *testing.T, dbPath string, events ...logd.Event) {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "events.sock")

	srv, err := logd.Listen(logd.Options{
		SocketPath:            socketPath,
		EventDBPath:           dbPath,
		QueueCapacity:         len(events) + 1,
		RequestSamples:        true,
		MaxRequestSampleBytes: logd.MaxRequestSampleBytes,
	})
	if err != nil {
		t.Fatalf("logd.Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx)
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := srv.Close(); err != nil {
			t.Errorf("close logd: %v", err)
		}
		if err := <-serveDone; err != nil {
			t.Errorf("serve logd: %v", err)
		}
	}
	t.Cleanup(stop)

	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socketPath, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial logd socket: %v", err)
	}
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil {
			conn.Close()
			t.Fatalf("marshal event %s: %v", event.EventID, err)
		}
		if _, err := conn.Write(data); err != nil {
			conn.Close()
			t.Fatalf("write event %s: %v", event.EventID, err)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close event socket: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for srv.Stats().Persisted+srv.Stats().AllowlistIgnored < uint64(len(events)) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out persisting events: %+v", srv.Stats())
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
}

func apiTestEvent(
	id string,
	siteID string,
	ts time.Time,
	action string,
	ruleID string,
	eventType string,
) logd.Event {
	return logd.Event{
		SchemaVersion:  logd.SchemaVersion,
		EventID:        id,
		Timestamp:      ts.UTC().Format(time.RFC3339Nano),
		EventType:      eventType,
		RequestID:      "req_" + id,
		SiteID:         siteID,
		PolicyRevision: 3,
		Action:         action,
		Status:         403,
		Stage:          "waf_common",
		RuleID:         ruleID,
		Family:         "sqli",
		Field:          "query",
		Confidence:     "high",
		BytesInspected: 123,
		DecodePath:     []string{"url"},
		Hits: []logd.Hit{{
			RuleID:     ruleID,
			Family:     "sqli",
			Confidence: "high",
			Field:      "query",
			Stage:      "waf_common",
			DecodePath: []string{"url"},
		}},
		DecisionReason: "test",
	}
}

func withAPIEventEvidence(event logd.Event) logd.Event {
	contentLength := int64(321)
	offset := int64(17)
	event.Host = "shop.example"
	event.Method = "POST"
	event.Path = "/api/login"
	event.Request = &logd.Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "POST",
		Host:          "shop.example",
		Path:          "/api/login",
		Query:         "x=1&token=QUERY_SECRET&q=keep",
		UserAgent:     "api-event-agent/1",
		Referer:       "https://example.test/ref?token=REF_SECRET&view=1",
		ContentType:   "application/json",
		ContentLength: &contentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		Headers: []logd.RequestHeader{
			{Name: "Host", Value: "shop.example"},
			{Name: "User-Agent", Value: "api-event-agent/1"},
			{Name: "Authorization", Value: "Bearer AUTH_SECRET"},
			{Name: "Cookie", Value: "sid=COOKIE_SECRET"},
			{Name: "X-Api-Key", Value: "API_KEY_SECRET"},
			{Name: "Accept", Value: "*/*"},
		},
		BodyExcerpt:   "user=bob&password=BODY_SECRET&q=union%20select",
		BodyBytes:     321,
		BodyTruncated: true,
	}
	if len(event.Hits) != 0 {
		event.Hits[0].Offset = &offset
		event.Hits[0].MatchedText = "1 union select password=BODY_SECRET"
	}
	return event
}

func getEventPage(t *testing.T, ts *httptest.Server, path string) (int, logd.EventPage, []byte) {
	t.Helper()
	status, raw := getAPIResponse(t, ts, path)
	var page logd.EventPage
	if status == http.StatusOK {
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatalf("decode event page: %v", err)
		}
	}
	return status, page, raw
}

func getAPIResponse(t *testing.T, ts *httptest.Server, path string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(ts.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read GET %s: %v", path, err)
	}
	return resp.StatusCode, body
}

func assertAPIEventIDs(t *testing.T, events []logd.Event, want ...string) {
	t.Helper()
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", apiEventIDs(events), want)
	}
	for index, event := range events {
		if event.EventID != want[index] {
			t.Fatalf("events = %v, want %v", apiEventIDs(events), want)
		}
	}
}

func apiEventIDs(events []logd.Event) []string {
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.EventID)
	}
	return ids
}

func hashAPITestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
