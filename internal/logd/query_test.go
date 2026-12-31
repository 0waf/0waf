package logd

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventReaderFiltersPaginationAndOrdering(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	path := seedQueryEventStore(t,
		queryTestEvent("evt_query_01", base, "site_a", "block", "r1", "attack"),
		queryTestEvent("evt_query_02", base.Add(time.Minute), "site_a", "allow", "r2", "request"),
		queryTestEvent("evt_query_03", base.Add(2*time.Minute), "site_b", "block", "r1", "attack"),
		queryTestEvent("evt_query_04", base.Add(3*time.Minute), "site_a", "block", "r1", "attack"),
		queryTestEvent("evt_query_05", base.Add(3*time.Minute), "site_a", "block", "r1", "attack"),
	)

	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()
	ctx := t.Context()

	first, err := reader.QueryEvents(ctx, EventQuery{Limit: 2})
	if err != nil {
		t.Fatalf("QueryEvents first page: %v", err)
	}
	assertEventIDs(t, first.Events, "evt_query_05", "evt_query_04")
	if first.Total != 5 {
		t.Fatalf("first page total = %d, want 5", first.Total)
	}
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first page = %+v, want more and next cursor", first)
	}

	second, err := reader.QueryEvents(ctx, EventQuery{Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatalf("QueryEvents second page: %v", err)
	}
	assertEventIDs(t, second.Events, "evt_query_03", "evt_query_02")
	if second.Total != 5 {
		t.Fatalf("second page total = %d, want 5", second.Total)
	}
	if !second.HasMore || second.NextCursor == "" {
		t.Fatalf("second page = %+v, want more and next cursor", second)
	}

	last, err := reader.QueryEvents(ctx, EventQuery{Limit: 2, Cursor: second.NextCursor})
	if err != nil {
		t.Fatalf("QueryEvents last page: %v", err)
	}
	assertEventIDs(t, last.Events, "evt_query_01")
	if last.Total != 5 {
		t.Fatalf("last page total = %d, want 5", last.Total)
	}
	if last.HasMore || last.NextCursor != "" {
		t.Fatalf("last page = %+v, want no more", last)
	}

	tests := []struct {
		name  string
		query EventQuery
		want  []string
	}{
		{
			name:  "site",
			query: EventQuery{SiteID: "site_a"},
			want:  []string{"evt_query_05", "evt_query_04", "evt_query_02", "evt_query_01"},
		},
		{
			name:  "action",
			query: EventQuery{Action: "block"},
			want:  []string{"evt_query_05", "evt_query_04", "evt_query_03", "evt_query_01"},
		},
		{
			name:  "rule",
			query: EventQuery{RuleID: "r2"},
			want:  []string{"evt_query_02"},
		},
		{
			name:  "event type",
			query: EventQuery{EventType: "request"},
			want:  []string{"evt_query_02"},
		},
		{
			name:  "event id",
			query: EventQuery{EventID: "evt_query_03"},
			want:  []string{"evt_query_03"},
		},
		{
			name: "time range",
			query: EventQuery{
				From: base.Add(time.Minute),
				To:   base.Add(3 * time.Minute),
			},
			want: []string{"evt_query_03", "evt_query_02"},
		},
		{
			name:  "combined",
			query: EventQuery{SiteID: "site_a", Action: "block", RuleID: "r1", EventType: "attack"},
			want:  []string{"evt_query_05", "evt_query_04", "evt_query_01"},
		},
		{
			name:  "no match",
			query: EventQuery{SiteID: "site_a", RuleID: "missing"},
			want:  nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			page, err := reader.QueryEvents(ctx, test.query)
			if err != nil {
				t.Fatalf("QueryEvents: %v", err)
			}
			assertEventIDs(t, page.Events, test.want...)
			if page.Total != int64(len(test.want)) {
				t.Fatalf("page total = %d, want %d", page.Total, len(test.want))
			}
			if page.HasMore {
				t.Fatalf("page = %+v, want no more", page)
			}
			if page.Events == nil {
				t.Fatal("events must be an empty array, not null")
			}
		})
	}
}

func TestEventReaderExcludesAllowlistEvents(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	allowlist := queryTestEvent(
		"evt_allowlist", base.Add(time.Minute), "site_a", "allow", "", "attack",
	)
	allowlist.Stage = "allowlist"
	allowlist.RuleSet = "allowlist"
	allowlist.Hits = nil
	path := seedQueryEventStore(t,
		queryTestEvent("evt_attack_01", base, "site_a", "block", "r1", "attack"),
		allowlist,
		queryTestEvent("evt_attack_02", base.Add(2*time.Minute), "site_a", "block", "r1", "attack"),
	)
	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	ctx := t.Context()

	page, err := reader.QueryEvents(ctx, EventQuery{Limit: 1})
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_attack_02")
	if page.Total != 2 {
		t.Fatalf("total = %d, want 2 (allowlist event excluded)", page.Total)
	}

	export, err := reader.QueryEventsExport(ctx, EventQuery{Limit: 10})
	if err != nil {
		t.Fatalf("QueryEventsExport: %v", err)
	}
	assertEventIDs(t, export.Events, "evt_attack_02", "evt_attack_01")

	stats, err := reader.QueryEventStatsAt(ctx, EventStatsQuery{}, base.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("QueryEventStatsAt: %v", err)
	}
	if stats.TotalEvents != 2 {
		t.Fatalf("stats total = %d, want 2 (allowlist event excluded)", stats.TotalEvents)
	}
}

func TestEventReaderPreservesRequestEvidenceAndRedactsStoredRows(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	contentLength := int64(128)
	offset := int64(9)

	evidenced := queryTestEvent(
		"evt_evidence", base, "site_a", "block", "sqli.union", "attack",
	)
	evidenced.Request = &Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "GET",
		Host:          "shop.example",
		Path:          "/search",
		Query:         "q=union%20select&token=QUERY_SECRET",
		UserAgent:     "query-agent/1",
		ContentType:   "application/json",
		ContentLength: &contentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		Headers: []RequestHeader{
			{Name: "Host", Value: "shop.example"},
			{Name: "Authorization", Value: "Bearer AUTH_SECRET"},
			{Name: "Cookie", Value: "sid=COOKIE_SECRET"},
			{Name: "Accept", Value: "*/*"},
		},
		BodyExcerpt:   "password=BODY_SECRET&q=union%20select",
		BodyBytes:     128,
		BodyTruncated: true,
	}
	evidenced.Hits[0].Offset = &offset
	evidenced.Hits[0].MatchedText = "Bearer HIT_SECRET union select"

	legacy := queryTestEvent(
		"evt_legacy_evidence", base.Add(time.Minute), "site_a", "block",
		"r2", "attack",
	)
	legacy.Hits[0].MatchedText = "password=LEGACY_BODY_SECRET union select"

	path := seedQueryEventStore(t, evidenced, legacy)
	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
	}()

	page, err := reader.QueryEvents(context.Background(), EventQuery{
		SiteID: "site_a",
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_legacy_evidence", "evt_evidence")

	got := page.Events[1]
	if got.Request == nil || got.Request.Query != "q=union%20select&token=[REDACTED]" ||
		got.Request.UserAgent != "query-agent/1" ||
		got.Request.ContentLength == nil || *got.Request.ContentLength != 128 ||
		got.Request.BodyExcerpt != "password=[REDACTED]&q=union%20select" ||
		!got.Request.BodyTruncated || len(got.Request.Headers) != 2 {
		t.Fatalf("queried request evidence = %+v", got.Request)
	}
	if len(got.Hits) != 1 || got.Hits[0].Offset == nil ||
		*got.Hits[0].Offset != 9 ||
		got.Hits[0].MatchedText != "Bearer [REDACTED] union select" {
		t.Fatalf("queried hit evidence = %+v", got.Hits)
	}
	for _, secret := range []string{
		"QUERY_SECRET", "AUTH_SECRET", "COOKIE_SECRET", "BODY_SECRET", "HIT_SECRET",
	} {
		encoded, _ := json.Marshal(got)
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("queried event retained %q: %s", secret, encoded)
		}
	}

	legacyGot := page.Events[0]
	if legacyGot.Request != nil {
		t.Fatalf("legacy event request = %+v, want nil", legacyGot.Request)
	}
	if legacyGot.Hits[0].MatchedText != "password=[REDACTED] union select" {
		t.Fatalf("legacy matched_text was not redacted on read: %q", legacyGot.Hits[0].MatchedText)
	}
}

func TestEventReaderExtendedFiltersAndPagination(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	withFilterFields := func(
		event Event,
		stage string,
		family string,
		clientIP string,
		requestID string,
	) Event {
		event.Stage = stage
		event.Family = family
		event.TrustedClientIP = clientIP
		event.RequestID = requestID
		return event
	}

	e1 := withFilterFields(
		queryTestEvent("evt_ext_01", base, "site_a", "block", "r1", "attack"),
		"waf_common", "sqli", "203.0.113.9", "req_ext_01",
	)
	e2 := withFilterFields(
		queryTestEvent("evt_ext_02", base.Add(time.Minute), "site_a", "allow", "r2", "attack"),
		"waf_vuln", "xss", "2001:db8::1", "req_ext_02",
	)
	e2.WouldBlock = true
	e3 := withFilterFields(
		queryTestEvent("evt_ext_03", base.Add(2*time.Minute), "site_b", "block", "r1", "request"),
		"http", "sqli", "203.0.113.10", "req_ext_03",
	)
	e4 := withFilterFields(
		queryTestEvent("evt_ext_04", base.Add(2*time.Minute), "site_a", "block", "r1", "attack"),
		"waf_common", "xss", "::ffff:203.0.113.11", "req_ext_04",
	)
	path := seedQueryEventStore(t, e1, e2, e3, e4)

	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	ctx := t.Context()

	tests := []struct {
		name  string
		query EventQuery
		want  []string
	}{
		{
			name:  "stage",
			query: EventQuery{Stage: "waf_common"},
			want:  []string{"evt_ext_04", "evt_ext_01"},
		},
		{
			name:  "family",
			query: EventQuery{Family: "xss"},
			want:  []string{"evt_ext_04", "evt_ext_02"},
		},
		{
			name:  "client ipv4",
			query: EventQuery{ClientIP: "203.0.113.9"},
			want:  []string{"evt_ext_01"},
		},
		{
			name:  "client ipv6 canonicalized",
			query: EventQuery{ClientIP: "2001:0db8:0:0:0:0:0:1"},
			want:  []string{"evt_ext_02"},
		},
		{
			name:  "client ipv4 mapped stored form",
			query: EventQuery{ClientIP: "203.0.113.11"},
			want:  []string{"evt_ext_04"},
		},
		{
			name:  "request id",
			query: EventQuery{RequestID: "req_ext_02"},
			want:  []string{"evt_ext_02"},
		},
		{
			name:  "action allow excludes observe",
			query: EventQuery{Action: "allow"},
			want:  nil,
		},
		{
			name:  "action observe derives allow with would_block",
			query: EventQuery{Action: "observe"},
			want:  []string{"evt_ext_02"},
		},
		{
			name: "combined",
			query: EventQuery{
				SiteID:    "site_a",
				From:      base,
				To:        base.Add(3 * time.Minute),
				Action:    "block",
				RuleID:    "r1",
				EventType: "attack",
				Stage:     "waf_common",
				Family:    "xss",
				ClientIP:  "203.0.113.11",
				RequestID: "req_ext_04",
			},
			want: []string{"evt_ext_04"},
		},
		{
			name: "combined no match",
			query: EventQuery{
				SiteID:    "site_a",
				Stage:     "waf_vuln",
				Family:    "sqli",
				ClientIP:  "203.0.113.9",
				RequestID: "req_ext_02",
			},
			want: nil,
		},
		{
			name:  "no match request id",
			query: EventQuery{RequestID: "req_missing"},
			want:  nil,
		},
		{
			name:  "no match client ip",
			query: EventQuery{ClientIP: "198.51.100.1"},
			want:  nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			page, err := reader.QueryEvents(ctx, test.query)
			if err != nil {
				t.Fatalf("QueryEvents: %v", err)
			}
			assertEventIDs(t, page.Events, test.want...)
			if page.HasMore {
				t.Fatalf("page = %+v, want no more", page)
			}
			if page.Events == nil {
				t.Fatal("events must be an empty array, not null")
			}
		})
	}

	// Cursor pagination remains deterministic across equal timestamps with
	// extended filters applied (ts_unix_ms DESC, event_id DESC).
	first, err := reader.QueryEvents(ctx, EventQuery{
		SiteID: "site_a",
		Stage:  "waf_common",
		Limit:  1,
	})
	if err != nil {
		t.Fatalf("QueryEvents first filtered page: %v", err)
	}
	assertEventIDs(t, first.Events, "evt_ext_04")
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first filtered page = %+v, want next cursor", first)
	}
	second, err := reader.QueryEvents(ctx, EventQuery{
		SiteID: "site_a",
		Stage:  "waf_common",
		Limit:  1,
		Cursor: first.NextCursor,
	})
	if err != nil {
		t.Fatalf("QueryEvents second filtered page: %v", err)
	}
	assertEventIDs(t, second.Events, "evt_ext_01")
	if second.HasMore || second.NextCursor != "" {
		t.Fatalf("second filtered page = %+v, want no more", second)
	}
}

func TestEventReaderRejectsInvalidQueries(t *testing.T) {
	path := seedQueryEventStore(t,
		queryTestEvent(
			"evt_query_01",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"site_a", "block", "r1", "attack",
		),
	)
	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()

	wrongVersionCursor := base64.RawURLEncoding.EncodeToString(
		[]byte(`{"v":2,"ts":1,"id":"evt_query_01"}`),
	)
	malformedJSONCursor := base64.RawURLEncoding.EncodeToString([]byte(`{`))

	tests := []struct {
		name  string
		query EventQuery
	}{
		{name: "limit too high", query: EventQuery{Limit: MaxEventQueryLimit + 1}},
		{name: "negative limit", query: EventQuery{Limit: -1}},
		{name: "empty time range", query: EventQuery{From: time.UnixMilli(1), To: time.UnixMilli(1)}},
		{name: "reversed time range", query: EventQuery{From: time.UnixMilli(2), To: time.UnixMilli(1)}},
		{name: "unsafe site", query: EventQuery{SiteID: "../site"}},
		{name: "unknown action", query: EventQuery{Action: "delete"}},
		{name: "unsafe rule", query: EventQuery{RuleID: "r/1"}},
		{name: "unsafe event type", query: EventQuery{EventType: "bad event"}},
		{name: "unsafe event id", query: EventQuery{EventID: "evt/1"}},
		{name: "uppercase stage", query: EventQuery{Stage: "WAF_COMMON"}},
		{name: "unsafe stage", query: EventQuery{Stage: "bad stage"}},
		{name: "unsafe stage slash", query: EventQuery{Stage: "waf/common"}},
		{name: "oversized stage", query: EventQuery{Stage: strings.Repeat("a", 65)}},
		{name: "uppercase family", query: EventQuery{Family: "SQLI"}},
		{name: "unsafe family", query: EventQuery{Family: "bad/family"}},
		{name: "oversized family", query: EventQuery{Family: strings.Repeat("a", 65)}},
		{name: "invalid client ip", query: EventQuery{ClientIP: "999.1.1.1"}},
		{name: "non-ip client ip", query: EventQuery{ClientIP: "not-an-ip"}},
		{name: "zoned client ip", query: EventQuery{ClientIP: "fe80::1%eth0"}},
		{name: "unsafe request id", query: EventQuery{RequestID: "req/1"}},
		{name: "oversized request id", query: EventQuery{RequestID: strings.Repeat("r", 129)}},
		{name: "bad cursor base64", query: EventQuery{Cursor: "not-base64!"}},
		{name: "bad cursor json", query: EventQuery{Cursor: malformedJSONCursor}},
		{name: "bad cursor version", query: EventQuery{Cursor: wrongVersionCursor}},
		{
			name:  "bad cursor event id",
			query: EventQuery{Cursor: encodeEventCursor(1, "bad/id")},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateEventQuery(test.query); !errors.Is(err, ErrInvalidEventQuery) {
				t.Fatalf("ValidateEventQuery error = %v, want ErrInvalidEventQuery", err)
			}
			if _, err := reader.QueryEvents(t.Context(), test.query); !errors.Is(err, ErrInvalidEventQuery) {
				t.Fatalf("QueryEvents error = %v, want ErrInvalidEventQuery", err)
			}
		})
	}
}

func TestEventReaderGetEvent(t *testing.T) {
	path := seedQueryEventStore(t,
		queryTestEvent(
			"evt_query_01",
			time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			"site_a", "block", "r1", "attack",
		),
	)
	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	ctx := t.Context()

	event, err := reader.GetEvent(ctx, "evt_query_01")
	if err != nil {
		t.Fatalf("GetEvent: %v", err)
	}
	if event.EventID != "evt_query_01" || event.RuleID != "r1" {
		t.Fatalf("event = %+v", event)
	}
	if len(event.Hits) != 1 || len(event.Hits[0].DecodePath) != 1 ||
		event.Hits[0].DecodePath[0] != "url" {
		t.Fatalf("event hits = %+v", event.Hits)
	}

	if _, err := reader.GetEvent(ctx, "evt_missing"); !errors.Is(err, ErrEventNotFound) {
		t.Fatalf("missing event error = %v, want ErrEventNotFound", err)
	}
	if _, err := reader.GetEvent(ctx, "bad/id"); !errors.Is(err, ErrInvalidEventQuery) {
		t.Fatalf("invalid id error = %v, want ErrInvalidEventQuery", err)
	}

	var nilReader *EventReader
	if _, err := nilReader.GetEvent(ctx, "evt_query_01"); !errors.Is(err, ErrEventQueryUnavailable) {
		t.Fatalf("nil reader error = %v, want ErrEventQueryUnavailable", err)
	}
	if _, err := nilReader.QueryEvents(ctx, EventQuery{}); !errors.Is(err, ErrEventQueryUnavailable) {
		t.Fatalf("nil query error = %v, want ErrEventQueryUnavailable", err)
	}
}

func TestEventReaderReadsWhileLogdWrites(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	dbPath := filepath.Join(base, "events.db")
	srv, _ := startTestServer(t, Options{
		SocketPath:    socket,
		EventDBPath:   dbPath,
		QueueCapacity: 16,
	})

	first := queryTestEvent(
		"evt_query_01",
		time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
		"site_a", "block", "r1", "attack",
	)
	sendDatagram(t, socket, mustEventJSON(t, first))
	waitFor(t, "first event persisted", func() bool {
		return srv.Stats().Persisted == 1
	})

	reader, err := OpenEventReader(dbPath)
	if err != nil {
		t.Fatalf("OpenEventReader while logd is running: %v", err)
	}
	defer reader.Close()

	page, err := reader.QueryEvents(t.Context(), EventQuery{})
	if err != nil {
		t.Fatalf("QueryEvents while logd is running: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_query_01")

	second := queryTestEvent(
		"evt_query_02",
		time.Date(2026, 12, 14, 10, 1, 0, 0, time.UTC),
		"site_a", "block", "r1", "attack",
	)
	sendDatagram(t, socket, mustEventJSON(t, second))
	waitFor(t, "second event persisted", func() bool {
		return srv.Stats().Persisted == 2
	})

	page, err = reader.QueryEvents(t.Context(), EventQuery{})
	if err != nil {
		t.Fatalf("QueryEvents after concurrent write: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_query_02", "evt_query_01")
}

func TestOpenEventReaderUnavailableAndReadOnly(t *testing.T) {
	t.Run("empty path", func(t *testing.T) {
		if _, err := OpenEventReader(""); !errors.Is(err, ErrEventQueryUnavailable) {
			t.Fatalf("error = %v, want ErrEventQueryUnavailable", err)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.db")
		if _, err := OpenEventReader(path); !errors.Is(err, ErrEventQueryUnavailable) {
			t.Fatalf("error = %v, want ErrEventQueryUnavailable", err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing database was created: %v", err)
		}
	})

	t.Run("not a sqlite database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.db")
		if err := os.WriteFile(path, []byte("not sqlite"), 0o600); err != nil {
			t.Fatalf("write bogus database: %v", err)
		}
		before := hashTestFile(t, path)
		if _, err := OpenEventReader(path); !errors.Is(err, ErrEventQueryUnavailable) {
			t.Fatalf("error = %v, want ErrEventQueryUnavailable", err)
		}
		if after := hashTestFile(t, path); after != before {
			t.Fatal("bogus database changed while opening read-only")
		}
	})

	t.Run("newer schema", func(t *testing.T) {
		path := seedQueryEventStore(t,
			queryTestEvent(
				"evt_query_01",
				time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
				"site_a", "block", "r1", "attack",
			),
		)
		raw, err := sql.Open("sqlite", eventDatabaseDSN(path))
		if err != nil {
			t.Fatalf("open raw database: %v", err)
		}
		if _, err := raw.Exec("PRAGMA user_version = 99"); err != nil {
			t.Fatalf("set user_version: %v", err)
		}
		if err := raw.Close(); err != nil {
			t.Fatalf("close raw database: %v", err)
		}
		if _, err := OpenEventReader(path); !errors.Is(err, ErrEventQueryUnavailable) {
			t.Fatalf("error = %v, want ErrEventQueryUnavailable", err)
		}
	})

	t.Run("queries do not mutate the database", func(t *testing.T) {
		path := seedQueryEventStore(t,
			queryTestEvent(
				"evt_query_01",
				time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
				"site_a", "block", "r1", "attack",
			),
		)
		before := hashTestFile(t, path)

		reader, err := OpenEventReader(path)
		if err != nil {
			t.Fatalf("OpenEventReader: %v", err)
		}
		defer reader.Close()

		var queryOnly int
		if err := reader.db.QueryRow("PRAGMA query_only").Scan(&queryOnly); err != nil {
			t.Fatalf("read query_only: %v", err)
		}
		if queryOnly != 1 {
			t.Fatalf("query_only = %d, want 1", queryOnly)
		}

		if _, err := reader.QueryEvents(t.Context(), EventQuery{Limit: 10}); err != nil {
			t.Fatalf("QueryEvents: %v", err)
		}
		if _, err := reader.GetEvent(t.Context(), "evt_query_01"); err != nil {
			t.Fatalf("GetEvent: %v", err)
		}
		if _, err := reader.db.Exec("DELETE FROM events"); err == nil {
			t.Fatal("write through the read-only reader succeeded")
		}

		if after := hashTestFile(t, path); after != before {
			t.Fatal("event database changed after read-only queries")
		}
	})
}

func seedQueryEventStore(t *testing.T, events ...Event) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "events.db")
	store, err := openEventStore(path)
	if err != nil {
		t.Fatalf("openEventStore: %v", err)
	}
	for _, event := range events {
		inserted, err := store.insert(context.Background(), event)
		if err != nil {
			t.Fatalf("insert %s: %v", event.EventID, err)
		}
		if !inserted {
			t.Fatalf("insert %s: duplicate event", event.EventID)
		}
	}
	if err := store.close(); err != nil {
		t.Fatalf("close event store: %v", err)
	}
	return path
}

func queryTestEvent(
	id string,
	ts time.Time,
	siteID string,
	action string,
	ruleID string,
	eventType string,
) Event {
	event := testEvent(id)
	event.Timestamp = ts.UTC().Format(time.RFC3339Nano)
	event.SiteID = siteID
	event.Action = action
	event.RuleID = ruleID
	event.EventType = eventType
	event.Hits = []Hit{{
		RuleID:     ruleID,
		Family:     "sqli",
		Confidence: "high",
		Field:      "query",
		Stage:      "waf_common",
		DecodePath: []string{"url"},
	}}
	event.DecodePath = []string{"url"}
	return event
}

func assertEventIDs(t *testing.T, events []Event, want ...string) {
	t.Helper()
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", eventIDs(events), want)
	}
	for index, event := range events {
		if event.EventID != want[index] {
			t.Fatalf("events = %v, want %v", eventIDs(events), want)
		}
	}
}

func eventIDs(events []Event) []string {
	ids := make([]string, 0, len(events))
	for _, event := range events {
		ids = append(ids, event.EventID)
	}
	return ids
}

func hashTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
