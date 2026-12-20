package logd

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestQueryEventsExportBoundedFiltersAndLimit(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	e1 := queryTestEvent("evt_export_01", base, "site_a", "block", "r1", "attack")
	e1.Stage = "waf_common"
	e1.Family = "sqli"
	e1.TrustedClientIP = "203.0.113.9"
	e1.RequestID = "req_export_01"
	e2 := queryTestEvent("evt_export_02", base.Add(time.Minute), "site_a", "allow", "r1", "attack")
	e2.WouldBlock = true
	e2.Stage = "waf_vuln"
	e2.Family = "xss"
	e2.TrustedClientIP = "2001:db8::1"
	e2.RequestID = "req_export_02"
	e3 := queryTestEvent("evt_export_03", base.Add(2*time.Minute), "site_b", "block", "r2", "request")
	e3.Stage = "http"
	e3.Family = "sqli"
	e3.TrustedClientIP = "203.0.113.9"
	e3.RequestID = "req_export_03"
	path := seedQueryEventStore(t, e1, e2, e3)

	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	ctx := t.Context()

	page, err := reader.QueryEventsExport(ctx, EventQuery{})
	if err != nil {
		t.Fatalf("QueryEventsExport default: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_export_03", "evt_export_02", "evt_export_01")
	if page.HasMore {
		t.Fatalf("default export page = %+v, want no more", page)
	}

	page, err = reader.QueryEventsExport(ctx, EventQuery{Limit: 2})
	if err != nil {
		t.Fatalf("QueryEventsExport limit 2: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_export_03", "evt_export_02")
	if !page.HasMore {
		t.Fatalf("limit 2 export page = %+v, want has_more", page)
	}

	page, err = reader.QueryEventsExport(ctx, EventQuery{
		Stage:     "waf_common",
		Family:    "sqli",
		ClientIP:  "203.0.113.9",
		RequestID: "req_export_01",
		Limit:     MaxEventExportLimit,
	})
	if err != nil {
		t.Fatalf("QueryEventsExport filtered: %v", err)
	}
	assertEventIDs(t, page.Events, "evt_export_01")
	if page.HasMore {
		t.Fatalf("filtered export page = %+v, want no more", page)
	}

	if err := ValidateEventExportQuery(EventQuery{Limit: MaxEventExportLimit}); err != nil {
		t.Fatalf("ValidateEventExportQuery(max) = %v", err)
	}
	for _, query := range []EventQuery{
		{Limit: MaxEventExportLimit + 1},
		{Limit: -1},
		{Stage: "WAF_COMMON"},
		{Family: "sqli/xss"},
		{ClientIP: "999.1.1.1"},
		{RequestID: "bad/id"},
	} {
		if err := ValidateEventExportQuery(query); !errors.Is(err, ErrInvalidEventQuery) {
			t.Fatalf("ValidateEventExportQuery(%+v) error = %v, want ErrInvalidEventQuery", query, err)
		}
		if _, err := reader.QueryEventsExport(ctx, query); !errors.Is(err, ErrInvalidEventQuery) {
			t.Fatalf("QueryEventsExport(%+v) error = %v, want ErrInvalidEventQuery", query, err)
		}
	}

	var nilReader *EventReader
	if _, err := nilReader.QueryEventsExport(ctx, EventQuery{}); !errors.Is(err, ErrEventQueryUnavailable) {
		t.Fatalf("nil export error = %v, want ErrEventQueryUnavailable", err)
	}
}

func TestQueryEventStatsMathBucketsAndBounds(t *testing.T) {
	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	withFields := func(
		event Event,
		action string,
		stage string,
		family string,
		ruleID string,
		wouldBlock bool,
	) Event {
		event.Action = action
		event.Stage = stage
		event.Family = family
		event.RuleID = ruleID
		event.WouldBlock = wouldBlock
		return event
	}
	e1 := withFields(
		queryTestEvent("evt_stats_01", base, "site_a", "block", "r1", "attack"),
		"block", "waf_common", "sqli", "r1", false,
	)
	e2 := withFields(
		queryTestEvent("evt_stats_02", base.Add(30*time.Minute), "site_a", "allow", "r1", "attack"),
		"allow", "waf_vuln", "xss", "r1", true,
	)
	e3 := withFields(
		queryTestEvent("evt_stats_03", base.Add(time.Hour), "site_a", "allow", "", "request"),
		"allow", "http", "", "", false,
	)
	e4 := withFields(
		queryTestEvent("evt_stats_04", base.Add(90*time.Minute), "site_b", "allow", "r2", "request"),
		"allow", "waf_common", "sqli", "r2", false,
	)
	e5 := withFields(
		queryTestEvent("evt_stats_05", base.Add(25*time.Hour), "site_a", "block", "r1", "attack"),
		"block", "waf_common", "sqli", "r1", false,
	)
	e6 := withFields(
		queryTestEvent("evt_stats_06", base.Add(30*time.Hour), "site_a", "allow", "r1", "attack"),
		"allow", "waf_common", "sqli", "r1", false,
	)
	path := seedQueryEventStore(t, e1, e2, e3, e4, e5, e6)

	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	ctx := t.Context()

	// Site-scoped 24h window: [base, base+24h).
	query, err := NormalizeEventStatsQuery(EventStatsQuery{
		SiteID: "site_a",
		From:   base,
		To:     base.Add(24 * time.Hour),
	}, base)
	if err != nil {
		t.Fatalf("NormalizeEventStatsQuery: %v", err)
	}
	if query.Bucket != EventStatsBucketHour {
		t.Fatalf("default bucket = %q, want hour", query.Bucket)
	}
	stats, err := reader.QueryEventStats(ctx, query)
	if err != nil {
		t.Fatalf("QueryEventStats: %v", err)
	}
	if stats.TotalEvents != 3 || stats.Blocked != 1 || stats.Observed != 1 ||
		stats.Allowed != 1 || stats.WouldBlock != 1 {
		t.Fatalf("site_a totals = %+v", stats)
	}
	assertEventCounts(t, stats.ByStage, []EventCount{
		{Key: "http", Count: 1},
		{Key: "waf_common", Count: 1},
		{Key: "waf_vuln", Count: 1},
	})
	assertEventCounts(t, stats.ByFamily, []EventCount{
		{Key: "", Count: 1},
		{Key: "sqli", Count: 1},
		{Key: "xss", Count: 1},
	})
	// Empty rule_id rows are excluded from top_rules.
	assertEventCounts(t, stats.TopRules, []EventCount{
		{Key: "r1", Count: 2},
	})
	if len(stats.Buckets) != 24 {
		t.Fatalf("hour buckets = %d, want 24", len(stats.Buckets))
	}
	if !stats.Buckets[0].Start.Equal(base) ||
		stats.Buckets[0].Total != 2 ||
		stats.Buckets[0].Blocked != 1 ||
		stats.Buckets[0].Observed != 1 ||
		stats.Buckets[0].Allowed != 0 ||
		stats.Buckets[0].WouldBlock != 1 {
		t.Fatalf("first hour bucket = %+v", stats.Buckets[0])
	}
	if !stats.Buckets[1].Start.Equal(base.Add(time.Hour)) ||
		stats.Buckets[1].Total != 1 ||
		stats.Buckets[1].Allowed != 1 {
		t.Fatalf("second hour bucket = %+v", stats.Buckets[1])
	}
	if stats.Buckets[2].Total != 0 || stats.Buckets[23].Total != 0 {
		t.Fatalf("empty hour buckets not zeroed: %+v %+v", stats.Buckets[2], stats.Buckets[23])
	}

	// Global 48h window with day buckets spans three UTC day buckets.
	dayQuery, err := NormalizeEventStatsQuery(EventStatsQuery{
		From:   base,
		To:     base.Add(48 * time.Hour),
		Bucket: EventStatsBucketDay,
	}, base)
	if err != nil {
		t.Fatalf("NormalizeEventStatsQuery day: %v", err)
	}
	global, err := reader.QueryEventStats(ctx, dayQuery)
	if err != nil {
		t.Fatalf("QueryEventStats global day: %v", err)
	}
	if global.TotalEvents != 6 || global.Blocked != 2 || global.Observed != 1 ||
		global.Allowed != 3 || global.WouldBlock != 1 {
		t.Fatalf("global totals = %+v", global)
	}
	if len(global.Buckets) != 3 {
		t.Fatalf("day buckets = %d, want 3: %+v", len(global.Buckets), global.Buckets)
	}
	day0 := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	if !global.Buckets[0].Start.Equal(day0) ||
		global.Buckets[0].Total != 4 ||
		global.Buckets[0].Blocked != 1 ||
		global.Buckets[0].Observed != 1 ||
		global.Buckets[0].Allowed != 2 ||
		global.Buckets[0].WouldBlock != 1 {
		t.Fatalf("day bucket 0 = %+v", global.Buckets[0])
	}
	if !global.Buckets[1].Start.Equal(day0.Add(24*time.Hour)) ||
		global.Buckets[1].Total != 2 ||
		global.Buckets[1].Blocked != 1 ||
		global.Buckets[1].Observed != 0 ||
		global.Buckets[1].Allowed != 1 {
		t.Fatalf("day bucket 1 = %+v", global.Buckets[1])
	}
	if global.Buckets[2].Total != 0 {
		t.Fatalf("day bucket 2 = %+v, want zero", global.Buckets[2])
	}

	// Mid-hour bounds keep exact requested bounds and generate aligned UTC
	// bucket labels for the covered range.
	mid, err := NormalizeEventStatsQuery(EventStatsQuery{
		SiteID: "site_a",
		From:   base.Add(15 * time.Minute),
		To:     base.Add(75 * time.Minute),
	}, base)
	if err != nil {
		t.Fatalf("NormalizeEventStatsQuery mid-hour: %v", err)
	}
	midStats, err := reader.QueryEventStats(ctx, mid)
	if err != nil {
		t.Fatalf("QueryEventStats mid-hour: %v", err)
	}
	if midStats.TotalEvents != 2 || len(midStats.Buckets) != 2 {
		t.Fatalf("mid-hour stats = %+v", midStats)
	}
	if !midStats.Buckets[0].Start.Equal(base) || midStats.Buckets[0].Total != 1 {
		t.Fatalf("mid-hour first bucket = %+v", midStats.Buckets[0])
	}
	if !midStats.Buckets[1].Start.Equal(base.Add(time.Hour)) ||
		midStats.Buckets[1].Total != 1 {
		t.Fatalf("mid-hour second bucket = %+v", midStats.Buckets[1])
	}
}

func TestQueryEventStatsTopNBoundAndDefaultWindow(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	events := make([]Event, 0, 12)
	for i := 1; i <= 12; i++ {
		event := queryTestEvent(
			fmt.Sprintf("evt_top_%02d", i),
			base.Add(time.Duration(i)*time.Minute),
			"site_a",
			"block",
			fmt.Sprintf("rule_%02d", i),
			"attack",
		)
		for repeat := 0; repeat < i; repeat++ {
			copyEvent := event
			copyEvent.EventID = fmt.Sprintf("evt_top_%02d_%02d", i, repeat)
			events = append(events, copyEvent)
		}
	}
	path := seedQueryEventStore(t, events...)
	reader, err := OpenEventReader(path)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()

	now := base.Add(2 * time.Hour)
	normalized, err := NormalizeEventStatsQuery(EventStatsQuery{SiteID: "site_a"}, now)
	if err != nil {
		t.Fatalf("NormalizeEventStatsQuery defaults: %v", err)
	}
	if !normalized.From.Equal(now.Add(-DefaultEventStatsWindow)) ||
		!normalized.To.Equal(now) ||
		normalized.Bucket != EventStatsBucketHour {
		t.Fatalf("normalized defaults = %+v", normalized)
	}
	stats, err := reader.QueryEventStats(t.Context(), normalized)
	if err != nil {
		t.Fatalf("QueryEventStats defaults: %v", err)
	}
	if len(stats.TopRules) != MaxEventStatsTopN {
		t.Fatalf("top rules = %d, want %d: %+v", len(stats.TopRules), MaxEventStatsTopN, stats.TopRules)
	}
	if stats.TopRules[0].Key != "rule_12" || stats.TopRules[0].Count != 12 ||
		stats.TopRules[9].Key != "rule_03" || stats.TopRules[9].Count != 3 {
		t.Fatalf("top rules ordering = %+v", stats.TopRules)
	}

	for _, test := range []struct {
		name  string
		query EventStatsQuery
	}{
		{name: "invalid bucket", query: EventStatsQuery{Bucket: "minute"}},
		{name: "reversed range", query: EventStatsQuery{From: base, To: base}},
		{name: "range over 31 days", query: EventStatsQuery{
			From: base,
			To:   base.Add(MaxEventStatsWindow + time.Millisecond),
		}},
		{name: "unsafe site", query: EventStatsQuery{SiteID: "site/a"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NormalizeEventStatsQuery(test.query, now); !errors.Is(err, ErrInvalidEventQuery) {
				t.Fatalf("NormalizeEventStatsQuery error = %v, want ErrInvalidEventQuery", err)
			}
			if _, err := reader.QueryEventStats(t.Context(), test.query); !errors.Is(err, ErrInvalidEventQuery) {
				t.Fatalf("QueryEventStats error = %v, want ErrInvalidEventQuery", err)
			}
		})
	}

	// Exactly 31 days is accepted.
	if _, err := NormalizeEventStatsQuery(EventStatsQuery{
		From: base,
		To:   base.Add(MaxEventStatsWindow),
	}, now); err != nil {
		t.Fatalf("31 day range rejected: %v", err)
	}

	var nilReader *EventReader
	if _, err := nilReader.QueryEventStats(t.Context(), normalized); !errors.Is(err, ErrEventQueryUnavailable) {
		t.Fatalf("nil stats error = %v, want ErrEventQueryUnavailable", err)
	}
}

func assertEventCounts(t *testing.T, got []EventCount, want []EventCount) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("counts = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("counts = %+v, want %+v", got, want)
		}
	}
}
