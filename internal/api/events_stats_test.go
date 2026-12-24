package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
)

func getEventStats(
	t *testing.T,
	baseURL string,
	path string,
) (int, eventStatsResponse, []byte) {
	t.Helper()
	resp, err := http.Get(baseURL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var stats eventStatsResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &stats); err != nil {
			t.Fatalf("decode stats %s: %v (%s)", path, err, body)
		}
	}
	return resp.StatusCode, stats, body
}

func TestEventStatsAPIWindowBucketsAndSiteScope(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	withFields := func(
		event logd.Event,
		action string,
		stage string,
		family string,
		ruleID string,
		wouldBlock bool,
	) logd.Event {
		event.Action = action
		event.Stage = stage
		event.Family = family
		event.RuleID = ruleID
		event.WouldBlock = wouldBlock
		return event
	}
	dbPath := seedAPIEventStore(t,
		withFields(
			apiTestEvent("evt_s_01", "site_a", now.Add(-2*time.Hour), "block", "r1", "attack"),
			"block", "waf_common", "sqli", "r1", false,
		),
		withFields(
			apiTestEvent("evt_s_02", "site_a", now.Add(-90*time.Minute), "allow", "r1", "attack"),
			"allow", "waf_vuln", "xss", "r1", true,
		),
		withFields(
			apiTestEvent("evt_s_03", "site_a", now.Add(-time.Hour), "allow", "", "request"),
			"allow", "http", "", "", false,
		),
		withFields(
			apiTestEvent("evt_s_04", "site_b", now.Add(-30*time.Minute), "allow", "r2", "request"),
			"allow", "waf_common", "sqli", "r2", false,
		),
		withFields(
			apiTestEvent("evt_s_05", "site_a", now.Add(-26*time.Hour), "allow", "r1", "attack"),
			"allow", "waf_common", "sqli", "r1", false,
		),
		withFields(
			apiTestEvent("evt_s_06", "site_a", now.Add(-25*time.Hour), "block", "r1", "attack"),
			"block", "waf_common", "sqli", "r1", false,
		),
	)
	before := hashAPITestFile(t, dbPath)
	env := newEventAPITestEnv(t, dbPath, now, AuthOptions{})

	// Default window: last 24h relative to the server's injected clock, hour
	// buckets, global scope.
	status, stats, body := getEventStats(t, env.ts.URL, "/api/v1/events/stats")
	if status != http.StatusOK {
		t.Fatalf("default stats status = %d, body = %s", status, body)
	}
	if stats.From != now.Add(-24*time.Hour).Format(time.RFC3339Nano) ||
		stats.To != now.Format(time.RFC3339Nano) ||
		stats.Bucket != logd.EventStatsBucketHour ||
		stats.MetricSource != eventStatsSource {
		t.Fatalf("default stats envelope = %+v", stats)
	}
	if !strings.Contains(stats.Notice, "not total NGINX traffic") ||
		!strings.Contains(stats.Notice, "/__waf/metrics") {
		t.Fatalf("stats notice = %q", stats.Notice)
	}
	if stats.TotalEvents != 4 || stats.Blocked != 1 || stats.Observed != 1 ||
		stats.Allowed != 2 || stats.WouldBlock != 1 {
		t.Fatalf("default totals = %+v", stats)
	}
	if stats.Previous.From != now.Add(-48*time.Hour).Format(time.RFC3339Nano) ||
		stats.Previous.To != now.Add(-24*time.Hour).Format(time.RFC3339Nano) ||
		stats.Previous.TotalEvents != 2 ||
		stats.Previous.Blocked != 1 ||
		stats.Previous.Observed != 0 ||
		stats.Previous.Allowed != 1 ||
		stats.Previous.WouldBlock != 0 {
		t.Fatalf("default previous = %+v", stats.Previous)
	}
	wantDefaultSites := []eventSiteStatsResponse{
		{Key: "site_a", Total: 3, Blocked: 1, Observed: 1, Allowed: 1, WouldBlock: 1},
		{Key: "site_b", Total: 1, Blocked: 0, Observed: 0, Allowed: 1, WouldBlock: 0},
	}
	if len(stats.BySite) != len(wantDefaultSites) {
		t.Fatalf("default by_site = %+v", stats.BySite)
	}
	for i := range wantDefaultSites {
		if stats.BySite[i] != wantDefaultSites[i] {
			t.Fatalf("default by_site = %+v, want %+v", stats.BySite, wantDefaultSites)
		}
	}
	assertStatsCounts(t, stats.ByStage, []eventStatsCountResponse{
		{Key: "waf_common", Count: 2},
		{Key: "http", Count: 1},
		{Key: "waf_vuln", Count: 1},
	})
	assertStatsCounts(t, stats.ByFamily, []eventStatsCountResponse{
		{Key: "sqli", Count: 2},
		{Key: "", Count: 1},
		{Key: "xss", Count: 1},
	})
	assertStatsCounts(t, stats.TopRules, []eventStatsCountResponse{
		{Key: "r1", Count: 2},
		{Key: "r2", Count: 1},
	})
	if len(stats.Buckets) != 24 {
		t.Fatalf("default hour buckets = %d, want 24", len(stats.Buckets))
	}
	if stats.Buckets[0].Start != "2026-12-14T12:00:00Z" ||
		stats.Buckets[22].Start != "2026-12-15T10:00:00Z" ||
		stats.Buckets[22].Total != 2 ||
		stats.Buckets[22].Blocked != 1 ||
		stats.Buckets[22].Observed != 1 ||
		stats.Buckets[22].Allowed != 0 ||
		stats.Buckets[22].WouldBlock != 1 ||
		stats.Buckets[23].Start != "2026-12-15T11:00:00Z" ||
		stats.Buckets[23].Total != 2 ||
		stats.Buckets[23].Allowed != 2 {
		t.Fatalf("default bucket counts = %+v", stats.Buckets)
	}

	// Explicit 2h window in hour buckets.
	status, stats, body = getEventStats(
		t,
		env.ts.URL,
		"/api/v1/events/stats?from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T12%3A00%3A00Z",
	)
	if status != http.StatusOK {
		t.Fatalf("hour range status = %d, body = %s", status, body)
	}
	if stats.TotalEvents != 4 || len(stats.Buckets) != 2 {
		t.Fatalf("hour range stats = %+v", stats)
	}
	if stats.Previous.TotalEvents != 0 ||
		stats.Previous.From != "2026-12-15T08:00:00Z" ||
		stats.Previous.To != "2026-12-15T10:00:00Z" {
		t.Fatalf("hour range previous = %+v", stats.Previous)
	}
	if stats.Buckets[0].Start != "2026-12-15T10:00:00Z" ||
		stats.Buckets[0].Total != 2 ||
		stats.Buckets[1].Start != "2026-12-15T11:00:00Z" ||
		stats.Buckets[1].Total != 2 {
		t.Fatalf("hour range buckets = %+v", stats.Buckets)
	}

	// Site path scope excludes site_b and rejects a site_id query.
	status, stats, body = getEventStats(
		t,
		env.ts.URL,
		"/api/v1/sites/site_a/events/stats?from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T12%3A00%3A00Z",
	)
	if status != http.StatusOK {
		t.Fatalf("site stats status = %d, body = %s", status, body)
	}
	if stats.TotalEvents != 3 || stats.Blocked != 1 || stats.Observed != 1 ||
		stats.Allowed != 1 || stats.WouldBlock != 1 {
		t.Fatalf("site stats totals = %+v", stats)
	}
	if len(stats.BySite) != 1 ||
		stats.BySite[0] != (eventSiteStatsResponse{
			Key: "site_a", Total: 3, Blocked: 1, Observed: 1, Allowed: 1, WouldBlock: 1,
		}) {
		t.Fatalf("site stats by_site = %+v", stats.BySite)
	}
	assertStatsCounts(t, stats.ByStage, []eventStatsCountResponse{
		{Key: "http", Count: 1},
		{Key: "waf_common", Count: 1},
		{Key: "waf_vuln", Count: 1},
	})
	assertStatsCounts(t, stats.TopRules, []eventStatsCountResponse{
		{Key: "r1", Count: 2},
	})

	// Day buckets over two UTC days span exactly two buckets.
	status, stats, body = getEventStats(
		t,
		env.ts.URL,
		"/api/v1/sites/site_a/events/stats?from=2026-12-14T00%3A00%3A00Z&to=2026-12-16T00%3A00%3A00Z&bucket=day",
	)
	if status != http.StatusOK {
		t.Fatalf("site day stats status = %d, body = %s", status, body)
	}
	if stats.TotalEvents != 5 || stats.Blocked != 2 || stats.Observed != 1 ||
		stats.Allowed != 2 || stats.WouldBlock != 1 {
		t.Fatalf("site day totals = %+v", stats)
	}
	if len(stats.BySite) != 1 || stats.BySite[0].Key != "site_a" ||
		stats.BySite[0].Total != 5 || stats.BySite[0].Blocked != 2 ||
		stats.BySite[0].Observed != 1 || stats.BySite[0].Allowed != 2 {
		t.Fatalf("site day by_site = %+v", stats.BySite)
	}
	if len(stats.Buckets) != 2 ||
		stats.Buckets[0].Start != "2026-12-14T00:00:00Z" ||
		stats.Buckets[0].Total != 2 ||
		stats.Buckets[1].Start != "2026-12-15T00:00:00Z" ||
		stats.Buckets[1].Total != 3 {
		t.Fatalf("site day buckets = %+v", stats.Buckets)
	}

	if after := hashAPITestFile(t, dbPath); after != before {
		t.Fatal("event database changed after stats queries")
	}
}

func TestEventStatsAPIValidationBoundsAndUnavailable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dbPath := seedAPIEventStore(t,
		apiTestEvent("evt_stats_01", "site_a", now.Add(-time.Hour), "block", "r1", "attack"),
	)
	env := newEventAPITestEnv(t, dbPath, now, AuthOptions{})

	// Defaults: to=now when omitted; from=to-24h when omitted.
	status, stats, body := getEventStats(
		t,
		env.ts.URL,
		"/api/v1/events/stats?to="+url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339Nano)),
	)
	if status != http.StatusOK {
		t.Fatalf("to-only stats status = %d, body = %s", status, body)
	}
	if stats.To != now.Add(-time.Hour).Format(time.RFC3339Nano) ||
		stats.From != now.Add(-25*time.Hour).Format(time.RFC3339Nano) {
		t.Fatalf("to-only bounds = %+v", stats)
	}
	status, stats, body = getEventStats(
		t,
		env.ts.URL,
		"/api/v1/events/stats?from="+url.QueryEscape(now.Add(-2*time.Hour).Format(time.RFC3339Nano)),
	)
	if status != http.StatusOK {
		t.Fatalf("from-only stats status = %d, body = %s", status, body)
	}
	if stats.From != now.Add(-2*time.Hour).Format(time.RFC3339Nano) ||
		stats.To != now.Format(time.RFC3339Nano) {
		t.Fatalf("from-only bounds = %+v", stats)
	}

	// Exactly 31 days is accepted; wider ranges are rejected.
	alignedFrom := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	alignedTo := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	status, stats, body = getEventStats(
		t,
		env.ts.URL,
		"/api/v1/events/stats?from="+url.QueryEscape(alignedFrom.Format(time.RFC3339Nano))+
			"&to="+url.QueryEscape(alignedTo.Format(time.RFC3339Nano))+"&bucket=day",
	)
	if status != http.StatusOK || len(stats.Buckets) != 31 {
		t.Fatalf("31 day stats status = %d, buckets = %d, body = %s", status, len(stats.Buckets), body)
	}

	badQueries := []string{
		"from=not-a-time",
		"to=yesterday",
		"from=",
		"to=",
		"bucket=minute",
		"bucket=HOUR",
		"bucket=",
		"bucket=hour&bucket=day",
		"limit=10",
		"site_id=site_a",
		"from=" + url.QueryEscape(now.Format(time.RFC3339Nano)) +
			"&to=" + url.QueryEscape(now.Format(time.RFC3339Nano)),
		"from=" + url.QueryEscape(now.Add(-32*24*time.Hour).Format(time.RFC3339Nano)) +
			"&to=" + url.QueryEscape(now.Format(time.RFC3339Nano)),
		"from=" + url.QueryEscape(now.Add(-31*24*time.Hour-time.Second).Format(time.RFC3339Nano)) +
			"&to=" + url.QueryEscape(now.Format(time.RFC3339Nano)),
	}
	for _, rawQuery := range badQueries {
		status, _, body := getEventStats(t, env.ts.URL, "/api/v1/events/stats?"+rawQuery)
		if status != http.StatusBadRequest {
			t.Fatalf("stats?%s status = %d, body = %s", rawQuery, status, body)
		}
	}
	for _, rawQuery := range []string{
		"bucket=minute",
		"site_id=site_b",
		"from=yesterday",
	} {
		status, _, body := getEventStats(t, env.ts.URL, "/api/v1/sites/site_a/events/stats?"+rawQuery)
		if status != http.StatusBadRequest {
			t.Fatalf("site stats?%s status = %d, body = %s", rawQuery, status, body)
		}
	}

	// Malformed query strings become 400 problem+json.
	request := httptest.NewRequest(http.MethodGet, "/api/v1/events/stats", nil)
	request.URL.RawQuery = "%zz"
	recorder := httptest.NewRecorder()
	env.ts.Config.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("malformed stats status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("malformed stats Content-Type = %q", got)
	}

	t.Run("unavailable and lazy database", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "missing-stats.db")
		missingEnv := newEventAPITestEnv(t, missingPath, now, AuthOptions{})
		for _, path := range []string{
			"/api/v1/events/stats",
			"/api/v1/sites/site_a/events/stats",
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
			t.Fatalf("stats created missing event database: %v", err)
		}

		seedAPIEventStoreAt(
			t,
			missingPath,
			apiTestEvent("evt_lazy_stats", "site_a", now.Add(-time.Hour), "block", "r1", "attack"),
		)
		status, stats, body := getEventStats(t, missingEnv.ts.URL, "/api/v1/events/stats")
		if status != http.StatusOK || stats.TotalEvents != 1 {
			t.Fatalf("lazy stats status = %d, stats = %+v, body = %s", status, stats, body)
		}
	})
}

func TestEventStatsAPIMethodsAndAuth(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dbPath := seedAPIEventStore(t,
		apiTestEvent("evt_stats_auth", "site_a", now.Add(-time.Hour), "block", "r1", "attack"),
	)
	env := newEventAPITestEnv(t, dbPath, now, AuthOptions{})
	for _, path := range []string{
		"/api/v1/events/stats",
		"/api/v1/sites/site_a/events/stats",
	} {
		response, err := http.Post(env.ts.URL+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status = %d, want 405", path, response.StatusCode)
		}
		if got := response.Header.Get("Allow"); got != http.MethodGet {
			t.Fatalf("POST %s Allow = %q", path, got)
		}
	}

	authEnv := newEventAPITestEnv(t, dbPath, now, AuthOptions{
		Enabled:           true,
		AdminUsername:     "admin",
		PasswordHash:      testArgonHash(t, "stats-pass"),
		SessionTTL:        time.Hour,
		CookieSecure:      false,
		MaxFailedAttempts: 3,
		LockoutDuration:   5 * time.Minute,
	})
	for _, path := range []string{
		"/api/v1/events/stats",
		"/api/v1/sites/site_a/events/stats",
	} {
		resp, body := doAPIRequest(t, http.MethodGet, authEnv.ts.URL+path, "", nil, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated stats %s status = %d, body = %s", path, resp.StatusCode, body)
		}
		assertEventProblemStatus(t, resp, body, http.StatusUnauthorized)
	}

	cookie, session := loginAs(t, authEnv.ts.URL, "admin", "stats-pass")
	resp, body := doAPIRequest(
		t,
		http.MethodGet,
		authEnv.ts.URL+"/api/v1/events/stats",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated stats status = %d, body = %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "stats-pass") || strings.Contains(string(body), cookie.Value) {
		t.Fatalf("stats response leaked auth secret: %s", body)
	}

	resp, body = doAPIRequest(t, http.MethodPost, authEnv.ts.URL+"/api/v1/events/stats", "", cookie, "", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		authEnv.ts.URL+"/api/v1/events/stats",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST with CSRF status = %d, body = %s", resp.StatusCode, body)
	}
}

func assertStatsCounts(
	t *testing.T,
	got []eventStatsCountResponse,
	want []eventStatsCountResponse,
) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("stats counts = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("stats counts = %+v, want %+v", got, want)
		}
	}
}
