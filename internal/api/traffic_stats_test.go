package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

func getTrafficStats(
	t *testing.T,
	baseURL string,
	path string,
) (int, trafficStatsResponse, []byte) {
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
	var stats trafficStatsResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &stats); err != nil {
			t.Fatalf("decode %s: %v (%s)", path, err, body)
		}
	}
	return resp.StatusCode, stats, body
}

func TestTrafficStatsAPIWindowBucketsPreviousAndSampler(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	env.clock.Advance(2 * time.Hour)
	now := env.clock.Now()
	if !now.Equal(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("clock = %v", now)
	}
	ctx := t.Context()

	// Current window: 10:00 and 11:00 UTC today.
	if err := env.st.AddTrafficBucket(ctx,
		time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC).Unix(),
		10, 3, 1, 6, 1,
	); err != nil {
		t.Fatalf("seed 10:00: %v", err)
	}
	if err := env.st.AddTrafficBucket(ctx,
		time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC).Unix(),
		15, 4, 1, 10, 1,
	); err != nil {
		t.Fatalf("seed 11:00 first: %v", err)
	}
	if err := env.st.AddTrafficBucket(ctx,
		time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC).Unix(),
		5, 1, 1, 3, 1,
	); err != nil {
		t.Fatalf("seed 11:00 second: %v", err)
	}
	// Previous window: [2026-12-13T12:00Z, 2026-12-14T12:00Z).
	if err := env.st.AddTrafficBucket(ctx,
		time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC).Unix(),
		30, 10, 1, 19, 2,
	); err != nil {
		t.Fatalf("seed previous: %v", err)
	}
	if err := env.st.SaveTrafficSamplerState(ctx, store.TrafficSamplerState{
		FirstSuccessAt: "2026-12-15T11:00:00Z",
		LastSampleAt:   "2026-12-15T11:59:50Z",
		LastSuccessAt:  "2026-12-15T11:59:50Z",
		UpdatedAt:      "2026-12-15T11:59:50Z",
	}); err != nil {
		t.Fatalf("seed sampler state: %v", err)
	}

	status, stats, body := getTrafficStats(t, env.ts.URL, "/api/v1/traffic/stats")
	if status != http.StatusOK {
		t.Fatalf("default status = %d, body = %s", status, body)
	}
	if stats.From != "2026-12-14T12:00:00Z" ||
		stats.To != "2026-12-15T12:00:00Z" ||
		stats.Bucket != "hour" ||
		stats.MetricSource == "" ||
		!strings.Contains(stats.Notice, "waf_requests_total") {
		t.Fatalf("default envelope = %+v", stats)
	}
	if stats.TotalRequests != 30 || stats.Blocked != 8 ||
		stats.Observed != 3 || stats.Allowed != 19 || stats.Samples != 3 {
		t.Fatalf("default totals = %+v", stats)
	}
	if stats.Previous.From != "2026-12-13T12:00:00Z" ||
		stats.Previous.To != "2026-12-14T12:00:00Z" ||
		stats.Previous.TotalRequests != 30 ||
		stats.Previous.Blocked != 10 ||
		stats.Previous.Observed != 1 ||
		stats.Previous.Allowed != 19 ||
		stats.Previous.Samples != 2 {
		t.Fatalf("default previous = %+v", stats.Previous)
	}
	if len(stats.Buckets) != 24 {
		t.Fatalf("default buckets = %d, want 24", len(stats.Buckets))
	}
	if stats.Buckets[0].Start != "2026-12-14T12:00:00Z" ||
		stats.Buckets[0].Samples != 0 ||
		stats.Buckets[21].Start != "2026-12-15T09:00:00Z" ||
		stats.Buckets[22].Start != "2026-12-15T10:00:00Z" ||
		stats.Buckets[22].Requests != 10 ||
		stats.Buckets[22].Samples != 1 ||
		stats.Buckets[23].Start != "2026-12-15T11:00:00Z" ||
		stats.Buckets[23].Requests != 20 ||
		stats.Buckets[23].Blocked != 5 ||
		stats.Buckets[23].Observed != 2 ||
		stats.Buckets[23].Allowed != 13 ||
		stats.Buckets[23].Samples != 2 {
		t.Fatalf("default buckets = %+v", stats.Buckets)
	}
	if stats.Sampler.Status != "ok" ||
		stats.Sampler.IntervalSeconds != 15 ||
		stats.Sampler.RetentionSeconds != int64(32*24*60*60) ||
		stats.Sampler.LastSuccessAt == "" {
		t.Fatalf("sampler = %+v", stats.Sampler)
	}

	status, stats, body = getTrafficStats(
		t,
		env.ts.URL,
		"/api/v1/traffic/stats?from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T12%3A00%3A00Z&bucket=hour",
	)
	if status != http.StatusOK {
		t.Fatalf("2h status = %d, body = %s", status, body)
	}
	if len(stats.Buckets) != 2 || stats.TotalRequests != 30 ||
		stats.Previous.TotalRequests != 0 || stats.Previous.Samples != 0 {
		t.Fatalf("2h stats = %+v", stats)
	}
	if stats.Buckets[0].Requests != 10 || stats.Buckets[1].Requests != 20 {
		t.Fatalf("2h buckets = %+v", stats.Buckets)
	}

	status, stats, body = getTrafficStats(
		t,
		env.ts.URL,
		"/api/v1/traffic/stats?from=2026-12-14T00%3A00%3A00Z&to=2026-12-16T00%3A00%3A00Z&bucket=day",
	)
	if status != http.StatusOK {
		t.Fatalf("day status = %d, body = %s", status, body)
	}
	if len(stats.Buckets) != 2 ||
		stats.Buckets[0].Start != "2026-12-14T00:00:00Z" ||
		stats.Buckets[0].Requests != 30 ||
		stats.Buckets[0].Samples != 2 ||
		stats.Buckets[1].Start != "2026-12-15T00:00:00Z" ||
		stats.Buckets[1].Requests != 30 ||
		stats.Buckets[1].Samples != 3 ||
		stats.TotalRequests != 60 {
		t.Fatalf("day stats = %+v", stats)
	}
}

func TestTrafficStatsAPIEmptyErrorsAndStatuses(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	ctx := t.Context()

	status, stats, body := getTrafficStats(t, env.ts.URL, "/api/v1/traffic/stats")
	if status != http.StatusOK {
		t.Fatalf("empty status = %d, body = %s", status, body)
	}
	if stats.TotalRequests != 0 || stats.Samples != 0 ||
		stats.Previous.TotalRequests != 0 ||
		len(stats.Buckets) != 24 ||
		stats.Sampler.Status != "starting" {
		t.Fatalf("empty stats = %+v", stats)
	}
	for _, bucket := range stats.Buckets {
		if bucket.Requests != 0 || bucket.Samples != 0 {
			t.Fatalf("empty bucket = %+v", bucket)
		}
	}

	if err := env.st.SaveTrafficSamplerState(ctx, store.TrafficSamplerState{
		LastSampleAt:        "2026-12-15T09:59:50Z",
		LastError:           "metrics unavailable",
		ConsecutiveFailures: 2,
		UpdatedAt:           "2026-12-15T09:59:50Z",
	}); err != nil {
		t.Fatalf("save degraded state: %v", err)
	}
	_, stats, _ = getTrafficStats(t, env.ts.URL, "/api/v1/traffic/stats")
	if stats.Sampler.Status != "degraded" ||
		stats.Sampler.ConsecutiveFailures != 2 ||
		stats.Sampler.LastError != "metrics unavailable" {
		t.Fatalf("degraded sampler = %+v", stats.Sampler)
	}

	if err := env.st.SaveTrafficSamplerState(ctx, store.TrafficSamplerState{
		FirstSuccessAt: "2026-12-15T09:00:00Z",
		LastSampleAt:   "2026-12-15T09:00:00Z",
		LastSuccessAt:  "2026-12-15T09:00:00Z",
		UpdatedAt:      "2026-12-15T09:00:00Z",
	}); err != nil {
		t.Fatalf("save stale state: %v", err)
	}
	_, stats, _ = getTrafficStats(t, env.ts.URL, "/api/v1/traffic/stats")
	if stats.Sampler.Status != "degraded" {
		t.Fatalf("stale sampler status = %q", stats.Sampler.Status)
	}

	before, err := env.st.SumTrafficRange(ctx, 0, env.clock.Now().Unix()+1)
	if err != nil {
		t.Fatalf("sum before: %v", err)
	}
	for _, query := range []string{
		"unknown=1",
		"from=",
		"from=not-a-time",
		"from=2026-12-15T12%3A00%3A00Z&to=2026-12-15T10%3A00%3A00Z",
		"from=2026-11-01T00%3A00%3A00Z&to=2026-12-15T00%3A00%3A00Z",
		"bucket=minute",
		"from=2026-12-15T10%3A00%3A00Z&from=2026-12-15T11%3A00%3A00Z",
	} {
		status, _, body := getTrafficStats(
			t, env.ts.URL, "/api/v1/traffic/stats?"+query,
		)
		if status != http.StatusBadRequest {
			t.Fatalf("GET ?%s status = %d, want 400, body = %s", query, status, body)
		}
		var problem problemResponse
		if err := json.Unmarshal(body, &problem); err != nil || problem.Status != http.StatusBadRequest {
			t.Fatalf("problem %s = %+v, %v", query, problem, err)
		}
	}
	resp, err := http.Post(
		env.ts.URL+"/api/v1/traffic/stats", "application/json", strings.NewReader(`{}`),
	)
	if err != nil {
		t.Fatalf("POST traffic stats: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed ||
		resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST status/allow = %d/%q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	after, err := env.st.SumTrafficRange(ctx, 0, env.clock.Now().Unix()+1)
	if err != nil {
		t.Fatalf("sum after: %v", err)
	}
	if before != after {
		t.Fatalf("traffic stats GET mutated buckets: %+v -> %+v", before, after)
	}
}

func TestTrafficStatsAPIRequestQueryEncoding(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	query := url.Values{}
	query.Set("from", "2026-12-15T08:00:00Z")
	query.Set("to", "2026-12-15T10:00:00Z")
	query.Set("bucket", "hour")
	req := httptest.NewRequest(
		http.MethodGet,
		"/api/v1/traffic/stats?"+query.Encode(),
		nil,
	)
	rec := httptest.NewRecorder()
	env.ts.Config.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("encoded query status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
