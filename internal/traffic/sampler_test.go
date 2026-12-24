package traffic

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

type mutableMetricsServer struct {
	mu     sync.Mutex
	status int
	body   string
}

func (m *mutableMetricsServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.status != 0 && m.status != http.StatusOK {
		http.Error(w, "metrics unavailable", m.status)
		return
	}
	_, _ = w.Write([]byte(m.body))
}

func (m *mutableMetricsServer) set(status int, body string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status = status
	m.body = body
}

func TestNormalizeAndFillTrafficStats(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 15, 12, 30, 10, 0, time.UTC)
	query, err := NormalizeStatsQuery(StatsQuery{}, now)
	if err != nil {
		t.Fatalf("NormalizeStatsQuery defaults: %v", err)
	}
	if query.Bucket != BucketHour ||
		!query.From.Equal(now.Add(-DefaultStatsWindow)) ||
		!query.To.Equal(now) {
		t.Fatalf("defaults = %+v", query)
	}
	for _, invalid := range []StatsQuery{
		{Bucket: "minute", To: now},
		{From: now, To: now},
		{From: now.Add(-MaxStatsWindow - time.Second), To: now},
	} {
		if _, err := NormalizeStatsQuery(invalid, now); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("NormalizeStatsQuery(%+v) error = %v, want ErrInvalidQuery", invalid, err)
		}
	}

	start, end := MinuteRange(
		time.Date(2026, 12, 15, 10, 0, 30, 0, time.UTC),
		time.Date(2026, 12, 15, 10, 2, 0, 0, time.UTC),
	)
	if start != time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC).Unix() ||
		end != time.Date(2026, 12, 15, 10, 2, 0, 0, time.UTC).Unix() {
		t.Fatalf("MinuteRange = %d, %d", start, end)
	}

	hourStart := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	query, err = NormalizeStatsQuery(StatsQuery{
		From:   hourStart,
		To:     hourStart.Add(3 * time.Hour),
		Bucket: BucketHour,
	}, now)
	if err != nil {
		t.Fatalf("NormalizeStatsQuery explicit: %v", err)
	}
	rows := []store.TrafficBucket{{
		BucketStartUnix: hourStart.Add(time.Hour).Unix(),
		Requests:        20,
		Blocked:         5,
		Observed:        2,
		Allowed:         13,
		Samples:         4,
	}}
	buckets, total, blocked, observed, allowed, samples := FillBuckets(query, rows)
	if len(buckets) != 3 ||
		!buckets[0].Start.Equal(hourStart) ||
		buckets[0].Samples != 0 ||
		buckets[1].Requests != 20 ||
		buckets[1].Samples != 4 ||
		!buckets[2].Start.Equal(hourStart.Add(2*time.Hour)) {
		t.Fatalf("filled buckets = %+v", buckets)
	}
	if total != 20 || blocked != 5 || observed != 2 || allowed != 13 || samples != 4 {
		t.Fatalf("totals = %d %d %d %d %d", total, blocked, observed, allowed, samples)
	}

	prevFrom, prevTo := PreviousWindow(query)
	if !prevFrom.Equal(hourStart.Add(-3*time.Hour)) || !prevTo.Equal(hourStart) {
		t.Fatalf("previous window = %v..%v", prevFrom, prevTo)
	}
}

func TestSamplerTracksDeltasResetGapsAndRetention(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	metrics := &mutableMetricsServer{}
	server := httptest.NewServer(metrics)
	t.Cleanup(server.Close)

	now := time.Date(2026, 12, 15, 10, 0, 5, 0, time.UTC)
	sampler, err := NewSampler(SamplerOptions{
		MetricsURL: server.URL,
		Store:      st,
		Now:        func() time.Time { return now },
		Retention:  10 * time.Minute,
		PruneEvery: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewSampler: %v", err)
	}

	// First successful sample establishes only the baseline.
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 100
waf_requests_total{site="a",action="block",stage="waf_common"} 10
waf_requests_total{site="a",action="observe",stage="waf_vuln"} 2
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("first SampleOnce: %v", err)
	}
	if sum, err := st.SumTrafficRange(ctx, 0, now.Unix()+1); err != nil || sum.Requests != 0 {
		t.Fatalf("baseline created bucket: %+v, %v", sum, err)
	}

	// Second sample within the same minute records deltas and increments samples.
	now = now.Add(15 * time.Second)
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 150
waf_requests_total{site="a",action="block",stage="waf_common"} 15
waf_requests_total{site="a",action="observe",stage="waf_vuln"} 4
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("second SampleOnce: %v", err)
	}
	// A third sample in the same minute accumulates.
	now = now.Add(15 * time.Second)
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 170
waf_requests_total{site="a",action="block",stage="waf_common"} 20
waf_requests_total{site="a",action="observe",stage="waf_vuln"} 4
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("third SampleOnce: %v", err)
	}
	minuteStart := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC).Unix()
	sum, err := st.SumTrafficRange(ctx, minuteStart, minuteStart+60)
	if err != nil {
		t.Fatalf("SumTrafficRange: %v", err)
	}
	if sum.Requests != 82 || sum.Blocked != 10 || sum.Observed != 2 ||
		sum.Allowed != 70 || sum.Samples != 2 {
		t.Fatalf("accumulated minute = %+v", sum)
	}

	// A failed scrape saves degraded state and does not add a bucket.
	now = now.Add(15 * time.Second)
	metrics.set(http.StatusServiceUnavailable, "")
	if err := sampler.SampleOnce(ctx); err == nil {
		t.Fatal("SampleOnce succeeded for HTTP 503")
	}
	if sum, err := st.SumTrafficRange(ctx, minuteStart, minuteStart+60); err != nil || sum.Samples != 2 {
		t.Fatalf("failed scrape changed bucket: %+v, %v", sum, err)
	}
	state, err := st.GetTrafficSamplerState(ctx)
	if err != nil {
		t.Fatalf("GetTrafficSamplerState: %v", err)
	}
	if state.ConsecutiveFailures != 1 || state.LastError == "" ||
		state.LastSuccessAt == "" || state.LastSampleAt == "" {
		t.Fatalf("failure state = %+v", state)
	}

	// Recovery attributes the accumulated delta to the next minute bucket.
	now = time.Date(2026, 12, 15, 10, 1, 5, 0, time.UTC)
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 200
waf_requests_total{site="a",action="block",stage="waf_common"} 21
waf_requests_total{site="a",action="observe",stage="waf_vuln"} 5
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("recovery SampleOnce: %v", err)
	}
	sum, err = st.SumTrafficRange(ctx, minuteStart+60, minuteStart+120)
	if err != nil {
		t.Fatalf("SumTrafficRange recovery: %v", err)
	}
	if sum.Requests != 32 || sum.Blocked != 1 || sum.Observed != 1 ||
		sum.Allowed != 30 || sum.Samples != 1 {
		t.Fatalf("recovery minute = %+v", sum)
	}
	state, err = st.GetTrafficSamplerState(ctx)
	if err != nil || state.ConsecutiveFailures != 0 || state.LastError != "" {
		t.Fatalf("recovered state = %+v, %v", state, err)
	}

	// Counter reset: current values below baseline contribute their full value.
	now = now.Add(15 * time.Second)
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 5
waf_requests_total{site="a",action="block",stage="waf_common"} 1
waf_requests_total{site="a",action="observe",stage="waf_vuln"} 0
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("reset SampleOnce: %v", err)
	}
	sum, err = st.SumTrafficRange(ctx, minuteStart+60, minuteStart+120)
	if err != nil {
		t.Fatalf("SumTrafficRange reset: %v", err)
	}
	if sum.Requests != 38 || sum.Blocked != 2 || sum.Observed != 1 ||
		sum.Allowed != 35 || sum.Samples != 2 {
		t.Fatalf("reset minute = %+v", sum)
	}

	// Retention pruning removes old buckets.
	now = now.Add(30 * time.Minute)
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 6
`)
	if err := sampler.SampleOnce(ctx); err != nil {
		t.Fatalf("prune SampleOnce: %v", err)
	}
	old, err := st.SumTrafficRange(ctx, minuteStart, minuteStart+60)
	if err != nil || old.Samples != 0 {
		t.Fatalf("old bucket not pruned: %+v, %v", old, err)
	}
}

func TestSamplerValidationAndState(t *testing.T) {
	t.Parallel()

	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := NewSampler(SamplerOptions{Store: st, MetricsURL: "http://example.com/__waf/metrics"}); err == nil ||
		!strings.Contains(err.Error(), "not loopback") {
		t.Fatalf("NewSampler non-loopback error = %v", err)
	}
	if _, err := NewSampler(SamplerOptions{MetricsURL: "http://127.0.0.1:18080/__waf/metrics"}); err == nil {
		t.Fatal("NewSampler accepted missing store")
	}

	metrics := &mutableMetricsServer{}
	server := httptest.NewServer(metrics)
	t.Cleanup(server.Close)
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	sampler, err := NewSampler(SamplerOptions{
		MetricsURL: server.URL,
		Store:      st,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSampler: %v", err)
	}
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow",stage="none"} 1
`)
	if err := sampler.SampleOnce(t.Context()); err != nil {
		t.Fatalf("SampleOnce: %v", err)
	}
	state, err := st.GetTrafficSamplerState(t.Context())
	if err != nil {
		t.Fatalf("GetTrafficSamplerState: %v", err)
	}
	if state.FirstSuccessAt == "" || state.LastSuccessAt == "" ||
		state.LastSampleAt == "" || state.ConsecutiveFailures != 0 {
		t.Fatalf("state = %+v", state)
	}

	// Parse error is recorded as a failure without overwriting baseline.
	metrics.set(http.StatusOK, `waf_requests_total{site="a",action="allow"} bad`)
	if err := sampler.SampleOnce(t.Context()); err == nil {
		t.Fatal("SampleOnce succeeded for malformed metrics")
	}
	state, err = st.GetTrafficSamplerState(t.Context())
	if err != nil || state.ConsecutiveFailures != 1 ||
		!strings.Contains(state.LastError, "value") {
		t.Fatalf("parse failure state = %+v, %v", state, err)
	}
}

func TestSamplerRunStopsWithContext(t *testing.T) {
	t.Parallel()

	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	metrics := &mutableMetricsServer{}
	metrics.set(http.StatusOK, "waf_requests_total{action=\"allow\"} 1\n")
	server := httptest.NewServer(metrics)
	t.Cleanup(server.Close)

	sampler, err := NewSampler(SamplerOptions{
		MetricsURL: server.URL,
		Store:      st,
		Interval:   10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSampler: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		sampler.Run(ctx)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sampler.Run did not stop after context cancellation")
	}
	if _, err := st.GetTrafficSamplerState(t.Context()); err != nil {
		t.Fatalf("sampler state missing after run: %v", err)
	}
}
