package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func mustStoreTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := parseStoredTime(value)
	if err != nil {
		t.Fatalf("parseStoredTime(%q): %v", value, err)
	}
	return parsed
}

func TestTrafficBucketsAndSamplerState(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.GetTrafficSamplerState(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing sampler state error = %v, want ErrNotFound", err)
	}

	state := TrafficSamplerState{
		FirstSuccessAt:      "2026-12-15T10:00:00Z",
		LastSampleAt:        "2026-12-15T10:05:00Z",
		LastSuccessAt:       "2026-12-15T10:05:00Z",
		LastError:           "",
		ConsecutiveFailures: 0,
		UpdatedAt:           "2026-12-15T10:05:00Z",
	}
	if err := st.SaveTrafficSamplerState(ctx, state); err != nil {
		t.Fatalf("SaveTrafficSamplerState: %v", err)
	}
	gotState, err := st.GetTrafficSamplerState(ctx)
	if err != nil {
		t.Fatalf("GetTrafficSamplerState: %v", err)
	}
	if gotState.FirstSuccessAt != formatStoredTime(mustStoreTime(t, state.FirstSuccessAt)) ||
		gotState.LastSampleAt != formatStoredTime(mustStoreTime(t, state.LastSampleAt)) ||
		gotState.LastSuccessAt != formatStoredTime(mustStoreTime(t, state.LastSuccessAt)) ||
		gotState.LastError != "" ||
		gotState.ConsecutiveFailures != 0 ||
		gotState.UpdatedAt != formatStoredTime(mustStoreTime(t, state.UpdatedAt)) {
		t.Fatalf("sampler state = %+v", gotState)
	}
	state.LastError = "sample failed"
	state.ConsecutiveFailures = 2
	if err := st.SaveTrafficSamplerState(ctx, state); err != nil {
		t.Fatalf("SaveTrafficSamplerState update: %v", err)
	}
	gotState, err = st.GetTrafficSamplerState(ctx)
	if err != nil || gotState.LastError != "sample failed" || gotState.ConsecutiveFailures != 2 {
		t.Fatalf("updated sampler state = %+v, %v", gotState, err)
	}

	base := int64(1_797_336_000) // 2026-12-15T10:00:00Z, minute aligned
	if err := st.AddTrafficBucket(ctx, base, 10, 2, 1, 7, 1); err != nil {
		t.Fatalf("AddTrafficBucket first: %v", err)
	}
	if err := st.AddTrafficBucket(ctx, base, 5, 1, 0, 4, 1); err != nil {
		t.Fatalf("AddTrafficBucket same minute: %v", err)
	}
	if err := st.AddTrafficBucket(ctx, base+60, 20, 8, 2, 10, 1); err != nil {
		t.Fatalf("AddTrafficBucket second minute: %v", err)
	}
	if err := st.AddTrafficBucket(ctx, base+3600, 30, 10, 0, 20, 1); err != nil {
		t.Fatalf("AddTrafficBucket second hour: %v", err)
	}

	sum, err := st.SumTrafficRange(ctx, base, base+7200)
	if err != nil {
		t.Fatalf("SumTrafficRange: %v", err)
	}
	if sum.Requests != 65 || sum.Blocked != 21 || sum.Observed != 3 ||
		sum.Allowed != 41 || sum.Samples != 4 {
		t.Fatalf("sum = %+v", sum)
	}

	hourly, err := st.QueryTrafficBuckets(ctx, base, base+7200, 3600)
	if err != nil {
		t.Fatalf("QueryTrafficBuckets hourly: %v", err)
	}
	if len(hourly) != 2 ||
		hourly[0].BucketStartUnix != base ||
		hourly[0].Requests != 35 ||
		hourly[0].Blocked != 11 ||
		hourly[0].Observed != 3 ||
		hourly[0].Allowed != 21 ||
		hourly[0].Samples != 3 ||
		hourly[1].BucketStartUnix != base+3600 ||
		hourly[1].Requests != 30 ||
		hourly[1].Blocked != 10 ||
		hourly[1].Allowed != 20 ||
		hourly[1].Samples != 1 {
		t.Fatalf("hourly buckets = %+v", hourly)
	}

	daily, err := st.QueryTrafficBuckets(ctx, base, base+7200, 86400)
	if err != nil {
		t.Fatalf("QueryTrafficBuckets daily: %v", err)
	}
	if len(daily) != 1 || daily[0].BucketStartUnix != base-(base%86400) ||
		daily[0].Requests != 65 || daily[0].Samples != 4 {
		t.Fatalf("daily buckets = %+v", daily)
	}

	deleted, err := st.PruneTrafficBuckets(ctx, base+3600)
	if err != nil {
		t.Fatalf("PruneTrafficBuckets: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("pruned = %d, want 2", deleted)
	}
	remaining, err := st.SumTrafficRange(ctx, base, base+7200)
	if err != nil {
		t.Fatalf("SumTrafficRange after prune: %v", err)
	}
	if remaining.Requests != 30 || remaining.Samples != 1 {
		t.Fatalf("remaining = %+v", remaining)
	}

	for _, test := range []struct {
		name    string
		start   int64
		request int64
	}{
		{name: "unaligned minute", start: base + 1, request: 0},
		{name: "negative start", start: -60, request: 0},
		{name: "negative requests", start: base, request: -1},
	} {
		t.Run("invalid "+test.name, func(t *testing.T) {
			err := st.AddTrafficBucket(ctx, test.start, test.request, 0, 0, 0, 1)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("AddTrafficBucket error = %v, want ErrInvalidInput", err)
			}
		})
	}
}
