package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// TrafficBucket is one UTC minute bucket of sampled data-plane request
// decisions. Requests equals Blocked + Observed + Allowed.
type TrafficBucket struct {
	BucketStartUnix int64
	Requests        int64
	Blocked         int64
	Observed        int64
	Allowed         int64
	Samples         int64
}

// TrafficSamplerState is the persisted health and coverage watermark of the
// loopback traffic metrics sampler.
type TrafficSamplerState struct {
	FirstSuccessAt      string
	LastSampleAt        string
	LastSuccessAt       string
	LastError           string
	ConsecutiveFailures int64
	UpdatedAt           string
}

func normalizeOptionalStoredTime(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parsed, err := parseStoredTime(value)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return formatStoredTime(parsed), nil
}

func validateTrafficBucket(bucket TrafficBucket) error {
	if bucket.BucketStartUnix < 0 || bucket.BucketStartUnix%60 != 0 {
		return fmt.Errorf("%w: bucket_start_unix must be a non-negative minute boundary", ErrInvalidInput)
	}
	if bucket.Requests < 0 || bucket.Blocked < 0 || bucket.Observed < 0 ||
		bucket.Allowed < 0 || bucket.Samples < 0 {
		return fmt.Errorf("%w: traffic counters must not be negative", ErrInvalidInput)
	}
	return nil
}

// GetTrafficSamplerState returns the singleton sampler state or ErrNotFound.
func (s *Store) GetTrafficSamplerState(ctx context.Context) (TrafficSamplerState, error) {
	var state TrafficSamplerState
	err := s.db.QueryRowContext(ctx, `
		SELECT first_success_at, last_sample_at, last_success_at,
			last_error, consecutive_failures, updated_at
		FROM traffic_sampler_state
		WHERE id = 1
	`).Scan(
		&state.FirstSuccessAt,
		&state.LastSampleAt,
		&state.LastSuccessAt,
		&state.LastError,
		&state.ConsecutiveFailures,
		&state.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return TrafficSamplerState{}, fmt.Errorf("%w: traffic sampler state", ErrNotFound)
	}
	if err != nil {
		return TrafficSamplerState{}, fmt.Errorf("get traffic sampler state: %w", err)
	}
	return state, nil
}

// SaveTrafficSamplerState upserts the singleton sampler state.
func (s *Store) SaveTrafficSamplerState(ctx context.Context, state TrafficSamplerState) error {
	if state.ConsecutiveFailures < 0 {
		return fmt.Errorf("%w: consecutive_failures must not be negative", ErrInvalidInput)
	}
	if len(state.LastError) > 512 {
		return fmt.Errorf("%w: last_error exceeds 512 bytes", ErrInvalidInput)
	}
	var err error
	if state.FirstSuccessAt, err = normalizeOptionalStoredTime(state.FirstSuccessAt); err != nil {
		return err
	}
	if state.LastSampleAt, err = normalizeOptionalStoredTime(state.LastSampleAt); err != nil {
		return err
	}
	if state.LastSuccessAt, err = normalizeOptionalStoredTime(state.LastSuccessAt); err != nil {
		return err
	}
	updatedAt := strings.TrimSpace(state.UpdatedAt)
	if updatedAt == "" {
		updatedAt = nowStoredTime()
	} else if state.UpdatedAt, err = normalizeOptionalStoredTime(updatedAt); err != nil {
		return err
	} else {
		updatedAt = state.UpdatedAt
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO traffic_sampler_state (
			id, first_success_at, last_sample_at, last_success_at,
			last_error, consecutive_failures, updated_at
		)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			first_success_at = excluded.first_success_at,
			last_sample_at = excluded.last_sample_at,
			last_success_at = excluded.last_success_at,
			last_error = excluded.last_error,
			consecutive_failures = excluded.consecutive_failures,
			updated_at = excluded.updated_at
	`, state.FirstSuccessAt, state.LastSampleAt, state.LastSuccessAt,
		state.LastError, state.ConsecutiveFailures, updatedAt); err != nil {
		return fmt.Errorf("save traffic sampler state: %w", err)
	}
	return nil
}

// AddTrafficBucket increments one UTC minute bucket. It is safe to call for
// every successful sample interval within the same minute.
func (s *Store) AddTrafficBucket(
	ctx context.Context,
	bucketStartUnix int64,
	requests, blocked, observed, allowed, samples int64,
) error {
	bucket := TrafficBucket{
		BucketStartUnix: bucketStartUnix,
		Requests:        requests,
		Blocked:         blocked,
		Observed:        observed,
		Allowed:         allowed,
		Samples:         samples,
	}
	if err := validateTrafficBucket(bucket); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO traffic_buckets (
			bucket_start_unix, requests, blocked, observed, allowed, samples
		)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(bucket_start_unix) DO UPDATE SET
			requests = traffic_buckets.requests + excluded.requests,
			blocked = traffic_buckets.blocked + excluded.blocked,
			observed = traffic_buckets.observed + excluded.observed,
			allowed = traffic_buckets.allowed + excluded.allowed,
			samples = traffic_buckets.samples + excluded.samples
	`, bucket.BucketStartUnix, bucket.Requests, bucket.Blocked,
		bucket.Observed, bucket.Allowed, bucket.Samples); err != nil {
		return fmt.Errorf("add traffic bucket: %w", err)
	}
	return nil
}

// PruneTrafficBuckets deletes minute buckets older than beforeUnix.
func (s *Store) PruneTrafficBuckets(ctx context.Context, beforeUnix int64) (int64, error) {
	result, err := s.db.ExecContext(ctx,
		`DELETE FROM traffic_buckets WHERE bucket_start_unix < ?`,
		beforeUnix,
	)
	if err != nil {
		return 0, fmt.Errorf("prune traffic buckets: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count pruned traffic buckets: %w", err)
	}
	return deleted, nil
}

// QueryTrafficBuckets aggregates stored UTC minute buckets into the
// requested UTC bucket size. Only buckets with at least one stored sample row
// are returned; callers fill uncovered intervals with Samples=0.
func (s *Store) QueryTrafficBuckets(
	ctx context.Context,
	fromUnix, toUnix, bucketSeconds int64,
) ([]TrafficBucket, error) {
	if bucketSeconds <= 0 {
		return nil, fmt.Errorf("%w: bucketSeconds must be positive", ErrInvalidInput)
	}
	if toUnix <= fromUnix {
		return []TrafficBucket{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT (bucket_start_unix / ?) * ? AS bucket_start,
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(blocked), 0),
			COALESCE(SUM(observed), 0),
			COALESCE(SUM(allowed), 0),
			COALESCE(SUM(samples), 0)
		FROM traffic_buckets
		WHERE bucket_start_unix >= ? AND bucket_start_unix < ?
		GROUP BY bucket_start
		ORDER BY bucket_start ASC
	`, bucketSeconds, bucketSeconds, fromUnix, toUnix)
	if err != nil {
		return nil, fmt.Errorf("query traffic buckets: %w", err)
	}
	defer rows.Close()

	buckets := make([]TrafficBucket, 0)
	for rows.Next() {
		var bucket TrafficBucket
		if err := rows.Scan(
			&bucket.BucketStartUnix,
			&bucket.Requests,
			&bucket.Blocked,
			&bucket.Observed,
			&bucket.Allowed,
			&bucket.Samples,
		); err != nil {
			return nil, fmt.Errorf("scan traffic bucket: %w", err)
		}
		buckets = append(buckets, bucket)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate traffic buckets: %w", err)
	}
	return buckets, nil
}

// SumTrafficRange returns the aggregate of stored minute buckets in
// [fromUnix, toUnix).
func (s *Store) SumTrafficRange(
	ctx context.Context,
	fromUnix, toUnix int64,
) (TrafficBucket, error) {
	var bucket TrafficBucket
	if toUnix <= fromUnix {
		return bucket, nil
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(requests), 0),
			COALESCE(SUM(blocked), 0),
			COALESCE(SUM(observed), 0),
			COALESCE(SUM(allowed), 0),
			COALESCE(SUM(samples), 0)
		FROM traffic_buckets
		WHERE bucket_start_unix >= ? AND bucket_start_unix < ?
	`, fromUnix, toUnix).Scan(
		&bucket.Requests,
		&bucket.Blocked,
		&bucket.Observed,
		&bucket.Allowed,
		&bucket.Samples,
	); err != nil {
		return TrafficBucket{}, fmt.Errorf("sum traffic range: %w", err)
	}
	return bucket, nil
}
