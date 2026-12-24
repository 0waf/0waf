// Package traffic samples loopback data-plane request counters into bounded
// control-plane buckets and serves read-only traffic statistics.
package traffic

import (
	"errors"
	"fmt"
	"time"

	"github.com/0waf/0waf/internal/store"
)

const (
	// MetricRequests is the loopback Prometheus counter sampled by the
	// control plane.
	MetricRequests = "waf_requests_total"

	// MetricSource identifies the source of sampled traffic statistics.
	MetricSource = "nginx_waf_requests_total"

	// Notice documents the scope and known limits of sampled traffic data.
	Notice = "Sampled from the loopback NGINX metrics endpoint /__waf/metrics (waf_requests_total). " +
		"Counts are final request decisions; counters reset on NGINX/container restart; " +
		"missing sample intervals have samples=0."

	// BucketHour groups minute samples into UTC hours.
	BucketHour = "hour"

	// BucketDay groups minute samples into UTC days.
	BucketDay = "day"

	// DefaultStatsWindow is the default lookback when from is omitted.
	DefaultStatsWindow = 24 * time.Hour

	// MaxStatsWindow bounds one traffic stats query to 31 days.
	MaxStatsWindow = 31 * 24 * time.Hour

	// DefaultSampleInterval is the default metrics scrape interval.
	DefaultSampleInterval = 15 * time.Second

	// DefaultRetention bounds stored minute buckets to slightly more than the
	// maximum query window.
	DefaultRetention = 32 * 24 * time.Hour

	// DefaultPruneInterval limits retention cleanup frequency.
	DefaultPruneInterval = time.Hour

	// DefaultMaxMetricsBytes bounds one metrics scrape response.
	DefaultMaxMetricsBytes = 4 << 20
)

// ErrInvalidQuery reports an invalid traffic statistics query.
var ErrInvalidQuery = errors.New("invalid traffic stats query")

// StatsQuery describes one bounded UTC traffic statistics query.
type StatsQuery struct {
	From   time.Time
	To     time.Time
	Bucket string
}

// StatsPrevious is the summary of the previous equal-length window.
type StatsPrevious struct {
	From          time.Time
	To            time.Time
	TotalRequests int64
	Blocked       int64
	Observed      int64
	Allowed       int64
	Samples       int64
}

// Bucket is one UTC-aligned aggregated traffic bucket. Samples counts
// successful sampled deltas contributing to the bucket; zero means no
// sample covered that interval.
type Bucket struct {
	Start    time.Time
	Requests int64
	Blocked  int64
	Observed int64
	Allowed  int64
	Samples  int64
}

// Stats is the bounded response model for sampled traffic.
type Stats struct {
	Query         StatsQuery
	TotalRequests int64
	Blocked       int64
	Observed      int64
	Allowed       int64
	Samples       int64
	Previous      StatsPrevious
	Buckets       []Bucket
}

// NormalizeStatsQuery applies defaults and validates the bucket, time order
// and 31-day range bound.
func NormalizeStatsQuery(query StatsQuery, now time.Time) (StatsQuery, error) {
	switch query.Bucket {
	case "":
		query.Bucket = BucketHour
	case BucketHour, BucketDay:
	default:
		return StatsQuery{}, fmt.Errorf("%w: bucket must be hour or day", ErrInvalidQuery)
	}
	if query.To.IsZero() {
		if now.IsZero() {
			return StatsQuery{}, fmt.Errorf("%w: to must be an RFC3339 timestamp", ErrInvalidQuery)
		}
		query.To = now
	}
	if query.From.IsZero() {
		query.From = query.To.Add(-DefaultStatsWindow)
	}
	query.From = query.From.UTC()
	query.To = query.To.UTC()
	if !query.From.Before(query.To) {
		return StatsQuery{}, fmt.Errorf("%w: from must be before to", ErrInvalidQuery)
	}
	if query.To.Sub(query.From) > MaxStatsWindow {
		return StatsQuery{}, fmt.Errorf("%w: time range must not exceed 31 days", ErrInvalidQuery)
	}
	return query, nil
}

// BucketSeconds returns the UTC aggregation bucket size in seconds.
func BucketSeconds(bucket string) (int64, error) {
	switch bucket {
	case BucketHour:
		return int64(time.Hour / time.Second), nil
	case BucketDay:
		return int64(24 * time.Hour / time.Second), nil
	default:
		return 0, fmt.Errorf("%w: bucket must be hour or day", ErrInvalidQuery)
	}
}

// MinuteRange returns the inclusive minute-aligned bounds covering
// [from, to): [start, end) in Unix seconds. Traffic is aggregated in minute
// buckets, so samples within the boundary minutes are included.
func MinuteRange(from, to time.Time) (int64, int64) {
	fromSec := from.UTC().Unix()
	toSec := to.UTC().Unix()
	start := floorDiv64(fromSec, 60) * 60
	if toSec <= fromSec {
		return start, start
	}
	end := floorDiv64(toSec-1, 60)*60 + 60
	return start, end
}

// FillBuckets fills missing UTC buckets with Samples=0 and totals all
// returned bucket values. Rows must already be aggregated at BucketSeconds
// resolution by the store.
func FillBuckets(
	query StatsQuery,
	rows []store.TrafficBucket,
) ([]Bucket, int64, int64, int64, int64, int64) {
	bucketSeconds, err := BucketSeconds(query.Bucket)
	if err != nil {
		return []Bucket{}, 0, 0, 0, 0, 0
	}
	fromSec := query.From.UTC().Unix()
	toSec := query.To.UTC().Unix()
	if toSec <= fromSec {
		return []Bucket{}, 0, 0, 0, 0, 0
	}
	startIndex := floorDiv64(fromSec, bucketSeconds)
	endIndex := floorDiv64(toSec-1, bucketSeconds)
	byStart := make(map[int64]store.TrafficBucket, len(rows))
	for _, row := range rows {
		byStart[row.BucketStartUnix] = row
	}
	buckets := make([]Bucket, 0, endIndex-startIndex+1)
	var totalRequests, blocked, observed, allowed, samples int64
	for index := startIndex; index <= endIndex; index++ {
		startUnix := index * bucketSeconds
		row := byStart[startUnix]
		buckets = append(buckets, Bucket{
			Start:    time.Unix(startUnix, 0).UTC(),
			Requests: row.Requests,
			Blocked:  row.Blocked,
			Observed: row.Observed,
			Allowed:  row.Allowed,
			Samples:  row.Samples,
		})
		totalRequests += row.Requests
		blocked += row.Blocked
		observed += row.Observed
		allowed += row.Allowed
		samples += row.Samples
	}
	return buckets, totalRequests, blocked, observed, allowed, samples
}

// PreviousWindow returns the equal-length window immediately before query.
func PreviousWindow(query StatsQuery) (time.Time, time.Time) {
	to := query.From.UTC()
	from := to.Add(-query.To.Sub(query.From))
	return from, to
}

func floorDiv64(value, divisor int64) int64 {
	quotient := value / divisor
	if value < 0 && value%divisor != 0 {
		quotient--
	}
	return quotient
}
