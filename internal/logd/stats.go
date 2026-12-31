package logd

import (
	"context"
	"fmt"
	"time"
)

const (
	// EventStatsBucketHour groups event counts by UTC hour.
	EventStatsBucketHour = "hour"

	// EventStatsBucketDay groups event counts by UTC day.
	EventStatsBucketDay = "day"

	// DefaultEventStatsWindow is the default lookback when from is omitted.
	DefaultEventStatsWindow = 24 * time.Hour

	// MaxEventStatsWindow bounds one stats query to 31 days.
	MaxEventStatsWindow = 31 * 24 * time.Hour

	// MaxEventStatsTopN bounds by_stage, by_family, top_rules and by_site entries.
	MaxEventStatsTopN = 10
)

// EventStatsQuery describes one bounded, read-only aggregate over stored WAF
// events. It never counts requests that were not stored as events.
type EventStatsQuery struct {
	SiteID string
	From   time.Time
	To     time.Time
	Bucket string
}

// EventCount is one deterministic key/count aggregate ordered by count
// descending, then key ascending.
type EventCount struct {
	Key   string
	Count int64
}

// EventSiteCount is one deterministic per-site aggregate ordered by total
// descending, then site_id ascending.
type EventSiteCount struct {
	SiteID     string
	Total      int64
	Blocked    int64
	Observed   int64
	Allowed    int64
	WouldBlock int64
}

// EventStatsBucket is one UTC-aligned time bucket of stored event counts.
type EventStatsBucket struct {
	Start      time.Time
	Total      int64
	Blocked    int64
	Observed   int64
	Allowed    int64
	WouldBlock int64
}

// EventStatsPrevious is the summary of the equal-length window immediately
// before an EventStats query. Its counts use the same definitions as the
// current window totals.
type EventStatsPrevious struct {
	From        time.Time
	To          time.Time
	TotalEvents int64
	Blocked     int64
	Observed    int64
	Allowed     int64
	WouldBlock  int64
}

// EventStats is the bounded aggregate returned for stored WAF events.
// Blocked counts action=block; Observed counts allow events with would_block
// set; Allowed counts allow events without would_block; WouldBlock counts
// every event flagged would_block regardless of action.
type EventStats struct {
	Query       EventStatsQuery
	TotalEvents int64
	Blocked     int64
	Observed    int64
	Allowed     int64
	WouldBlock  int64
	Previous    EventStatsPrevious
	BySite      []EventSiteCount
	ByStage     []EventCount
	ByFamily    []EventCount
	TopRules    []EventCount
	Buckets     []EventStatsBucket
}

// NormalizeEventStatsQuery applies documented defaults (to defaults to now,
// from defaults to to-24h, bucket defaults to hour) and validates the site,
// bucket, time ordering, and the 31-day range bound.
func NormalizeEventStatsQuery(
	query EventStatsQuery,
	now time.Time,
) (EventStatsQuery, error) {
	switch query.Bucket {
	case "":
		query.Bucket = EventStatsBucketHour
	case EventStatsBucketHour, EventStatsBucketDay:
	default:
		return EventStatsQuery{}, invalidEventQuery("bucket must be hour or day")
	}
	if query.SiteID != "" {
		if err := validateIdentifier("site_id", query.SiteID, true); err != nil {
			return EventStatsQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.To.IsZero() {
		if now.IsZero() {
			return EventStatsQuery{}, invalidEventQuery("to must be an RFC3339 timestamp")
		}
		query.To = now
	}
	if query.From.IsZero() {
		query.From = query.To.Add(-DefaultEventStatsWindow)
	}
	query.From = query.From.UTC()
	query.To = query.To.UTC()
	if !query.From.Before(query.To) {
		return EventStatsQuery{}, invalidEventQuery("from must be before to")
	}
	if query.To.Sub(query.From) > MaxEventStatsWindow {
		return EventStatsQuery{}, invalidEventQuery("time range must not exceed 31 days")
	}
	return query, nil
}

// eventStatAggregateColumns is shared by the totals and bucket queries so
// the four counters cannot drift apart.
const eventStatAggregateColumns = `COALESCE(SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN action = 'allow' AND would_block <> 0 THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN action = 'allow' AND would_block = 0 THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN would_block <> 0 THEN 1 ELSE 0 END), 0)`

// QueryEventStats computes bounded aggregates using the current clock.
func (r *EventReader) QueryEventStats(
	ctx context.Context,
	query EventStatsQuery,
) (EventStats, error) {
	if r == nil || r.db == nil {
		return EventStats{}, ErrEventQueryUnavailable
	}
	return r.QueryEventStatsAt(ctx, query, time.Now())
}

// QueryEventStatsAt computes bounded aggregates using an explicit clock.
func (r *EventReader) QueryEventStatsAt(
	ctx context.Context,
	query EventStatsQuery,
	now time.Time,
) (EventStats, error) {
	if r == nil || r.db == nil {
		return EventStats{}, ErrEventQueryUnavailable
	}
	normalized, err := NormalizeEventStatsQuery(query, now)
	if err != nil {
		return EventStats{}, err
	}
	return r.QueryEventStatsNormalized(ctx, normalized)
}

// QueryEventStatsNormalized computes aggregates for a normalized query.
func (r *EventReader) QueryEventStatsNormalized(
	ctx context.Context,
	query EventStatsQuery,
) (EventStats, error) {
	if r == nil || r.db == nil {
		return EventStats{}, ErrEventQueryUnavailable
	}
	return r.queryEventStats(ctx, query)
}

func (r *EventReader) queryEventStats(
	ctx context.Context,
	query EventStatsQuery,
) (EventStats, error) {
	where, args := eventStatsWhere(query.From, query.To, query.SiteID)

	stats := EventStats{
		Query:    query,
		BySite:   make([]EventSiteCount, 0, MaxEventStatsTopN),
		ByStage:  make([]EventCount, 0, MaxEventStatsTopN),
		ByFamily: make([]EventCount, 0, MaxEventStatsTopN),
		TopRules: make([]EventCount, 0, MaxEventStatsTopN),
		Buckets:  make([]EventStatsBucket, 0),
	}

	if err := r.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*), `+eventStatAggregateColumns+`
		FROM events WHERE `+where,
		args...,
	).Scan(
		&stats.TotalEvents,
		&stats.Blocked,
		&stats.Observed,
		&stats.Allowed,
		&stats.WouldBlock,
	); err != nil {
		return EventStats{}, fmt.Errorf("query event stats totals: %w", err)
	}

	previousTo := query.From
	previousFrom := previousTo.Add(-query.To.Sub(query.From))
	stats.Previous = EventStatsPrevious{
		From: previousFrom.UTC(),
		To:   previousTo.UTC(),
	}
	previousWhere, previousArgs := eventStatsWhere(previousFrom, previousTo, query.SiteID)
	if err := r.db.QueryRowContext(
		ctx,
		`SELECT COUNT(*), `+eventStatAggregateColumns+`
		FROM events WHERE `+previousWhere,
		previousArgs...,
	).Scan(
		&stats.Previous.TotalEvents,
		&stats.Previous.Blocked,
		&stats.Previous.Observed,
		&stats.Previous.Allowed,
		&stats.Previous.WouldBlock,
	); err != nil {
		return EventStats{}, fmt.Errorf("query previous event stats totals: %w", err)
	}

	bySite, err := r.queryEventStatsBySite(ctx, where, args)
	if err != nil {
		return EventStats{}, err
	}
	stats.BySite = bySite

	for _, topN := range []struct {
		label  string
		query  string
		target *[]EventCount
	}{
		{
			label: "by stage",
			query: "SELECT stage, COUNT(*) FROM events WHERE " + where +
				" GROUP BY stage ORDER BY COUNT(*) DESC, stage ASC LIMIT ?",
			target: &stats.ByStage,
		},
		{
			label: "by family",
			query: "SELECT family, COUNT(*) FROM events WHERE " + where +
				" GROUP BY family ORDER BY COUNT(*) DESC, family ASC LIMIT ?",
			target: &stats.ByFamily,
		},
		{
			label: "top rules",
			query: "SELECT rule_id, COUNT(*) FROM events WHERE " + where +
				" AND rule_id <> '' GROUP BY rule_id ORDER BY COUNT(*) DESC, rule_id ASC LIMIT ?",
			target: &stats.TopRules,
		},
	} {
		counts, err := r.queryEventKeyCounts(
			ctx, topN.query, append(append([]any(nil), args...), MaxEventStatsTopN),
		)
		if err != nil {
			return EventStats{}, fmt.Errorf("query event stats %s: %w", topN.label, err)
		}
		*topN.target = counts
	}

	buckets, err := r.queryEventStatsBuckets(ctx, query, where, args)
	if err != nil {
		return EventStats{}, err
	}
	stats.Buckets = buckets
	return stats, nil
}

func eventStatsWhere(from, to time.Time, siteID string) (string, []any) {
	// Whitelist bypass decisions are not attack-log events and are excluded
	// from event statistics as well as the attack-log list/export.
	where := "ts_unix_ms >= ? AND ts_unix_ms < ? AND stage <> 'allowlist'"
	args := []any{from.UTC().UnixMilli(), to.UTC().UnixMilli()}
	if siteID != "" {
		where += " AND site_id = ?"
		args = append(args, siteID)
	}
	return where, args
}

func (r *EventReader) queryEventStatsBySite(
	ctx context.Context,
	where string,
	args []any,
) ([]EventSiteCount, error) {
	query := `SELECT site_id, COUNT(*), ` + eventStatAggregateColumns + `
		FROM events WHERE ` + where + `
		GROUP BY site_id
		ORDER BY COUNT(*) DESC, site_id ASC
		LIMIT ?`
	queryArgs := append(append([]any(nil), args...), MaxEventStatsTopN)
	rows, err := r.db.QueryContext(ctx, query, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("query event stats by site: %w", err)
	}
	defer rows.Close()

	counts := make([]EventSiteCount, 0, MaxEventStatsTopN)
	for rows.Next() {
		var count EventSiteCount
		if err := rows.Scan(
			&count.SiteID,
			&count.Total,
			&count.Blocked,
			&count.Observed,
			&count.Allowed,
			&count.WouldBlock,
		); err != nil {
			return nil, fmt.Errorf("scan event stats by site: %w", err)
		}
		counts = append(counts, count)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate event stats by site: %w", err)
	}
	return counts, nil
}

func (r *EventReader) queryEventKeyCounts(
	ctx context.Context,
	query string,
	args []any,
) ([]EventCount, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	counts := make([]EventCount, 0, MaxEventStatsTopN)
	for rows.Next() {
		var count EventCount
		if err := rows.Scan(&count.Key, &count.Count); err != nil {
			return nil, err
		}
		counts = append(counts, count)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return counts, nil
}

func (r *EventReader) queryEventStatsBuckets(
	ctx context.Context,
	query EventStatsQuery,
	where string,
	args []any,
) ([]EventStatsBucket, error) {
	bucketDuration := time.Hour
	if query.Bucket == EventStatsBucketDay {
		bucketDuration = 24 * time.Hour
	}
	bucketMS := bucketDuration.Milliseconds()

	queryText := `SELECT (ts_unix_ms / ?) AS bucket_index,
			COUNT(*), ` + eventStatAggregateColumns + `
		FROM events WHERE ` + where + `
		GROUP BY (ts_unix_ms / ?)
		ORDER BY bucket_index ASC`
	bucketArgs := make([]any, 0, len(args)+2)
	bucketArgs = append(bucketArgs, bucketMS)
	bucketArgs = append(bucketArgs, args...)
	bucketArgs = append(bucketArgs, bucketMS)

	rows, err := r.db.QueryContext(ctx, queryText, bucketArgs...)
	if err != nil {
		return nil, fmt.Errorf("query event stats buckets: %w", err)
	}
	defer rows.Close()

	grouped := make(map[int64]EventStatsBucket)
	for rows.Next() {
		var index int64
		var bucket EventStatsBucket
		if err := rows.Scan(
			&index,
			&bucket.Total,
			&bucket.Blocked,
			&bucket.Observed,
			&bucket.Allowed,
			&bucket.WouldBlock,
		); err != nil {
			return nil, fmt.Errorf("scan event stats bucket: %w", err)
		}
		bucket.Start = time.UnixMilli(index * bucketMS).UTC()
		grouped[index] = bucket
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate event stats buckets: %w", err)
	}

	fromMS := query.From.UnixMilli()
	toMS := query.To.UnixMilli()
	if toMS <= fromMS {
		return []EventStatsBucket{}, nil
	}
	startIndex := floorDiv64(fromMS, bucketMS)
	endIndex := floorDiv64(toMS-1, bucketMS)
	buckets := make([]EventStatsBucket, 0, endIndex-startIndex+1)
	for index := startIndex; index <= endIndex; index++ {
		bucket, ok := grouped[index]
		if !ok {
			bucket = EventStatsBucket{
				Start: time.UnixMilli(index * bucketMS).UTC(),
			}
		}
		buckets = append(buckets, bucket)
	}
	return buckets, nil
}

func floorDiv64(value, divisor int64) int64 {
	quotient := value / divisor
	if value < 0 && value%divisor != 0 {
		quotient--
	}
	return quotient
}
