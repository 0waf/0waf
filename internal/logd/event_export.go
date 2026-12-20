package logd

import (
	"context"
)

const (
	// DefaultEventExportLimit is the bounded default row cap for an event
	// export when limit is omitted.
	DefaultEventExportLimit = 1000

	// MaxEventExportLimit is the hard ceiling for one event export request.
	MaxEventExportLimit = 10000
)

// EventExportPage is one bounded, newest-first export batch. It never contains
// more than the requested export limit; HasMore reports whether additional
// matching events exist beyond the returned batch.
type EventExportPage struct {
	Events  []Event
	HasMore bool
}

// ValidateEventExportQuery checks export filters and the 1..10000 export limit
// without touching the database.
func ValidateEventExportQuery(query EventQuery) error {
	_, err := NormalizeEventExportQuery(query)
	return err
}

// NormalizeEventExportQuery applies export defaults and validation.
func NormalizeEventExportQuery(query EventQuery) (EventQuery, error) {
	return normalizeEventExportQuery(query)
}

func normalizeEventExportQuery(query EventQuery) (EventQuery, error) {
	if query.Limit == 0 {
		query.Limit = DefaultEventExportLimit
	}
	if query.Limit < 1 || query.Limit > MaxEventExportLimit {
		return EventQuery{}, invalidEventQuery(
			"limit must be between 1 and %d", MaxEventExportLimit,
		)
	}
	return normalizeEventFilters(query)
}

// QueryEventsExport runs one bounded read-only export query using the same
// deterministic ordering, filters, cursor, and parameterized SQL as
// QueryEvents, with the wider 1..10000 export limit. The query is always
// capped with SQL LIMIT and never scans an unbounded result set.
func (r *EventReader) QueryEventsExport(
	ctx context.Context,
	query EventQuery,
) (EventExportPage, error) {
	if r == nil || r.db == nil {
		return EventExportPage{}, ErrEventQueryUnavailable
	}
	normalized, err := NormalizeEventExportQuery(query)
	if err != nil {
		return EventExportPage{}, err
	}
	return r.QueryEventsExportNormalized(ctx, normalized)
}

// QueryEventsExportNormalized runs an export query for a normalized query.
func (r *EventReader) QueryEventsExportNormalized(
	ctx context.Context,
	query EventQuery,
) (EventExportPage, error) {
	if r == nil || r.db == nil {
		return EventExportPage{}, ErrEventQueryUnavailable
	}
	events, hasMore, _, _, err := r.scanEvents(
		ctx, query, "query events for export", "scan event export row", "iterate event export rows",
	)
	if err != nil {
		return EventExportPage{}, err
	}
	return EventExportPage{Events: events, HasMore: hasMore}, nil
}
