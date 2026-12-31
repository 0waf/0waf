package logd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/cursor"
)

const (
	// DefaultEventQueryLimit is the page size used when a query does not
	// specify a limit.
	DefaultEventQueryLimit = 50

	// MaxEventQueryLimit bounds the number of events returned by one page.
	MaxEventQueryLimit = 200

	eventReaderOpenTimeout = 5 * time.Second
	maxEventCursorBytes    = 1024
)

var (
	// ErrEventQueryUnavailable reports that the event database is not
	// configured, missing, or cannot be opened read-only.
	ErrEventQueryUnavailable = errors.New("event query is unavailable")

	// ErrInvalidEventQuery reports a rejected filter, limit, or cursor.
	ErrInvalidEventQuery = errors.New("invalid event query")

	// ErrEventNotFound reports an unknown event ID.
	ErrEventNotFound = errors.New("event not found")
)

// EventQuery describes one bounded, deterministic event query. From is
// inclusive and To is exclusive. A zero From or To leaves that side of the
// time range unbounded. EventID filters the list to one exact event.
type EventQuery struct {
	SiteID    string
	From      time.Time
	To        time.Time
	Action    string
	RuleID    string
	EventType string
	EventID   string
	Stage     string
	Family    string
	ClientIP  string
	RequestID string
	Cursor    string
	Limit     int
}

// EventPage is one newest-first page of events. NextCursor is set only when
// HasMore is true.
type EventPage struct {
	Events     []Event `json:"events"`
	Total      int64   `json:"total"`
	NextCursor string  `json:"next_cursor,omitempty"`
	HasMore    bool    `json:"has_more"`
}

// EventReader is a read-only handle on the logd event database. It never
// creates the database or applies schema changes.
type EventReader struct {
	db *sql.DB
}

// OpenEventReader opens an existing event database in read-only, query-only
// mode. A missing path, missing file, or unsupported schema is reported as
// ErrEventQueryUnavailable.
func OpenEventReader(path string) (*EventReader, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: event database path is not configured", ErrEventQueryUnavailable)
	}
	if isMemoryDatabasePath(path) {
		return nil, fmt.Errorf("%w: in-memory event databases cannot be queried across processes", ErrEventQueryUnavailable)
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: event database does not exist", ErrEventQueryUnavailable)
		}
		return nil, fmt.Errorf("%w: inspect event database: %v", ErrEventQueryUnavailable, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: event database is not a regular file", ErrEventQueryUnavailable)
	}

	db, err := sql.Open("sqlite", eventReaderDSN(path))
	if err != nil {
		return nil, fmt.Errorf("%w: open event database: %v", ErrEventQueryUnavailable, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	fail := func(err error) (*EventReader, error) {
		_ = db.Close()
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), eventReaderOpenTimeout)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		return fail(fmt.Errorf("%w: ping event database: %v", ErrEventQueryUnavailable, err))
	}
	if err := verifyEventReaderSchema(ctx, db); err != nil {
		return fail(fmt.Errorf("%w: %v", ErrEventQueryUnavailable, err))
	}
	return &EventReader{db: db}, nil
}

func verifyEventReaderSchema(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("read event schema version: %w", err)
	}
	if version != eventSchemaVersion {
		return fmt.Errorf(
			"event database schema version %d is not supported (want %d)",
			version, eventSchemaVersion,
		)
	}

	var tableCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name = 'events'
	`).Scan(&tableCount); err != nil {
		return fmt.Errorf("inspect event schema: %w", err)
	}
	if tableCount != 1 {
		return errors.New("event database has no events table")
	}
	return nil
}

func eventReaderDSN(path string) string {
	u := url.URL{Scheme: "file", Path: path}
	query := u.Query()
	query.Set("mode", "ro")
	query.Set("_busy_timeout", "5000")
	query.Set("_query_only", "1")
	u.RawQuery = query.Encode()
	return u.String()
}

// Close releases the read-only database handle.
func (r *EventReader) Close() error {
	if r == nil || r.db == nil {
		return nil
	}
	return r.db.Close()
}

// ValidateEventQuery checks filters, time bounds, limit, and cursor without
// touching the database.
func ValidateEventQuery(query EventQuery) error {
	_, err := NormalizeEventQuery(query)
	return err
}

// NormalizeEventQuery applies defaults and validates one event query.
func NormalizeEventQuery(query EventQuery) (EventQuery, error) {
	return normalizeEventQuery(query)
}

func normalizeEventQuery(query EventQuery) (EventQuery, error) {
	if query.Limit == 0 {
		query.Limit = DefaultEventQueryLimit
	}
	if query.Limit < 1 || query.Limit > MaxEventQueryLimit {
		return EventQuery{}, invalidEventQuery(
			"limit must be between 1 and %d", MaxEventQueryLimit,
		)
	}
	return normalizeEventFilters(query)
}

func normalizeEventFilters(query EventQuery) (EventQuery, error) {
	if query.SiteID != "" {
		if err := validateIdentifier("site_id", query.SiteID, true); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.EventID != "" {
		if err := validateIdentifier("event_id", query.EventID, true); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.Action != "" {
		if err := validateActionFilter(query.Action); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.RuleID != "" {
		if err := validateToken("rule_id", query.RuleID, maxTokenBytes, true); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.EventType != "" {
		if err := validateToken("event_type", query.EventType, 64, true); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.Stage != "" {
		if err := validateEventFilterToken("stage", query.Stage); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.Family != "" {
		if err := validateEventFilterToken("family", query.Family); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if query.ClientIP != "" {
		canonical, err := canonicalizeEventClientIP(query.ClientIP)
		if err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
		query.ClientIP = canonical
	}
	if query.RequestID != "" {
		if err := validateIdentifier("request_id", query.RequestID, true); err != nil {
			return EventQuery{}, invalidEventQuery("%v", err)
		}
	}
	if !query.From.IsZero() && !query.To.IsZero() && !query.From.Before(query.To) {
		return EventQuery{}, invalidEventQuery("from must be before to")
	}
	if _, _, err := decodeEventCursor(query.Cursor); err != nil {
		return EventQuery{}, err
	}
	return query, nil
}

// validateEventFilterToken restricts stage/family query filters to the bounded
// lowercase token alphabet accepted by the event schema: at most 64 bytes of
// lowercase ASCII letters, digits, '_', '-', and '.'. Event values are still
// compared with parameter placeholders; this validator never builds SQL from
// the filter value.
func validateEventFilterToken(name, value string) error {
	if len(value) == 0 || len(value) > 64 {
		return fmt.Errorf("%s must be between 1 and 64 bytes", name)
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		ok := c >= 'a' && c <= 'z' ||
			c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf(
				"%s must use only lowercase letters, digits, '_', '-', or '.'",
				name,
			)
		}
	}
	return nil
}

func canonicalizeEventClientIP(value string) (string, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return "", errors.New("client_ip must be an IPv4 or IPv6 address")
	}
	return addr.Unmap().String(), nil
}

func invalidEventQuery(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidEventQuery, fmt.Sprintf(format, args...))
}

// scanEvents runs one bounded event query and decodes the requested page.
// It reports hasMore via limit+1 and returns the last scanned cursor fields.
func (r *EventReader) scanEvents(
	ctx context.Context,
	query EventQuery,
	queryErr, scanErr, iterateErr string,
) ([]Event, bool, int64, string, error) {
	cursorTS, cursorID, err := decodeEventCursor(query.Cursor)
	if err != nil {
		return nil, false, 0, "", err
	}
	sqlText, args := buildEventQuerySQL(query, cursorTS, cursorID, query.Limit+1)
	rows, err := r.db.QueryContext(ctx, sqlText, args...)
	if err != nil {
		return nil, false, 0, "", fmt.Errorf("%s: %w", queryErr, err)
	}
	defer rows.Close()

	events := make([]Event, 0, query.Limit)
	var lastTS int64
	var lastID string
	hasMore := false
	for rows.Next() {
		payload, ts, eventID, err := scanEventRow(rows)
		if err != nil {
			return nil, false, 0, "", fmt.Errorf("%s: %w", scanErr, err)
		}
		if len(events) == query.Limit {
			hasMore = true
			break
		}
		event, err := decodeStoredEvent(payload, eventID)
		if err != nil {
			return nil, false, 0, "", err
		}
		events = append(events, event)
		lastTS = ts
		lastID = eventID
	}
	if err := rows.Err(); err != nil {
		return nil, false, 0, "", fmt.Errorf("%s: %w", iterateErr, err)
	}
	return events, hasMore, lastTS, lastID, nil
}

// QueryEvents returns one newest-first page. Ordering is deterministic:
// ts_unix_ms descending, then event_id descending. Pagination uses an opaque
// cursor and never offsets or scans unbounded result sets.
func (r *EventReader) QueryEvents(ctx context.Context, query EventQuery) (EventPage, error) {
	if r == nil || r.db == nil {
		return EventPage{}, ErrEventQueryUnavailable
	}
	normalized, err := NormalizeEventQuery(query)
	if err != nil {
		return EventPage{}, err
	}
	return r.QueryEventsNormalized(ctx, normalized)
}

// QueryEventsNormalized runs a list query for an already-normalized query.
func (r *EventReader) QueryEventsNormalized(
	ctx context.Context,
	query EventQuery,
) (EventPage, error) {
	if r == nil || r.db == nil {
		return EventPage{}, ErrEventQueryUnavailable
	}
	events, hasMore, lastTS, lastID, err := r.scanEvents(
		ctx, query, "query events", "scan event row", "iterate event rows",
	)
	if err != nil {
		return EventPage{}, err
	}
	total, err := r.countEvents(ctx, query)
	if err != nil {
		return EventPage{}, err
	}
	page := EventPage{Events: events, Total: total, HasMore: hasMore}
	if hasMore {
		page.NextCursor = encodeEventCursor(lastTS, lastID)
	}
	return page, nil
}

func (r *EventReader) countEvents(ctx context.Context, query EventQuery) (int64, error) {
	// Cursor pagination narrows one page, not the total matching result set.
	query.Cursor = ""
	sqlText, args := buildEventCountSQL(query)
	var total int64
	if err := r.db.QueryRowContext(ctx, sqlText, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("count events: %w", err)
	}
	return total, nil
}

// buildEventQuerySQL builds the bounded newest-first select shared by list
// and export queries. Every filter value and the limit are passed as
// parameter placeholders; rejection of invalid values happens in
// normalizeEventFilters before this function is called.
func buildEventQuerySQL(
	query EventQuery,
	cursorTS int64,
	cursorID string,
	limit int,
) (string, []any) {
	where, args := buildEventWhereSQL(query, cursorTS, cursorID)
	var sqlText strings.Builder
	sqlText.WriteString("SELECT payload_json, ts_unix_ms, event_id FROM events WHERE ")
	sqlText.WriteString(where)
	sqlText.WriteString(" ORDER BY ts_unix_ms DESC, event_id DESC LIMIT ?")
	args = append(args, limit)
	return sqlText.String(), args
}

// buildEventCountSQL counts all events matching the same filters as the list
// query while ignoring cursor pagination.
func buildEventCountSQL(query EventQuery) (string, []any) {
	where, args := buildEventWhereSQL(query, 0, "")
	return "SELECT COUNT(*) FROM events WHERE " + where, args
}

func buildEventWhereSQL(
	query EventQuery,
	cursorTS int64,
	cursorID string,
) (string, []any) {
	conditions := make([]string, 0, 12)
	args := make([]any, 0, 14)
	addCondition := func(condition string, values ...any) {
		conditions = append(conditions, condition)
		args = append(args, values...)
	}

	// Whitelist bypass records are routing decisions, not attack-log entries.
	addCondition("stage <> ?", "allowlist")
	if query.SiteID != "" {
		addCondition("site_id = ?", query.SiteID)
	}
	if query.EventID != "" {
		addCondition("event_id = ?", query.EventID)
	}
	if !query.From.IsZero() {
		addCondition("ts_unix_ms >= ?", query.From.UTC().UnixMilli())
	}
	if !query.To.IsZero() {
		addCondition("ts_unix_ms < ?", query.To.UTC().UnixMilli())
	}
	switch query.Action {
	case "allow":
		addCondition("action = ? AND would_block = 0", "allow")
	case "block":
		addCondition("action = ?", "block")
	case "observe":
		addCondition("action = ? AND would_block <> 0", "allow")
	}
	if query.RuleID != "" {
		addCondition("rule_id = ?", query.RuleID)
	}
	if query.EventType != "" {
		addCondition("event_type = ?", query.EventType)
	}
	if query.Stage != "" {
		addCondition("stage = ?", query.Stage)
	}
	if query.Family != "" {
		addCondition("family = ?", query.Family)
	}
	if query.ClientIP != "" {
		if strings.Contains(query.ClientIP, ":") {
			addCondition("trusted_client_ip = ?", query.ClientIP)
		} else {
			// C/NGINX inet_ntop on a dual-stack IPv6 socket emits the
			// IPv4-mapped form for IPv4 clients; accept either stored form.
			addCondition(
				"(trusted_client_ip = ? OR trusted_client_ip = ?)",
				query.ClientIP,
				"::ffff:"+query.ClientIP,
			)
		}
	}
	if query.RequestID != "" {
		addCondition("request_id = ?", query.RequestID)
	}
	if query.Cursor != "" {
		addCondition(
			"(ts_unix_ms < ? OR (ts_unix_ms = ? AND event_id < ?))",
			cursorTS, cursorTS, cursorID,
		)
	}
	return strings.Join(conditions, " AND "), args
}

// scanEventRow reads the shared (payload_json, ts_unix_ms, event_id) projection
// used by both paginated queries and exports.
func scanEventRow(rows *sql.Rows) (payload string, ts int64, eventID string, err error) {
	err = rows.Scan(&payload, &ts, &eventID)
	return payload, ts, eventID, err
}

func decodeStoredEvent(payload, eventID string) (Event, error) {
	var event Event
	if err := json.Unmarshal([]byte(payload), &event); err != nil {
		return Event{}, fmt.Errorf("decode event %q: %w", eventID, err)
	}
	if event.EventID != eventID {
		return Event{}, fmt.Errorf(
			"decode event %q: payload event id %q does not match",
			eventID, event.EventID,
		)
	}
	// Rows written by older binaries may predate request/evidence redaction.
	// Redaction is idempotent and never alters verdict fields.
	event.applyRedaction()
	return event, nil
}

// GetEvent returns one event by ID.
func (r *EventReader) GetEvent(ctx context.Context, eventID string) (Event, error) {
	if r == nil || r.db == nil {
		return Event{}, ErrEventQueryUnavailable
	}
	if err := validateIdentifier("event_id", eventID, true); err != nil {
		return Event{}, invalidEventQuery("%v", err)
	}

	var payload string
	err := r.db.QueryRowContext(
		ctx,
		"SELECT payload_json FROM events WHERE event_id = ?",
		eventID,
	).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrEventNotFound
	}
	if err != nil {
		return Event{}, fmt.Errorf("read event %q: %w", eventID, err)
	}

	return decodeStoredEvent(payload, eventID)
}

type eventCursor struct {
	Version     int    `json:"v"`
	TimestampMS int64  `json:"ts"`
	EventID     string `json:"id"`
}

func encodeEventCursor(timestampMS int64, eventID string) string {
	return cursor.Encode(eventCursor{
		Version:     1,
		TimestampMS: timestampMS,
		EventID:     eventID,
	})
}

func decodeEventCursor(value string) (int64, string, error) {
	if value == "" {
		return 0, "", nil
	}
	var decoded eventCursor
	if err := cursor.Decode(value, maxEventCursorBytes, &decoded); err != nil {
		return 0, "", invalidEventQuery("cursor is malformed")
	}
	if decoded.Version != 1 {
		return 0, "", invalidEventQuery("cursor version is not supported")
	}
	if err := validateIdentifier("cursor event_id", decoded.EventID, true); err != nil {
		return 0, "", invalidEventQuery("%v", err)
	}
	return decoded.TimestampMS, decoded.EventID, nil
}
