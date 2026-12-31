package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/cursor"
	"github.com/0waf/0waf/internal/textutil"
)

const (
	// DefaultAuditQueryLimit is the page size used when a query omits limit.
	DefaultAuditQueryLimit = 50
	// MaxAuditQueryLimit bounds the number of audit entries per page.
	MaxAuditQueryLimit = 200
	// DefaultAuditExportLimit is the page size used when a bounded audit
	// export omits limit.
	DefaultAuditExportLimit = 1000
	// MaxAuditExportLimit bounds the number of audit entries returned by one
	// bounded audit export.
	MaxAuditExportLimit = 10000

	AuditResultSuccess = "success"
	AuditResultFailure = "failure"

	maxAuditActorBytes        = 128
	maxAuditActionBytes       = 128
	maxAuditResourceTypeBytes = 128
	maxAuditResourceIDBytes   = 256
	maxAuditRequestIDBytes    = 128
	maxAuditClientIPBytes     = 64
	maxAuditUserAgentBytes    = 512
	maxAuditErrorCodeBytes    = 128
	maxAuditHashBytes         = 160
	maxAuditDetailBytes       = 2048
	maxAuditDetailDepth       = 8
	maxAuditDetailKeys        = 64
	maxAuditDetailItems       = 32
	maxAuditDetailStringBytes = 256
	maxAuditCursorBytes       = 1024
	maxAuditFilterBytes       = 128
)

var (
	// ErrInvalidAuditQuery reports a rejected audit filter, limit, or cursor.
	ErrInvalidAuditQuery = errors.New("invalid audit query")
	// ErrInvalidAuditEntry reports an audit entry missing required fields or
	// carrying invalid JSON detail.
	ErrInvalidAuditEntry = errors.New("invalid audit entry")

	bearerTokenPattern     = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)
	sensitiveHeaderPattern = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|set-cookie|cookie)\s*:\s*[^\r\n]+`)
	sensitiveAssignPattern = regexp.MustCompile(`(?i)\b(password|passwd|token|csrf_token|session_token|secret|api_key|apikey|authorization|cookie)\s*=\s*[^&\s,;]+`)
)

// AuditEntry is one append-only audit log record. Detail is a sanitized JSON
// object; sensitive keys and PEM/bearer values are redacted before storage.
type AuditEntry struct {
	ID           int64           `json:"id"`
	TS           string          `json:"ts"`
	Actor        string          `json:"actor"`
	Action       string          `json:"action"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	RequestID    string          `json:"request_id"`
	ClientIP     string          `json:"client_ip"`
	UserAgent    string          `json:"user_agent"`
	Result       string          `json:"result"`
	ErrorCode    string          `json:"error_code"`
	BeforeHash   string          `json:"before_hash"`
	AfterHash    string          `json:"after_hash"`
	Detail       json.RawMessage `json:"detail"`
}

// AuditQuery describes one bounded, newest-first audit log query. From and To
// are inclusive. A zero From or To leaves that side unbounded.
type AuditQuery struct {
	Action       string
	ResourceType string
	Actor        string
	From         time.Time
	To           time.Time
	Cursor       string
	Limit        int
}

// AuditPage is one newest-first page of audit logs.
type AuditPage struct {
	AuditLogs  []AuditEntry `json:"audit_logs"`
	Total      int64        `json:"total"`
	NextCursor string       `json:"next_cursor,omitempty"`
	HasMore    bool         `json:"has_more"`
}

// ValidateAuditQuery checks filters, time bounds, limit, and cursor without
// touching the database.
func ValidateAuditQuery(query AuditQuery) error {
	_, err := NormalizeAuditQuery(query)
	return err
}

// NormalizeAuditQuery applies list defaults and validates one audit query.
func NormalizeAuditQuery(query AuditQuery) (AuditQuery, error) {
	return normalizeAuditQuery(query)
}

// ValidateAuditExportQuery checks filters, time bounds, the export limit
// (default 1000, maximum 10000), and cursor without touching the database.
// The list endpoint continues to use ValidateAuditQuery and its 200-row cap.
func ValidateAuditExportQuery(query AuditQuery) error {
	_, err := NormalizeAuditExportQuery(query)
	return err
}

// NormalizeAuditExportQuery applies export defaults and validation.
func NormalizeAuditExportQuery(query AuditQuery) (AuditQuery, error) {
	return normalizeAuditQueryWithLimit(
		query,
		DefaultAuditExportLimit,
		MaxAuditExportLimit,
	)
}

// RecordAudit sanitizes and appends one audit record. Audit rows are immutable
// at the SQLite layer via before update/delete triggers.
func (s *Store) RecordAudit(
	ctx context.Context,
	entry AuditEntry,
) (AuditEntry, error) {
	recorded, err := recordAuditWith(ctx, s.db, entry)
	if err != nil {
		return AuditEntry{}, err
	}
	s.emitAudit(recorded)
	return recorded, nil
}

// SetAuditSink registers a non-blocking observer called after each committed
// audit record. The observer receives the sanitized entry and must not block.
func (s *Store) SetAuditSink(sink func(AuditEntry)) {
	s.auditMu.Lock()
	s.auditSink = sink
	s.auditMu.Unlock()
}

func (s *Store) emitAudit(entry AuditEntry) {
	s.auditMu.RLock()
	sink := s.auditSink
	s.auditMu.RUnlock()
	if sink != nil {
		sink(entry)
	}
}

type auditExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func recordAuditWith(
	ctx context.Context,
	exec auditExecer,
	entry AuditEntry,
) (AuditEntry, error) {
	sanitized, detailJSON, err := sanitizeAuditEntry(entry)
	if err != nil {
		return AuditEntry{}, err
	}

	result, err := exec.ExecContext(ctx, `
		INSERT INTO audit_logs (
			ts, actor, action, resource_type, resource_id, request_id,
			client_ip, user_agent, result, error_code, before_hash,
			after_hash, detail_json
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		sanitized.TS,
		sanitized.Actor,
		sanitized.Action,
		sanitized.ResourceType,
		sanitized.ResourceID,
		sanitized.RequestID,
		sanitized.ClientIP,
		sanitized.UserAgent,
		sanitized.Result,
		sanitized.ErrorCode,
		sanitized.BeforeHash,
		sanitized.AfterHash,
		string(detailJSON),
	)
	if err != nil {
		return AuditEntry{}, fmt.Errorf("insert audit log: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return AuditEntry{}, fmt.Errorf("read audit log id: %w", err)
	}
	sanitized.ID = id
	sanitized.Detail = detailJSON
	return sanitized, nil
}

// QueryAuditLogs returns one newest-first page ordered by (ts DESC, id DESC).
// Pagination uses an opaque cursor and never offsets.
func (s *Store) QueryAuditLogs(ctx context.Context, query AuditQuery) (AuditPage, error) {
	normalized, err := NormalizeAuditQuery(query)
	if err != nil {
		return AuditPage{}, err
	}
	return s.QueryAuditLogsNormalized(ctx, normalized)
}

// QueryAuditLogsExport returns one newest-first page for a bounded audit
// export. It shares filtering and cursor semantics with QueryAuditLogs while
// allowing the larger export cap of MaxAuditExportLimit.
func (s *Store) QueryAuditLogsExport(
	ctx context.Context,
	query AuditQuery,
) (AuditPage, error) {
	normalized, err := NormalizeAuditExportQuery(query)
	if err != nil {
		return AuditPage{}, err
	}
	return s.QueryAuditLogsExportNormalized(ctx, normalized)
}

// QueryAuditLogsNormalized runs a list query for a normalized query.
func (s *Store) QueryAuditLogsNormalized(
	ctx context.Context,
	query AuditQuery,
) (AuditPage, error) {
	return s.queryAuditLogsNormalized(ctx, query, true)
}

// QueryAuditLogsExportNormalized runs an export query for a normalized query.
func (s *Store) QueryAuditLogsExportNormalized(
	ctx context.Context,
	query AuditQuery,
) (AuditPage, error) {
	return s.queryAuditLogsNormalized(ctx, query, false)
}

const auditLogColumns = `id, ts, actor, action, resource_type, resource_id, request_id,
	client_ip, user_agent, result, error_code, before_hash, after_hash, detail_json`

func scanAuditEntryWithDetail(row rowScanner) (AuditEntry, string, error) {
	var (
		entry      AuditEntry
		detailText string
	)
	err := row.Scan(
		&entry.ID,
		&entry.TS,
		&entry.Actor,
		&entry.Action,
		&entry.ResourceType,
		&entry.ResourceID,
		&entry.RequestID,
		&entry.ClientIP,
		&entry.UserAgent,
		&entry.Result,
		&entry.ErrorCode,
		&entry.BeforeHash,
		&entry.AfterHash,
		&detailText,
	)
	return entry, detailText, err
}

func (s *Store) queryAuditLogsNormalized(
	ctx context.Context,
	normalized AuditQuery,
	withTotal bool,
) (AuditPage, error) {
	where, args, err := buildAuditWhereSQL(normalized, true)
	if err != nil {
		return AuditPage{}, err
	}
	var sqlBuilder strings.Builder
	sqlBuilder.WriteString("SELECT " + auditLogColumns + " FROM audit_logs WHERE " + where)
	sqlBuilder.WriteString(" ORDER BY ts DESC, id DESC LIMIT ?")
	args = append(args, normalized.Limit+1)

	rows, err := s.db.QueryContext(ctx, sqlBuilder.String(), args...)
	if err != nil {
		return AuditPage{}, fmt.Errorf("query audit logs: %w", err)
	}
	defer rows.Close()

	entries := make([]AuditEntry, 0, normalized.Limit)
	for rows.Next() {
		var (
			entry      AuditEntry
			detailText string
		)
		entry, detailText, err = scanAuditEntryWithDetail(rows)
		if err != nil {
			return AuditPage{}, fmt.Errorf("scan audit log: %w", err)
		}
		if json.Valid([]byte(detailText)) {
			entry.Detail = json.RawMessage(detailText)
		} else {
			entry.Detail = json.RawMessage(`{}`)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return AuditPage{}, fmt.Errorf("iterate audit logs: %w", err)
	}

	page := AuditPage{AuditLogs: entries}
	if len(entries) > normalized.Limit {
		page.HasMore = true
		page.AuditLogs = entries[:normalized.Limit]
		last := page.AuditLogs[len(page.AuditLogs)-1]
		page.NextCursor = encodeAuditCursor(last.TS, last.ID)
	}
	if withTotal {
		countQuery := normalized
		countQuery.Cursor = ""
		countWhere, countArgs, err := buildAuditWhereSQL(countQuery, false)
		if err != nil {
			return AuditPage{}, err
		}
		if err := s.db.QueryRowContext(
			ctx,
			"SELECT COUNT(*) FROM audit_logs WHERE "+countWhere,
			countArgs...,
		).Scan(&page.Total); err != nil {
			return AuditPage{}, fmt.Errorf("count audit logs: %w", err)
		}
	}
	return page, nil
}

func buildAuditWhereSQL(
	normalized AuditQuery,
	withCursor bool,
) (string, []any, error) {
	conditions := []string{"1 = 1"}
	args := make([]any, 0, 8)
	if normalized.Action != "" {
		conditions = append(conditions, "action = ?")
		args = append(args, normalized.Action)
	}
	if normalized.ResourceType != "" {
		conditions = append(conditions, "resource_type = ?")
		args = append(args, normalized.ResourceType)
	}
	if normalized.Actor != "" {
		conditions = append(conditions, "actor = ?")
		args = append(args, normalized.Actor)
	}
	if !normalized.From.IsZero() {
		conditions = append(conditions, "ts >= ?")
		args = append(args, formatStoredTime(normalized.From))
	}
	if !normalized.To.IsZero() {
		conditions = append(conditions, "ts <= ?")
		args = append(args, formatStoredTime(normalized.To))
	}
	if withCursor && normalized.Cursor != "" {
		cursorTS, cursorID, err := decodeAuditCursor(normalized.Cursor)
		if err != nil {
			return "", nil, err
		}
		conditions = append(conditions, "(ts < ? OR (ts = ? AND id < ?))")
		args = append(args, formatStoredTime(cursorTS), formatStoredTime(cursorTS), cursorID)
	}
	return strings.Join(conditions, " AND "), args, nil
}

// AuditAvailable reports whether the append-only audit log table is readable.
func (s *Store) AuditAvailable(ctx context.Context) error {
	var one int
	err := s.db.QueryRowContext(ctx, "SELECT 1 FROM audit_logs LIMIT 1").Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit log is unavailable: %w", err)
	}
	return nil
}

// AuditPruneResult reports how many rows a retention/capacity pass removed.
type AuditPruneResult struct {
	DeletedExpired  int64
	DeletedOverflow int64
	Remaining       int64
}

// AuditRowCount returns the current number of audit log rows.
func (s *Store) AuditRowCount(ctx context.Context) (int64, error) {
	var count int64
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs").Scan(&count); err != nil {
		return 0, fmt.Errorf("count audit logs: %w", err)
	}
	return count, nil
}

// PruneAuditLogs removes rows older than before and, when maxRows is positive,
// trims the oldest remaining rows so the table never exceeds maxRows. The
// update/delete immutability triggers remain in place for ordinary writes; a
// transaction-scoped retention guard permits only this maintenance path to
// delete rows. On any error the transaction rolls back and the guard state is
// restored.
func (s *Store) PruneAuditLogs(
	ctx context.Context,
	before time.Time,
	maxRows int,
) (AuditPruneResult, error) {
	if before.IsZero() && maxRows <= 0 {
		return AuditPruneResult{}, fmt.Errorf(
			"%w: audit retention cutoff or row cap is required",
			ErrInvalidInput,
		)
	}
	if maxRows < 0 {
		return AuditPruneResult{}, fmt.Errorf(
			"%w: audit max rows must not be negative",
			ErrInvalidInput,
		)
	}

	var result AuditPruneResult
	err := s.withTx(ctx, "audit log retention prune", nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			"UPDATE audit_logs_retention_guard SET pruning = 1 WHERE id = 1",
		); err != nil {
			return fmt.Errorf("enable audit retention guard: %w", err)
		}
		if !before.IsZero() {
			deleted, err := tx.ExecContext(ctx,
				"DELETE FROM audit_logs WHERE ts < ?",
				formatStoredTime(before),
			)
			if err != nil {
				return fmt.Errorf("delete expired audit logs: %w", err)
			}
			result.DeletedExpired, err = deleted.RowsAffected()
			if err != nil {
				return fmt.Errorf("read expired audit log count: %w", err)
			}
		}

		var remaining int64
		if err := tx.QueryRowContext(ctx,
			"SELECT COUNT(*) FROM audit_logs",
		).Scan(&remaining); err != nil {
			return fmt.Errorf("count remaining audit logs: %w", err)
		}
		if maxRows > 0 && remaining > int64(maxRows) {
			excess := remaining - int64(maxRows)
			deleted, err := tx.ExecContext(ctx, `
				DELETE FROM audit_logs
				WHERE id IN (
					SELECT id FROM audit_logs
					ORDER BY ts ASC, id ASC
					LIMIT ?
				)
			`, excess)
			if err != nil {
				return fmt.Errorf("trim audit logs above row cap: %w", err)
			}
			result.DeletedOverflow, err = deleted.RowsAffected()
			if err != nil {
				return fmt.Errorf("read overflow audit log count: %w", err)
			}
			remaining -= result.DeletedOverflow
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE audit_logs_retention_guard SET pruning = 0 WHERE id = 1",
		); err != nil {
			return fmt.Errorf("disable audit retention guard: %w", err)
		}
		result.Remaining = remaining
		return nil
	})
	if err != nil {
		return AuditPruneResult{}, err
	}
	return result, nil
}

func normalizeAuditQuery(query AuditQuery) (AuditQuery, error) {
	return normalizeAuditQueryWithLimit(
		query,
		DefaultAuditQueryLimit,
		MaxAuditQueryLimit,
	)
}

func normalizeAuditQueryWithLimit(
	query AuditQuery,
	defaultLimit int,
	maxLimit int,
) (AuditQuery, error) {
	if query.Limit == 0 {
		query.Limit = defaultLimit
	}
	if query.Limit < 1 || query.Limit > maxLimit {
		return AuditQuery{}, fmt.Errorf(
			"%w: limit must be between 1 and %d",
			ErrInvalidAuditQuery,
			maxLimit,
		)
	}
	for _, filter := range []struct {
		name  string
		value string
	}{
		{name: "action", value: query.Action},
		{name: "resource_type", value: query.ResourceType},
		{name: "actor", value: query.Actor},
	} {
		if err := validateAuditFilter(filter.name, filter.value); err != nil {
			return AuditQuery{}, err
		}
	}
	if !query.From.IsZero() && !query.To.IsZero() && query.From.After(query.To) {
		return AuditQuery{}, fmt.Errorf("%w: from must not be after to", ErrInvalidAuditQuery)
	}
	if query.Cursor != "" {
		if _, _, err := decodeAuditCursor(query.Cursor); err != nil {
			return AuditQuery{}, err
		}
	}
	return query, nil
}

func validateAuditFilter(name, value string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxAuditFilterBytes {
		return fmt.Errorf(
			"%w: %s must not exceed %d bytes",
			ErrInvalidAuditQuery,
			name,
			maxAuditFilterBytes,
		)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s must be valid UTF-8", ErrInvalidAuditQuery, name)
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return fmt.Errorf(
				"%w: %s must not contain whitespace or control characters",
				ErrInvalidAuditQuery,
				name,
			)
		}
	}
	return nil
}

type auditCursor struct {
	Version int    `json:"v"`
	TS      string `json:"ts"`
	ID      int64  `json:"id"`
}

func encodeAuditCursor(ts string, id int64) string {
	return cursor.Encode(auditCursor{Version: 1, TS: ts, ID: id})
}

func decodeAuditCursor(value string) (time.Time, int64, error) {
	var decoded auditCursor
	if err := cursor.Decode(value, maxAuditCursorBytes, &decoded); err != nil {
		return time.Time{}, 0, fmt.Errorf("%w: cursor is malformed", ErrInvalidAuditQuery)
	}
	if decoded.Version != 1 {
		return time.Time{}, 0, fmt.Errorf("%w: cursor is malformed", ErrInvalidAuditQuery)
	}
	ts, err := parseStoredTime(decoded.TS)
	if err != nil {
		return time.Time{}, 0, fmt.Errorf("%w: cursor is malformed", ErrInvalidAuditQuery)
	}
	if decoded.ID < 1 {
		return time.Time{}, 0, fmt.Errorf("%w: cursor is malformed", ErrInvalidAuditQuery)
	}
	return ts, decoded.ID, nil
}

func sanitizeAuditEntry(entry AuditEntry) (AuditEntry, json.RawMessage, error) {
	ts := entry.TS
	if ts == "" {
		ts = formatStoredTime(time.Now())
	} else {
		parsed, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || parsed.IsZero() {
			return AuditEntry{}, nil, fmt.Errorf("%w: ts must be RFC3339", ErrInvalidAuditEntry)
		}
		ts = formatStoredTime(parsed)
	}

	result := strings.ToLower(strings.TrimSpace(entry.Result))
	if result != AuditResultSuccess && result != AuditResultFailure {
		return AuditEntry{}, nil, fmt.Errorf("%w: result must be success or failure", ErrInvalidAuditEntry)
	}

	action := sanitizeAuditString(entry.Action, maxAuditActionBytes)
	if action == "" {
		return AuditEntry{}, nil, fmt.Errorf("%w: action is required", ErrInvalidAuditEntry)
	}
	actor := sanitizeAuditString(entry.Actor, maxAuditActorBytes)
	if actor == "" {
		actor = "anonymous"
	}

	detailJSON, err := sanitizeAuditDetail(entry.Detail)
	if err != nil {
		return AuditEntry{}, nil, err
	}

	clean := AuditEntry{
		ID:           entry.ID,
		TS:           ts,
		Actor:        actor,
		Action:       action,
		ResourceType: sanitizeAuditString(entry.ResourceType, maxAuditResourceTypeBytes),
		ResourceID:   sanitizeAuditString(entry.ResourceID, maxAuditResourceIDBytes),
		RequestID:    sanitizeAuditString(entry.RequestID, maxAuditRequestIDBytes),
		ClientIP:     sanitizeAuditString(entry.ClientIP, maxAuditClientIPBytes),
		UserAgent:    sanitizeAuditString(entry.UserAgent, maxAuditUserAgentBytes),
		Result:       result,
		ErrorCode:    sanitizeAuditString(entry.ErrorCode, maxAuditErrorCodeBytes),
		BeforeHash:   sanitizeAuditString(entry.BeforeHash, maxAuditHashBytes),
		AfterHash:    sanitizeAuditString(entry.AfterHash, maxAuditHashBytes),
	}
	return clean, detailJSON, nil
}

func sanitizeAuditDetail(raw json.RawMessage) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(`{}`), nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: detail must be valid JSON", ErrInvalidAuditEntry)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: detail must be a single JSON value", ErrInvalidAuditEntry)
	}
	if value == nil {
		return json.RawMessage(`{}`), nil
	}
	clean := sanitizeAuditValue(value, 0)
	encoded, err := json.Marshal(clean)
	if err != nil {
		return nil, fmt.Errorf("%w: detail cannot be encoded", ErrInvalidAuditEntry)
	}
	if len(encoded) > maxAuditDetailBytes {
		return json.RawMessage(`{"truncated":true}`), nil
	}
	return json.RawMessage(encoded), nil
}

func sanitizeAuditValue(value any, depth int) any {
	if depth > maxAuditDetailDepth {
		return "[TRUNCATED]"
	}
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		clean := make(map[string]any, len(keys))
		for index, key := range keys {
			if index >= maxAuditDetailKeys {
				clean["_truncated"] = true
				break
			}
			cleanKey := sanitizeAuditString(key, 64)
			if cleanKey == "" {
				continue
			}
			if isSensitiveAuditKey(key) {
				clean[cleanKey] = "[REDACTED]"
				continue
			}
			clean[cleanKey] = sanitizeAuditValue(typed[key], depth+1)
		}
		return clean
	case []any:
		limit := len(typed)
		if limit > maxAuditDetailItems {
			limit = maxAuditDetailItems
		}
		clean := make([]any, 0, limit+1)
		for index := 0; index < limit; index++ {
			clean = append(clean, sanitizeAuditValue(typed[index], depth+1))
		}
		if len(typed) > maxAuditDetailItems {
			clean = append(clean, "[TRUNCATED]")
		}
		return clean
	case string:
		return sanitizeAuditString(typed, maxAuditDetailStringBytes)
	default:
		return value
	}
}

func isSensitiveAuditKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "has_token", "token_masked", "token_updated", "token_cleared",
		"rule_feed_token_rotated":
		// Non-secret metadata about token handling stays inspectable.
		return false
	}
	if lower == "body" || strings.Contains(lower, "request_body") || strings.HasSuffix(lower, "_body") {
		return true
	}
	if lower == "auth" {
		return true
	}
	for _, marker := range []string{
		"password",
		"passwd",
		"secret",
		"token",
		"csrf",
		"cookie",
		"authorization",
		"private_key",
		"privatekey",
		"pem",
		"credential",
		"api_key",
		"apikey",
		"session",
		"header",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func sanitizeAuditString(value string, maxBytes int) string {
	if value == "" {
		return ""
	}
	value = strings.ToValidUTF8(value, "\uFFFD")
	value = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.IsControl(r):
			return -1
		default:
			return r
		}
	}, value)
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	upper := strings.ToUpper(value)
	if strings.Contains(upper, "-----BEGIN") || strings.Contains(upper, "PRIVATE KEY-----") {
		return "[REDACTED]"
	}
	value = sensitiveHeaderPattern.ReplaceAllString(value, "${1}: [REDACTED]")
	value = sensitiveAssignPattern.ReplaceAllString(value, "${1}=[REDACTED]")
	value = bearerTokenPattern.ReplaceAllString(value, "Bearer [REDACTED]")
	value = textutil.RedactURLSecrets(value)
	return textutil.TruncateUTF8(value, maxBytes)
}
