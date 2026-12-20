package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditLogImmutabilityQueryAndPagination(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	entries := []AuditEntry{
		{
			TS:           base.Format(time.RFC3339Nano),
			Actor:        "local",
			Action:       "site.create",
			ResourceType: "site",
			ResourceID:   "site_1",
			RequestID:    "req_1",
			ClientIP:     "127.0.0.1",
			UserAgent:    "test-agent/1",
			Result:       AuditResultSuccess,
			AfterHash:    strings.Repeat("a", 64),
			Detail:       json.RawMessage(`{"site_name":"one.example"}`),
		},
		{
			TS:           base.Add(time.Minute).Format(time.RFC3339Nano),
			Actor:        "local",
			Action:       "site.create",
			ResourceType: "site",
			ResourceID:   "site_2",
			RequestID:    "req_2",
			ClientIP:     "127.0.0.1",
			UserAgent:    "test-agent/1",
			Result:       AuditResultFailure,
			ErrorCode:    "conflict",
			Detail:       json.RawMessage(`{}`),
		},
		{
			TS:           base.Add(2 * time.Minute).Format(time.RFC3339Nano),
			Actor:        "admin",
			Action:       "listener.create",
			ResourceType: "listener",
			ResourceID:   "listener_1",
			RequestID:    "req_3",
			ClientIP:     "192.0.2.5",
			UserAgent:    "test-agent/2",
			Result:       AuditResultSuccess,
			AfterHash:    strings.Repeat("b", 64),
			Detail:       json.RawMessage(`{"port":443}`),
		},
	}
	for _, entry := range entries {
		recorded, err := st.RecordAudit(ctx, entry)
		if err != nil {
			t.Fatalf("RecordAudit: %v", err)
		}
		if recorded.ID <= 0 {
			t.Fatalf("recorded id = %d", recorded.ID)
		}
	}

	if err := st.AuditAvailable(ctx); err != nil {
		t.Fatalf("AuditAvailable: %v", err)
	}

	if _, err := st.db.ExecContext(ctx,
		"UPDATE audit_logs SET actor = 'tampered' WHERE id = 1",
	); err == nil || !strings.Contains(err.Error(), "audit logs are immutable") {
		t.Fatalf("UPDATE audit_logs error = %v, want immutability trigger", err)
	}
	if _, err := st.db.ExecContext(ctx, "DELETE FROM audit_logs WHERE id = 1"); err == nil ||
		!strings.Contains(err.Error(), "audit logs are immutable") {
		t.Fatalf("DELETE audit_logs error = %v, want immutability trigger", err)
	}

	page, err := st.QueryAuditLogs(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(page.AuditLogs) != 3 || page.HasMore || page.NextCursor != "" {
		t.Fatalf("default page = %+v", page)
	}
	assertAuditResourceIDs(t, page.AuditLogs, "listener_1", "site_2", "site_1")

	first, err := st.QueryAuditLogs(ctx, AuditQuery{Limit: 2})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	assertAuditResourceIDs(t, first.AuditLogs, "listener_1", "site_2")
	if !first.HasMore || first.NextCursor == "" {
		t.Fatalf("first page = %+v, want more", first)
	}
	second, err := st.QueryAuditLogs(ctx, AuditQuery{Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	assertAuditResourceIDs(t, second.AuditLogs, "site_1")
	if second.HasMore || second.NextCursor != "" {
		t.Fatalf("second page = %+v, want end", second)
	}

	filtered, err := st.QueryAuditLogs(ctx, AuditQuery{
		Action:       "site.create",
		ResourceType: "site",
		Actor:        "local",
	})
	if err != nil {
		t.Fatalf("filtered query: %v", err)
	}
	assertAuditResourceIDs(t, filtered.AuditLogs, "site_2", "site_1")

	byActor, err := st.QueryAuditLogs(ctx, AuditQuery{Actor: "admin"})
	if err != nil {
		t.Fatalf("actor query: %v", err)
	}
	assertAuditResourceIDs(t, byActor.AuditLogs, "listener_1")

	timeFiltered, err := st.QueryAuditLogs(ctx, AuditQuery{
		From: base.Add(30 * time.Second),
		To:   base.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("time query: %v", err)
	}
	assertAuditResourceIDs(t, timeFiltered.AuditLogs, "listener_1", "site_2")

	invalidQueries := []AuditQuery{
		{Limit: -1},
		{Limit: MaxAuditQueryLimit + 1},
		{Action: "bad action"},
		{Action: strings.Repeat("a", 129)},
		{Cursor: "not-a-cursor"},
		{
			From: base.Add(time.Hour),
			To:   base,
		},
	}
	for _, query := range invalidQueries {
		if _, err := st.QueryAuditLogs(ctx, query); !errors.Is(err, ErrInvalidAuditQuery) {
			t.Fatalf("QueryAuditLogs(%+v) error = %v, want ErrInvalidAuditQuery", query, err)
		}
	}
}

func TestAuditLogRedactionAndBounds(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	secretPassword := "super-secret-password-value"
	secretSession := "raw-session-token-value"
	secretCSRF := "raw-csrf-token-value"
	secretAuthorization := "Bearer abc.def.ghi"
	secretCookie := "wafd_admin_session=" + secretSession
	secretRawCookie := "raw-cookie-secret-value"
	secretPEM := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"

	detail := map[string]any{
		"password":      secretPassword,
		"nested":        map[string]any{"session_token": secretSession, "safe": "kept"},
		"csrf_token":    secretCSRF,
		"authorization": secretAuthorization,
		"cookie":        secretCookie,
		"headers":       map[string]any{"Authorization": "Basic dXNlcjpwYXNz", "X-Test": "ok"},
		"raw_note":      "Cookie: " + secretRawCookie + "\nAuthorization: Basic dXNlcjpwYXNz",
		"private_key":   "not-a-key",
		"request_body":  "{\"secret\":\"body\"}",
		"pem":           secretPEM,
		"note":          "-----BEGIN PRIVATE KEY-----" + secretPEM,
		"bearer_note":   "token " + secretAuthorization,
		"long_text":     strings.Repeat("x", 5000),
	}
	detailJSON, err := json.Marshal(detail)
	if err != nil {
		t.Fatalf("marshal detail: %v", err)
	}

	recorded, err := st.RecordAudit(ctx, AuditEntry{
		TS:           time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC).Format(time.RFC3339Nano),
		Actor:        strings.Repeat("a", 500),
		Action:       "site.create",
		ResourceType: "site",
		ResourceID:   strings.Repeat("r", 500),
		RequestID:    strings.Repeat("q", 500),
		ClientIP:     "127.0.0.1",
		UserAgent:    "agent " + secretAuthorization + " " + strings.Repeat("u", 2000),
		Result:       AuditResultSuccess,
		ErrorCode:    strings.Repeat("e", 500),
		BeforeHash:   strings.Repeat("b", 500),
		AfterHash:    strings.Repeat("f", 500),
		Detail:       detailJSON,
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}

	page, err := st.QueryAuditLogs(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(page.AuditLogs) != 1 {
		t.Fatalf("audit logs = %d, want 1", len(page.AuditLogs))
	}
	got := page.AuditLogs[0]
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal got entry: %v", err)
	}
	all := string(encoded)
	for _, secret := range []string{
		secretPassword,
		secretSession,
		secretCSRF,
		secretAuthorization,
		secretCookie,
		secretRawCookie,
		"dXNlcjpwYXNz",
		secretPEM,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
		`{\"secret\":\"body\"}`,
	} {
		if strings.Contains(all, secret) {
			t.Fatalf("audit entry leaked secret %q: %s", secret, all)
		}
	}
	if !strings.Contains(all, "[REDACTED]") {
		t.Fatalf("audit entry has no redaction marker: %s", all)
	}
	if strings.Contains(all, strings.Repeat("x", 300)) {
		t.Fatal("long detail string was not capped")
	}
	if len(got.Actor) > maxAuditActorBytes ||
		len(got.ResourceID) > maxAuditResourceIDBytes ||
		len(got.RequestID) > maxAuditRequestIDBytes ||
		len(got.UserAgent) > maxAuditUserAgentBytes ||
		len(got.ErrorCode) > maxAuditErrorCodeBytes ||
		len(got.BeforeHash) > maxAuditHashBytes ||
		len(got.AfterHash) > maxAuditHashBytes {
		t.Fatalf("audit fields were not capped: %+v", got)
	}
	if got.Action != "site.create" || got.Actor != recorded.Actor {
		t.Fatalf("stored entry mutated unexpectedly: %+v", got)
	}

	var detailValue map[string]any
	if err := json.Unmarshal(got.Detail, &detailValue); err != nil {
		t.Fatalf("decode sanitized detail: %v", err)
	}
	if detailValue["password"] != "[REDACTED]" || detailValue["request_body"] != "[REDACTED]" {
		t.Fatalf("unexpected sanitized detail: %+v", detailValue)
	}
	nested, ok := detailValue["nested"].(map[string]any)
	if !ok || nested["session_token"] != "[REDACTED]" || nested["safe"] != "kept" {
		t.Fatalf("unexpected sanitized nested detail: %+v", detailValue["nested"])
	}

	hugeDetail := json.RawMessage(`{"data":"` + strings.Repeat("z", maxAuditDetailBytes) + `"}`)
	truncated, err := st.RecordAudit(ctx, AuditEntry{
		Action: "site.create",
		Result: AuditResultSuccess,
		Detail: hugeDetail,
	})
	if err != nil {
		t.Fatalf("RecordAudit huge detail: %v", err)
	}
	if len(truncated.Detail) > maxAuditDetailBytes || strings.Contains(string(truncated.Detail), strings.Repeat("z", 300)) {
		t.Fatalf("huge detail was not bounded: %s", truncated.Detail)
	}

	manyKeys := make(map[string]any, maxAuditDetailKeys)
	for index := 0; index < maxAuditDetailKeys; index++ {
		manyKeys["key_"+strings.Repeat("k", 20)+"_"+string(rune('a'+index%26))] = strings.Repeat("v", 250)
	}
	wideDetail, err := json.Marshal(manyKeys)
	if err != nil {
		t.Fatalf("marshal wide detail: %v", err)
	}
	wide, err := st.RecordAudit(ctx, AuditEntry{
		Action: "site.create",
		Result: AuditResultSuccess,
		Detail: wideDetail,
	})
	if err != nil {
		t.Fatalf("RecordAudit wide detail: %v", err)
	}
	if string(wide.Detail) != `{"truncated":true}` {
		t.Fatalf("wide detail = %s, want truncation marker", wide.Detail)
	}

	if _, err := st.RecordAudit(ctx, AuditEntry{
		Action: "site.create",
		Result: AuditResultSuccess,
		Detail: json.RawMessage(`{invalid`),
	}); !errors.Is(err, ErrInvalidAuditEntry) {
		t.Fatalf("invalid detail error = %v, want ErrInvalidAuditEntry", err)
	}
	if _, err := st.RecordAudit(ctx, AuditEntry{
		Action: "site.create",
		Result: "maybe",
	}); !errors.Is(err, ErrInvalidAuditEntry) {
		t.Fatalf("invalid result error = %v, want ErrInvalidAuditEntry", err)
	}
	if _, err := st.RecordAudit(ctx, AuditEntry{
		Result: AuditResultSuccess,
	}); !errors.Is(err, ErrInvalidAuditEntry) {
		t.Fatalf("missing action error = %v, want ErrInvalidAuditEntry", err)
	}
}

func assertAuditResourceIDs(t *testing.T, entries []AuditEntry, want ...string) {
	t.Helper()
	if len(entries) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(entries), len(want), entries)
	}
	for index, entry := range entries {
		if entry.ResourceID != want[index] {
			t.Fatalf("entry[%d].resource_id = %q, want %q", index, entry.ResourceID, want[index])
		}
	}
}
