package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditExportQueryLimitsDefaultAndCursor(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := ValidateAuditQuery(AuditQuery{Limit: MaxAuditQueryLimit}); err != nil {
		t.Fatalf("ValidateAuditQuery(max): %v", err)
	}
	if err := ValidateAuditQuery(AuditQuery{Limit: MaxAuditQueryLimit + 1}); !errors.Is(err, ErrInvalidAuditQuery) {
		t.Fatalf("ValidateAuditQuery(too high) = %v, want ErrInvalidAuditQuery", err)
	}
	if err := ValidateAuditExportQuery(AuditQuery{}); err != nil {
		t.Fatalf("ValidateAuditExportQuery(default): %v", err)
	}
	if err := ValidateAuditExportQuery(AuditQuery{Limit: MaxAuditExportLimit}); err != nil {
		t.Fatalf("ValidateAuditExportQuery(max): %v", err)
	}
	if err := ValidateAuditExportQuery(AuditQuery{Limit: MaxAuditExportLimit + 1}); !errors.Is(err, ErrInvalidAuditQuery) {
		t.Fatalf("ValidateAuditExportQuery(too high) = %v, want ErrInvalidAuditQuery", err)
	}
	if err := ValidateAuditExportQuery(AuditQuery{Limit: -1}); !errors.Is(err, ErrInvalidAuditQuery) {
		t.Fatalf("ValidateAuditExportQuery(negative) = %v, want ErrInvalidAuditQuery", err)
	}

	base := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	tx, err := st.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO audit_logs (
			ts, actor, action, resource_type, result, detail_json
		) VALUES (?, 'local', 'site.create', 'site', 'success', '{}')
	`)
	if err != nil {
		t.Fatalf("prepare insert: %v", err)
	}
	const total = MaxAuditExportLimit/10 + 1
	for index := 0; index < total; index++ {
		ts := base.Add(time.Duration(index) * time.Millisecond).Format(storedTimeLayout)
		if _, err := stmt.ExecContext(ctx, ts); err != nil {
			t.Fatalf("insert audit row %d: %v", index, err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatalf("close insert stmt: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit audit rows: %v", err)
	}

	exportPage, err := st.QueryAuditLogsExport(ctx, AuditQuery{})
	if err != nil {
		t.Fatalf("QueryAuditLogsExport default: %v", err)
	}
	if len(exportPage.AuditLogs) != DefaultAuditExportLimit ||
		!exportPage.HasMore ||
		exportPage.NextCursor == "" {
		t.Fatalf(
			"default export page len=%d hasMore=%v cursor=%q",
			len(exportPage.AuditLogs),
			exportPage.HasMore,
			exportPage.NextCursor,
		)
	}
	if exportPage.AuditLogs[0].ID <= exportPage.AuditLogs[len(exportPage.AuditLogs)-1].ID {
		t.Fatalf("export page is not newest-first: first=%d last=%d",
			exportPage.AuditLogs[0].ID,
			exportPage.AuditLogs[len(exportPage.AuditLogs)-1].ID,
		)
	}

	nextPage, err := st.QueryAuditLogsExport(ctx, AuditQuery{Cursor: exportPage.NextCursor})
	if err != nil {
		t.Fatalf("QueryAuditLogsExport cursor: %v", err)
	}
	if len(nextPage.AuditLogs) != total-DefaultAuditExportLimit ||
		nextPage.HasMore ||
		nextPage.NextCursor != "" {
		t.Fatalf(
			"cursor export page len=%d hasMore=%v cursor=%q, want %d rows",
			len(nextPage.AuditLogs),
			nextPage.HasMore,
			nextPage.NextCursor,
			total-DefaultAuditExportLimit,
		)
	}
	if nextPage.AuditLogs[0].ID >= exportPage.AuditLogs[len(exportPage.AuditLogs)-1].ID {
		t.Fatalf("cursor page repeated ids: next=%d previous_last=%d",
			nextPage.AuditLogs[0].ID,
			exportPage.AuditLogs[len(exportPage.AuditLogs)-1].ID,
		)
	}

	maxPage, err := st.QueryAuditLogsExport(ctx, AuditQuery{Limit: MaxAuditExportLimit})
	if err != nil {
		t.Fatalf("QueryAuditLogsExport max: %v", err)
	}
	if len(maxPage.AuditLogs) != total || maxPage.HasMore {
		t.Fatalf("max export page len=%d hasMore=%v", len(maxPage.AuditLogs), maxPage.HasMore)
	}
	if _, err := st.QueryAuditLogsExport(ctx, AuditQuery{Limit: MaxAuditExportLimit + 1}); !errors.Is(err, ErrInvalidAuditQuery) {
		t.Fatalf("QueryAuditLogsExport too high = %v, want ErrInvalidAuditQuery", err)
	}

	listPage, err := st.QueryAuditLogs(ctx, AuditQuery{Limit: MaxAuditQueryLimit})
	if err != nil {
		t.Fatalf("QueryAuditLogs max: %v", err)
	}
	if len(listPage.AuditLogs) != MaxAuditQueryLimit || !listPage.HasMore {
		t.Fatalf("list page len=%d hasMore=%v", len(listPage.AuditLogs), listPage.HasMore)
	}
	if _, err := st.QueryAuditLogs(ctx, AuditQuery{Limit: MaxAuditQueryLimit + 1}); !errors.Is(err, ErrInvalidAuditQuery) {
		t.Fatalf("QueryAuditLogs too high = %v, want ErrInvalidAuditQuery", err)
	}
}
