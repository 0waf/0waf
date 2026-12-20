package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestOpenMigratesAndReopens(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")

	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var foreignKeys, busyTimeout int
	if err := st.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("read foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeys)
	}
	if err := st.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("read busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}
	mode, err := st.JournalMode(ctx)
	if err != nil {
		t.Fatalf("JournalMode: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	site, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{
			ID:        "site_01jtest",
			Name:      "example",
			CreatedAt: "2026-12-14T10:20:30.000000000Z",
		},
		testSiteConfigJSON,
		"",
		"2026-12-14T10:20:30Z",
		nil,
	)
	if err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()

	var migrationCount int
	if err := reopened.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&migrationCount); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	if migrationCount != len(migrations) {
		t.Fatalf("migration count = %d, want %d", migrationCount, len(migrations))
	}

	sites, err := reopened.ListSites(ctx)
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if len(sites) != 1 || sites[0].ID != site.ID || sites[0].ActiveRevision != 1 {
		t.Fatalf("sites after reopen = %+v, want %+v", sites, site)
	}
	rev, err := reopened.GetSiteRevision(ctx, site.ID, 1)
	if err != nil || rev.ConfigJSON != testSiteConfigJSON {
		t.Fatalf("revision after reopen = %+v, %v", rev, err)
	}
}

func TestCreateSiteConflict(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := openTestStore(t)

	if _, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_01jtest", Name: "example"},
		testSiteConfigJSON,
		"",
		"2026-12-14T10:20:30Z",
		nil,
	); err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	if _, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_01jother", Name: "example"},
		testSiteConfigJSON,
		"",
		"2026-12-14T10:20:31Z",
		nil,
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name error = %v, want ErrConflict", err)
	}
}
