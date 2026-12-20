package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return st
}

func TestSiteRevisionLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)

	rev1JSON := `{"schema_version":1,"name":"rev1"}`
	site, rev1, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_a", Name: "site-a.example"},
		rev1JSON,
		hashDocument(rev1JSON),
		"2026-12-15T10:00:00.000000000Z",
		nil,
	)
	if err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	if site.ActiveRevision != 1 || rev1.Revision != 1 || rev1.SHA256 != hashDocument(rev1JSON) {
		t.Fatalf("created site=%+v rev=%+v", site, rev1)
	}

	got, err := st.GetSite(ctx, "site_a")
	if err != nil || got.ActiveRevision != 1 || got.Name != "site-a.example" {
		t.Fatalf("GetSite = %+v, %v", got, err)
	}
	if _, err := st.GetSiteByName(ctx, "site-a.example"); err != nil {
		t.Fatalf("GetSiteByName: %v", err)
	}
	if _, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_b", Name: "site-a.example"},
		rev1JSON,
		"",
		"2026-12-15T10:00:01Z",
		nil,
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name error = %v, want ErrConflict", err)
	}

	rev2JSON := `{"schema_version":1,"name":"rev2"}`
	site, rev2, err := st.SaveSiteRevision(
		ctx,
		"site_a",
		1,
		"",
		rev2JSON,
		hashDocument(rev2JSON),
		"2026-12-15T10:01:00Z",
		nil,
	)
	if err != nil {
		t.Fatalf("SaveSiteRevision: %v", err)
	}
	if site.ActiveRevision != 2 || rev2.Revision != 2 {
		t.Fatalf("updated site=%+v rev=%+v", site, rev2)
	}
	if _, _, err := st.SaveSiteRevision(
		ctx,
		"site_a",
		1,
		"",
		rev2JSON,
		hashDocument(rev2JSON),
		"2026-12-15T10:02:00Z",
		nil,
	); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale SaveSiteRevision error = %v, want ErrVersionConflict", err)
	}
	if _, _, err := st.SaveSiteRevision(
		ctx,
		"site_a",
		2,
		"",
		rev2JSON,
		"not-a-sha",
		"2026-12-15T10:03:00Z",
		nil,
	); !errors.Is(err, ErrInvalidDocument) {
		t.Fatalf("bad sha error = %v, want ErrInvalidDocument", err)
	}

	revisions, err := st.ListSiteRevisions(ctx, "site_a")
	if err != nil || len(revisions) != 2 {
		t.Fatalf("ListSiteRevisions = %+v, %v", revisions, err)
	}
	if revisions[0].ConfigJSON != rev1JSON || revisions[1].ConfigJSON != rev2JSON {
		t.Fatalf("revisions = %+v", revisions)
	}
	old, err := st.GetSiteRevision(ctx, "site_a", 1)
	if err != nil || old.SHA256 != hashDocument(rev1JSON) {
		t.Fatalf("GetSiteRevision(1) = %+v, %v", old, err)
	}
	active, err := st.ListActiveSiteConfigs(ctx)
	if err != nil || len(active) != 1 {
		t.Fatalf("ListActiveSiteConfigs = %+v, %v", active, err)
	}
	if active[0].Revision.Revision != 2 || active[0].Revision.ConfigJSON != rev2JSON {
		t.Fatalf("active config = %+v", active[0])
	}

	if _, err := st.db.ExecContext(
		ctx,
		`UPDATE site_config_revisions SET config_json = 'tampered' WHERE site_id = ? AND revision = 1`,
		"site_a",
	); err == nil {
		t.Fatal("site config revision update unexpectedly succeeded")
	}
	if _, err := st.db.ExecContext(
		ctx,
		`DELETE FROM site_config_revisions WHERE site_id = ? AND revision = 1`,
		"site_a",
	); err == nil {
		t.Fatal("site config revision delete unexpectedly succeeded")
	}

	// Renaming without a new revision updates the site identity only.
	renamed, err := st.UpdateSiteName(
		ctx,
		"site_a",
		2,
		"site-renamed.example",
		"2026-12-15T10:04:00Z",
	)
	if err != nil {
		t.Fatalf("UpdateSiteName: %v", err)
	}
	if renamed.Name != "site-renamed.example" || renamed.ActiveRevision != 2 {
		t.Fatalf("renamed site = %+v", renamed)
	}
	revisions, err = st.ListSiteRevisions(ctx, "site_a")
	if err != nil || len(revisions) != 2 {
		t.Fatalf("revisions after rename = %+v, %v", revisions, err)
	}
	if _, err := st.UpdateSiteName(
		ctx,
		"site_a",
		1,
		"stale.example",
		"2026-12-15T10:05:00Z",
	); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale UpdateSiteName error = %v, want ErrVersionConflict", err)
	}
	rev3JSON := `{"schema_version":1,"name":"rev3"}`
	if _, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_b", Name: "site-b.example"},
		rev1JSON,
		hashDocument(rev1JSON),
		"2026-12-15T10:05:00Z",
		nil,
	); err != nil {
		t.Fatalf("CreateSiteWithRevision(site_b): %v", err)
	}
	if _, err := st.UpdateSiteName(
		ctx,
		"site_a",
		2,
		"site-b.example",
		"2026-12-15T10:05:30Z",
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting UpdateSiteName error = %v, want ErrConflict", err)
	}
	if _, _, err := st.SaveSiteRevision(
		ctx,
		"site_a",
		2,
		"site-b.example",
		rev3JSON,
		hashDocument(rev3JSON),
		"2026-12-15T10:05:45Z",
		nil,
	); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflicting SaveSiteRevision error = %v, want ErrConflict", err)
	}

	// Saving a revision can rename the site in the same transaction.
	site, rev3, err := st.SaveSiteRevision(
		ctx,
		"site_a",
		2,
		"site-final.example",
		rev3JSON,
		hashDocument(rev3JSON),
		"2026-12-15T10:06:00Z",
		nil,
	)
	if err != nil {
		t.Fatalf("SaveSiteRevision with name: %v", err)
	}
	if site.Name != "site-final.example" || site.ActiveRevision != 3 || rev3.Revision != 3 {
		t.Fatalf("renamed revision site=%+v rev=%+v", site, rev3)
	}
	if _, err := st.GetSiteByName(ctx, "site-renamed.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old site name still resolves: %v", err)
	}

	// Deleting the site cascades to its immutable revision rows.
	if err := st.DeleteSite(ctx, "site_a", 2); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale DeleteSite error = %v, want ErrVersionConflict", err)
	}
	if err := st.DeleteSite(ctx, "site_a", 3); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	if _, err := st.GetSite(ctx, "site_a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetSite after delete error = %v, want ErrNotFound", err)
	}
	if _, err := st.ListSiteRevisions(ctx, "site_a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ListSiteRevisions after delete error = %v, want ErrNotFound", err)
	}
	var remaining int
	if err := st.db.QueryRowContext(
		ctx,
		"SELECT COUNT(*) FROM site_config_revisions WHERE site_id = ?",
		"site_a",
	).Scan(&remaining); err != nil {
		t.Fatalf("count revisions after delete: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("site revisions after delete = %d, want 0", remaining)
	}
}

func TestCreateSiteWithRevisionAndApplyAtomically(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	apply := ApplyRecord{
		ID:             "dep_a",
		Generation:     1,
		TriggerKind:    TriggerKindSite,
		SiteID:         "site_a",
		SiteRevision:   1,
		ConfigSHA256:   "sha256:config",
		PackSHA256:     "sha256:pack",
		ManifestSHA256: "sha256:manifest",
		ConfigPath:     "/tmp/config.conf",
		PackPath:       "/tmp/global.pack",
		ManifestPath:   "/tmp/manifest.json",
		CreatedAt:      "2026-12-15T10:00:00.000000000Z",
	}
	if _, _, err := st.CreateSiteWithRevision(
		ctx,
		Site{ID: "site_a", Name: "site-a"},
		testSiteConfigJSON,
		"",
		"2026-12-15T10:00:00.000000000Z",
		&apply,
	); err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	latest, err := st.LatestApplyRecord(ctx)
	if err != nil || latest.ID != "dep_a" || latest.SiteRevision != 1 {
		t.Fatalf("LatestApplyRecord = %+v, %v", latest, err)
	}
}

func TestApplyRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	if _, err := st.LatestApplyRecord(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LatestApplyRecord empty error = %v, want ErrNotFound", err)
	}
	gen, err := st.NextApplyGeneration(ctx)
	if err != nil || gen != 1 {
		t.Fatalf("NextApplyGeneration = %d, %v", gen, err)
	}
	first, err := st.InsertApplyRecord(ctx, ApplyRecord{
		ID:             "dep_1",
		TriggerKind:    TriggerKindListener,
		ListenerID:     "listener_1",
		ConfigSHA256:   "sha256:config1",
		PackSHA256:     "sha256:pack1",
		ManifestSHA256: "sha256:manifest1",
		ConfigPath:     "/tmp/config1.conf",
		PackPath:       "/tmp/global1.pack",
		ManifestPath:   "/tmp/manifest1.json",
		CreatedAt:      "2026-12-15T10:00:00Z",
	})
	if err != nil {
		t.Fatalf("InsertApplyRecord first: %v", err)
	}
	if first.Generation != 1 {
		t.Fatalf("first generation = %d, want 1", first.Generation)
	}
	if _, err := st.InsertApplyRecord(ctx, ApplyRecord{
		ID:             "dep_bad",
		TriggerKind:    "unknown",
		ConfigSHA256:   "sha256:c",
		PackSHA256:     "sha256:p",
		ManifestSHA256: "sha256:m",
		ConfigPath:     "/tmp/c",
		PackPath:       "/tmp/p",
		ManifestPath:   "/tmp/m",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown trigger error = %v, want ErrInvalidInput", err)
	}
	second, err := st.InsertApplyRecord(ctx, ApplyRecord{
		ID:             "dep_2",
		Generation:     2,
		TriggerKind:    TriggerKindSite,
		SiteID:         "site_a",
		SiteRevision:   1,
		ConfigSHA256:   "sha256:config2",
		PackSHA256:     "sha256:pack2",
		ManifestSHA256: "sha256:manifest2",
		ConfigPath:     "/tmp/config2.conf",
		PackPath:       "/tmp/global2.pack",
		ManifestPath:   "/tmp/manifest2.json",
		CreatedAt:      "2026-12-15T10:01:00Z",
	})
	if err != nil {
		t.Fatalf("InsertApplyRecord second: %v", err)
	}
	if second.Generation != 2 {
		t.Fatalf("second generation = %d", second.Generation)
	}
	if _, err := st.InsertApplyRecord(ctx, ApplyRecord{
		ID:             "dep_dup_gen",
		Generation:     2,
		TriggerKind:    TriggerKindListener,
		ConfigSHA256:   "sha256:c",
		PackSHA256:     "sha256:p",
		ManifestSHA256: "sha256:m",
		ConfigPath:     "/tmp/c",
		PackPath:       "/tmp/p",
		ManifestPath:   "/tmp/m",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate generation error = %v, want ErrConflict", err)
	}
	latest, err := st.LatestApplyRecord(ctx)
	if err != nil || latest.ID != "dep_2" {
		t.Fatalf("LatestApplyRecord = %+v, %v", latest, err)
	}
	list, err := st.ListApplyRecords(ctx, 10)
	if err != nil || len(list) != 2 || list[0].ID != "dep_2" || list[1].ID != "dep_1" {
		t.Fatalf("ListApplyRecords = %+v, %v", list, err)
	}
}

func TestListenerCRUDWithApply(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	listener := Listener{
		ID:          "listener_http",
		BindAddress: "0.0.0.0",
		Port:        8080,
		Protocol:    "http",
		CreatedAt:   "2026-12-15T10:00:00Z",
		UpdatedAt:   "2026-12-15T10:00:00Z",
	}
	created, err := st.CreateListener(ctx, listener)
	if err != nil || created.ID != listener.ID {
		t.Fatalf("CreateListener = %+v, %v", created, err)
	}
	if _, err := st.CreateListener(ctx, Listener{
		ID:          "listener_dup",
		BindAddress: "0.0.0.0",
		Port:        8080,
		Protocol:    "http",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate listener error = %v, want ErrConflict", err)
	}
	list, err := st.ListListeners(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListListeners = %+v, %v", list, err)
	}
	updated, err := st.UpdateListener(ctx, Listener{
		ID:          "listener_http",
		BindAddress: "127.0.0.1",
		Port:        8081,
		Protocol:    "http",
	}, created.UpdatedAt)
	if err != nil || updated.Port != 8081 || updated.BindAddress != "127.0.0.1" {
		t.Fatalf("UpdateListener = %+v, %v", updated, err)
	}
	if err := st.DeleteListener(ctx, "listener_http", created.UpdatedAt); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale DeleteListener error = %v, want ErrPreconditionFailed", err)
	}
	if err := st.DeleteListener(ctx, "listener_http", updated.UpdatedAt); err != nil {
		t.Fatalf("DeleteListener: %v", err)
	}
	if _, err := st.GetListener(ctx, "listener_http"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetListener after delete error = %v, want ErrNotFound", err)
	}
}
