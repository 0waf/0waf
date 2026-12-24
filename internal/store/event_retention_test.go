package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestEventRetentionConfigPersistenceAndSnapshot(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if _, err := st.GetEventRetentionConfig(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("initial GetEventRetentionConfig = %v, want ErrNotFound", err)
	}
	if _, found, err := ReadEventRetentionConfigSnapshot(ctx, path); err != nil || found {
		t.Fatalf("initial snapshot = found %v err %v, want not found", found, err)
	}

	saved, err := st.SaveEventRetentionConfig(
		ctx,
		7,
		14,
		"2026-12-22T10:00:00Z",
	)
	if err != nil {
		t.Fatalf("SaveEventRetentionConfig: %v", err)
	}
	if saved.RetentionDays != 7 || saved.ArchiveRetentionDays != 14 ||
		saved.UpdatedAt != "2026-12-22T10:00:00.000000000Z" {
		t.Fatalf("saved record = %+v", saved)
	}
	got, err := st.GetEventRetentionConfig(ctx)
	if err != nil {
		t.Fatalf("GetEventRetentionConfig: %v", err)
	}
	if got != saved {
		t.Fatalf("stored record = %+v, want %+v", got, saved)
	}
	if _, err := st.SaveEventRetentionConfig(ctx, -1, 0, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative save error = %v, want ErrInvalidInput", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The read-only snapshot path is used by logd before control starts.
	snapshot, found, err := ReadEventRetentionConfigSnapshot(ctx, path)
	if err != nil {
		t.Fatalf("ReadEventRetentionConfigSnapshot: %v", err)
	}
	if !found || snapshot != saved {
		t.Fatalf("snapshot = %+v found=%v, want %+v", snapshot, found, saved)
	}
	if _, found, err := ReadEventRetentionConfigSnapshot(
		ctx,
		filepath.Join(t.TempDir(), "missing.db"),
	); err != nil || found {
		t.Fatalf("missing snapshot = found %v err %v", found, err)
	}

	reopened, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	if err := reopened.DeleteEventRetentionConfig(ctx); err != nil {
		t.Fatalf("DeleteEventRetentionConfig: %v", err)
	}
	if _, err := reopened.GetEventRetentionConfig(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after delete = %v, want ErrNotFound", err)
	}
}
