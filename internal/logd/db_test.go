package logd

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEventStoreIdempotentInsertAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	store, err := openEventStore(path)
	if err != nil {
		t.Fatalf("openEventStore: %v", err)
	}
	ctx := context.Background()
	event := testEvent("evt_store_1")

	inserted, err := store.insert(ctx, event)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if !inserted {
		t.Fatal("first insert was not reported as new")
	}
	inserted, err = store.insert(ctx, event)
	if err != nil {
		t.Fatalf("duplicate insert: %v", err)
	}
	if inserted {
		t.Fatal("duplicate insert was reported as new")
	}
	count, err := store.count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}

	payload, err := store.payload(ctx, event.EventID)
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	var stored Event
	if err := json.Unmarshal([]byte(payload), &stored); err != nil {
		t.Fatalf("decode stored payload: %v", err)
	}
	if stored.EventID != event.EventID || stored.RuleID != event.RuleID {
		t.Fatalf("stored event = %+v", stored)
	}

	if err := store.close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	store, err = openEventStore(path)
	if err != nil {
		t.Fatalf("reopenEventStore: %v", err)
	}
	defer store.close()
	inserted, err = store.insert(ctx, event)
	if err != nil {
		t.Fatalf("duplicate insert after reopen: %v", err)
	}
	if inserted {
		t.Fatal("replayed event was inserted after reopen")
	}
	count, err = store.count(ctx)
	if err != nil {
		t.Fatalf("count after reopen: %v", err)
	}
	if count != 1 {
		t.Fatalf("count after reopen = %d, want 1", count)
	}
}

func TestEventStoreRetentionAndSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	store, err := openEventStore(path)
	if err != nil {
		t.Fatalf("openEventStore: %v", err)
	}
	ctx := context.Background()

	old := testEvent("evt_old")
	old.Timestamp = "2020-01-01T00:00:00Z"
	current := testEvent("evt_current")
	for _, event := range []Event{old, current} {
		if inserted, err := store.insert(ctx, event); err != nil || !inserted {
			t.Fatalf("insert %s: inserted=%v err=%v", event.EventID, inserted, err)
		}
	}

	removed, err := store.deleteOlderThan(ctx, time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatalf("deleteOlderThan: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	count, err := store.count(ctx)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("count after retention = %d, want 1", count)
	}
	if err := store.close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	raw, err := sql.Open("sqlite", eventDatabaseDSN(path))
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := raw.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatalf("set future schema version: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw sqlite: %v", err)
	}
	_, err = openEventStore(path)
	if err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("future schema error = %v", err)
	}
}
