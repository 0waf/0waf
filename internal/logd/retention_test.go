package logd

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func TestLogdRetentionAdminAppliesAndTriggersCleanup(t *testing.T) {
	base := t.TempDir()
	eventsSocket := filepath.Join(base, "events.sock")
	controlSocket := filepath.Join(base, "control.sock")
	eventDB := filepath.Join(base, "events.db")
	archiveDir := filepath.Join(base, "archive")
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var nowUnix atomic.Int64
	nowUnix.Store(now.UnixNano())

	srv, _ := startTestServer(t, Options{
		SocketPath:           eventsSocket,
		ControlSocket:        controlSocket,
		EventDBPath:          eventDB,
		ArchiveDir:           archiveDir,
		QueueCapacity:        16,
		RetentionDays:        30,
		ArchiveRetentionDays: 180,
		now: func() time.Time {
			return time.Unix(0, nowUnix.Load()).UTC()
		},
	})
	admin := syslogfwd.NewAdminClient(controlSocket)
	ctx := context.Background()

	initial, err := admin.RetentionStatus(ctx)
	if err != nil {
		t.Fatalf("RetentionStatus: %v", err)
	}
	if initial.RetentionDays != 30 || initial.ArchiveRetentionDays != 180 {
		t.Fatalf("initial retention = %+v", initial)
	}

	oldTime := now.AddDate(0, 0, -40)
	oldEvent := testEvent("evt_old_retention")
	oldEvent.Timestamp = oldTime.Format(time.RFC3339Nano)
	currentEvent := testEvent("evt_current_retention")
	currentEvent.Timestamp = now.Format(time.RFC3339Nano)
	sendDatagram(t, eventsSocket, mustEventJSON(t, oldEvent))
	sendDatagram(t, eventsSocket, mustEventJSON(t, currentEvent))
	if !waitForCondition(t, 2*time.Second, func() bool {
		stats := srv.Stats()
		return stats.Persisted == 2 && stats.Archived == 2
	}) {
		t.Fatalf("events not persisted: %+v", srv.Stats())
	}

	oldArchive := filepath.Join(
		archiveDir,
		"site_a",
		oldTime.UTC().Format("20060102")+".jsonl.zst",
	)
	currentArchive := filepath.Join(
		archiveDir,
		"site_a",
		now.UTC().Format("20060102")+".jsonl.zst",
	)
	for _, path := range []string{oldArchive, currentArchive} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("missing archive %s: %v", path, err)
		}
	}

	for _, invalid := range []config.EventRetentionConfig{
		{RetentionDays: -1, ArchiveRetentionDays: 0},
		{RetentionDays: 0, ArchiveRetentionDays: 3651},
	} {
		if _, err := admin.ApplyRetention(ctx, invalid); err == nil {
			t.Fatalf("ApplyRetention(%+v) succeeded, want validation error", invalid)
		}
	}
	unchanged, err := admin.RetentionStatus(ctx)
	if err != nil {
		t.Fatalf("RetentionStatus after invalid apply: %v", err)
	}
	if unchanged.RetentionDays != 30 || unchanged.ArchiveRetentionDays != 180 {
		t.Fatalf("invalid apply changed retention: %+v", unchanged)
	}

	updated, err := admin.ApplyRetention(ctx, config.EventRetentionConfig{
		RetentionDays:        10,
		ArchiveRetentionDays: 15,
	})
	if err != nil {
		t.Fatalf("ApplyRetention: %v", err)
	}
	if updated.RetentionDays != 10 || updated.ArchiveRetentionDays != 15 {
		t.Fatalf("updated retention = %+v", updated)
	}

	if !waitForCondition(t, 2*time.Second, func() bool {
		if srv.Stats().RetentionDeleted < 2 {
			return false
		}
		rows, err := srv.store.count(ctx)
		return err == nil && rows == 1
	}) {
		t.Fatalf("retention cleanup did not run: %+v", srv.Stats())
	}
	if _, err := srv.store.payload(ctx, oldEvent.EventID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old event still in database: %v", err)
	}
	if _, err := srv.store.payload(ctx, currentEvent.EventID); err != nil {
		t.Fatalf("current event missing after retention: %v", err)
	}
	if _, err := os.Stat(oldArchive); !os.IsNotExist(err) {
		t.Fatalf("old archive still exists: %v", err)
	}
	if _, err := os.Stat(currentArchive); err != nil {
		t.Fatalf("current archive was removed: %v", err)
	}
}
