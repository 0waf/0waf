package logd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiskUsageAndWatermark(t *testing.T) {
	root := t.TempDir()
	percent, err := DiskUsagePercent(root)
	if err != nil {
		t.Fatalf("DiskUsagePercent: %v", err)
	}
	if percent < 0 || percent > 100 {
		t.Fatalf("disk usage = %f, want 0..100", percent)
	}
	free, err := DiskFreeBytes(root)
	if err != nil {
		t.Fatalf("DiskFreeBytes: %v", err)
	}
	if free == 0 {
		t.Fatal("DiskFreeBytes returned zero")
	}

	tests := []struct {
		percent   float64
		watermark int
		want      bool
	}{
		{percent: 89.9, watermark: 90, want: false},
		{percent: 90, watermark: 90, want: true},
		{percent: 95, watermark: 90, want: true},
		{percent: 99, watermark: 0, want: false},
	}
	for _, test := range tests {
		if got := diskWatermarkExceeded(test.percent, test.watermark); got != test.want {
			t.Fatalf("diskWatermarkExceeded(%f, %d) = %v, want %v",
				test.percent, test.watermark, got, test.want)
		}
	}
}

func TestArchiveSkipsWhenWatermarkExceeded(t *testing.T) {
	base := t.TempDir()
	opts := Options{
		SocketPath:           filepath.Join(base, "events.sock"),
		ArchiveDir:           filepath.Join(base, "archive"),
		DiskWatermarkPercent: 90,
		diskUsage: func(string) (float64, error) {
			return 95, nil
		},
	}
	srv, err := Listen(opts)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	// Exercise the queue worker directly without starting the socket reader.
	srv.queue.push(testEvent("evt_watermark"))
	event, ok := srv.queue.pop()
	if !ok {
		t.Fatal("pop returned no event")
	}
	srv.processEvent(event)
	if stats := srv.Stats(); stats.ArchiveSkippedWatermark != 1 {
		t.Fatalf("stats = %+v, want one watermark skip", stats)
	}
}

func TestArchiveFailureIsCountedAndNonFatal(t *testing.T) {
	base := t.TempDir()
	archiveRoot := filepath.Join(base, "archive")
	srv, err := Listen(Options{
		SocketPath: filepath.Join(base, "events.sock"),
		ArchiveDir: archiveRoot,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	// Replace the archive directory with a regular file after startup to
	// simulate an unwritable archive path at event time.
	if err := os.RemoveAll(archiveRoot); err != nil {
		t.Fatalf("remove archive root: %v", err)
	}
	if err := os.WriteFile(archiveRoot, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("replace archive root: %v", err)
	}

	srv.processEvent(testEvent("evt_archive_failure_1"))
	stats := srv.Stats()
	if stats.ArchiveErrors != 1 {
		t.Fatalf("archive errors = %d, want 1 (stats: %+v)", stats.ArchiveErrors, stats)
	}

	// A subsequent event is skipped during the error backoff and still does
	// not panic or stop the sink.
	srv.processEvent(testEvent("evt_archive_failure_2"))
	stats = srv.Stats()
	if stats.ArchiveErrors != 1 || stats.ArchiveSkippedBackoff != 1 {
		t.Fatalf("stats after backoff = %+v", stats)
	}
}

func TestDatabaseWatermarkDropsBeforeWrite(t *testing.T) {
	base := t.TempDir()
	dbPath := filepath.Join(base, "events.db")
	archiveDir := filepath.Join(base, "archive")
	srv, err := Listen(Options{
		SocketPath:           filepath.Join(base, "events.sock"),
		EventDBPath:          dbPath,
		ArchiveDir:           archiveDir,
		DiskWatermarkPercent: 90,
		diskUsage: func(string) (float64, error) {
			return 95, nil
		},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	srv.processEvent(testEvent("evt_db_watermark"))
	stats := srv.Stats()
	if stats.Persisted != 0 || stats.Archived != 0 ||
		stats.DBWatermarkDropped != 1 ||
		stats.ArchiveSkippedWatermark != 1 ||
		stats.DatabaseRows != 0 {
		t.Fatalf("watermark stats = %+v", stats)
	}
	count, err := srv.store.count(context.Background())
	if err != nil || count != 0 {
		t.Fatalf("event DB count = %d, %v; want 0", count, err)
	}
}

func TestDatabaseRowQuotaEvictsOldestEvents(t *testing.T) {
	base := t.TempDir()
	srv, err := Listen(Options{
		SocketPath:   filepath.Join(base, "events.sock"),
		EventDBPath:  filepath.Join(base, "events.db"),
		MaxEventRows: 3,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	start := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		event := testEvent("evt_row_quota_" + string(rune('0'+i)))
		event.Timestamp = start.Add(time.Duration(i) * time.Minute).Format(time.RFC3339Nano)
		srv.processEvent(event)
	}
	stats := srv.Stats()
	if stats.Persisted != 5 || stats.DBQuotaDropped != 0 ||
		stats.DBCapacityEvicted < 2 || stats.DatabaseRows != 3 {
		t.Fatalf("row quota stats = %+v", stats)
	}
	count, err := srv.store.count(context.Background())
	if err != nil || count != 3 {
		t.Fatalf("event DB count = %d, %v; want 3", count, err)
	}
	for _, id := range []string{"evt_row_quota_3", "evt_row_quota_4", "evt_row_quota_5"} {
		if _, err := srv.store.payload(context.Background(), id); err != nil {
			t.Fatalf("newest event %s missing: %v", id, err)
		}
	}
	for _, id := range []string{"evt_row_quota_1", "evt_row_quota_2"} {
		if _, err := srv.store.payload(context.Background(), id); err == nil {
			t.Fatalf("oldest event %s was not evicted", id)
		}
	}
}

func TestDatabaseByteQuotaDropsAndCounts(t *testing.T) {
	base := t.TempDir()
	const maxBytes = int64(512 << 10)
	srv, err := Listen(Options{
		SocketPath:       filepath.Join(base, "events.sock"),
		EventDBPath:      filepath.Join(base, "events.db"),
		MaxDatabaseBytes: maxBytes,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	for i := 0; i < 120; i++ {
		event := testEvent(fmt.Sprintf("evt_byte_quota_%03d", i))
		hits := make([]Hit, 0, 24)
		for hitIndex := 0; hitIndex < 24; hitIndex++ {
			hits = append(hits, Hit{
				RuleID:      fmt.Sprintf("rule.%02d", hitIndex),
				Family:      "sqli",
				Confidence:  "high",
				Field:       "query",
				MatchedText: strings.Repeat("m", 200),
			})
		}
		event.Hits = hits
		event.Request = &Request{
			Scheme:      "https",
			Method:      "GET",
			Host:        "example.test",
			Path:        "/search",
			Query:       "q=" + strings.Repeat("z", 512),
			BodyExcerpt: strings.Repeat("b", 2048),
			ClientIP:    "203.0.113.10",
		}
		srv.processEvent(event)
	}
	stats := srv.Stats()
	if stats.DBCapacityEvicted == 0 {
		t.Fatalf("byte quota did not evict oldest rows: %+v", stats)
	}
	// The main database is capped by maxBytes and WAL checkpointing bounds WAL
	// growth to roughly 1/8 of the cap.
	walSlack := maxBytes / 8
	if walSlack < 16<<10 {
		walSlack = 16 << 10
	}
	if stats.DatabaseBytes > maxBytes+walSlack+16<<10 {
		t.Fatalf("event database grew past quota: bytes=%d max=%d", stats.DatabaseBytes, maxBytes)
	}
	if stats.DBErrors != 0 {
		t.Fatalf("event database quota produced errors: %+v", stats)
	}
	count, err := srv.store.count(context.Background())
	if err != nil || count != stats.DatabaseRows {
		t.Fatalf("event DB count = %d, stats rows = %d, err=%v", count, stats.DatabaseRows, err)
	}
	if err := srv.store.refreshDiskStats(); err != nil {
		t.Fatalf("refreshDiskStats: %v", err)
	}
	if got := srv.store.bytes.Load(); got > maxBytes+walSlack+16<<10 {
		t.Fatalf("actual db+wal bytes = %d, max = %d", got, maxBytes)
	}
}

func TestDatabaseByteQuotaDropsWhenEventCannotFit(t *testing.T) {
	base := t.TempDir()
	srv, err := Listen(Options{
		SocketPath:       filepath.Join(base, "events.sock"),
		EventDBPath:      filepath.Join(base, "events.db"),
		MaxDatabaseBytes: 8 << 10,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	srv.processEvent(testEvent("evt_quota_too_small"))
	stats := srv.Stats()
	if stats.Persisted != 0 || stats.DBQuotaDropped != 1 ||
		stats.DBErrors != 0 || stats.DatabaseRows != 0 {
		t.Fatalf("quota-drop stats = %+v", stats)
	}
}
