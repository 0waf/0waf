package logd

import (
	"os"
	"path/filepath"
	"testing"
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
