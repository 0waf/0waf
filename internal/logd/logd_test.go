package logd

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/domain"
)

func TestNormalizeOptionsUsesSharedLimits(t *testing.T) {
	if MaxRequestSampleBytes != domain.MaxLogdRequestSampleBytes {
		t.Fatalf(
			"logd sample ceiling %d, domain ceiling %d",
			MaxRequestSampleBytes,
			domain.MaxLogdRequestSampleBytes,
		)
	}
	opts := Options{
		SocketPath:            "/tmp/waf-logd-shared.sock",
		QueueCapacity:         domain.MaxLogdQueueCapacity,
		MaxRequestSampleBytes: domain.MaxLogdRequestSampleBytes,
		DiskWatermarkPercent:  domain.MaxLogdDiskWatermarkPercent,
	}
	if err := normalizeOptions(&opts); err != nil {
		t.Fatalf("normalizeOptions rejected shared upper bounds: %v", err)
	}
	if opts.QueueCapacity != domain.MaxLogdQueueCapacity ||
		opts.MaxRequestSampleBytes != domain.MaxLogdRequestSampleBytes ||
		opts.DiskWatermarkPercent != domain.MaxLogdDiskWatermarkPercent {
		t.Fatalf("normalizeOptions changed shared upper bounds: %+v", opts)
	}

	opts.QueueCapacity = domain.MaxLogdQueueCapacity + 1
	if err := normalizeOptions(&opts); err == nil {
		t.Fatal("normalizeOptions accepted queue capacity above shared bound")
	}

	opts = Options{SocketPath: opts.SocketPath}
	if err := normalizeOptions(&opts); err != nil {
		t.Fatalf("normalizeOptions with unset values: %v", err)
	}
	if opts.QueueCapacity != domain.DefaultLogdQueueCapacity ||
		opts.MaxRequestSampleBytes != domain.DefaultLogdRequestSampleBytes ||
		opts.DiskWatermarkPercent != domain.DefaultLogdDiskWatermarkPercent {
		t.Fatalf("normalizeOptions did not apply shared defaults: %+v", opts)
	}
}

func TestServeValidInvalidAndOversizedDatagrams(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	opts := Options{
		SocketPath:    socket,
		EventDBPath:   filepath.Join(base, "events.db"),
		ArchiveDir:    filepath.Join(base, "archive"),
		QueueCapacity: 16,
	}
	srv, stop := startTestServer(t, opts)

	first := testEvent("evt_valid_1")
	first.SiteID = "site_a"
	sendDatagram(t, socket, mustEventJSON(t, first))
	waitFor(t, "first valid event persisted", func() bool {
		stats := srv.Stats()
		return stats.Persisted == 1 && stats.Archived == 1
	})

	sendDatagram(t, socket, []byte(`{"schema_version":`))
	waitFor(t, "malformed datagram counted", func() bool {
		return srv.Stats().MalformedDropped == 1
	})

	unknown := map[string]any{
		"schema_version": 1,
		"event_id":       "evt_unknown",
		"ts":             time.Now().UTC().Format(time.RFC3339Nano),
		"site_id":        "site_a",
		"action":         "allow",
		"unexpected":     true,
	}
	unknownJSON, err := json.Marshal(unknown)
	if err != nil {
		t.Fatalf("marshal unknown field event: %v", err)
	}
	sendDatagram(t, socket, unknownJSON)
	waitFor(t, "unknown field datagram counted", func() bool {
		return srv.Stats().MalformedDropped == 2
	})

	oversized := bytes.Repeat([]byte{'x'}, MaxEventBytes+1)
	sendDatagram(t, socket, oversized)
	waitFor(t, "oversized datagram counted", func() bool {
		return srv.Stats().OversizedDropped == 1
	})

	second := testEvent("evt_valid_2")
	second.SiteID = "site_b"
	sendDatagram(t, socket, mustEventJSON(t, second))
	waitFor(t, "second valid event persisted", func() bool {
		stats := srv.Stats()
		return stats.Persisted == 2 && stats.Archived == 2
	})

	stats := srv.Stats()
	if stats.Datagrams != 5 {
		t.Fatalf("datagrams = %d, want 5", stats.Datagrams)
	}
	if stats.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", stats.Accepted)
	}
	if stats.MalformedDropped != 2 || stats.OversizedDropped != 1 {
		t.Fatalf("drop stats = %+v", stats)
	}
	if stats.QueueCapacity != 16 || stats.QueueDepth != 0 {
		t.Fatalf("queue stats = %+v", stats)
	}

	stop()
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after shutdown: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestAllowlistBypassEventsDoNotEnterAttackLog(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	dbPath := filepath.Join(base, "events.db")
	opts := Options{
		SocketPath:    socket,
		EventDBPath:   dbPath,
		ArchiveDir:    filepath.Join(base, "archive"),
		QueueCapacity: 16,
	}
	srv, stop := startTestServer(t, opts)

	attack := testEvent("evt_attack_keep")
	allowlist := testEvent("evt_allowlist_drop")
	allowlist.Action = "allow"
	allowlist.WouldBlock = false
	allowlist.Stage = "allowlist"
	allowlist.RuleSet = "allowlist"
	allowlist.RuleID = ""
	allowlist.Family = ""
	allowlist.Field = ""
	allowlist.Confidence = ""

	sendDatagram(t, socket, mustEventJSON(t, attack))
	sendDatagram(t, socket, mustEventJSON(t, allowlist))
	waitFor(t, "allowlist bypass event ignored", func() bool {
		stats := srv.Stats()
		return stats.Accepted == 2 &&
			stats.AllowlistIgnored == 1 &&
			stats.Persisted == 1 &&
			stats.Archived == 1
	})

	reader, err := OpenEventReader(dbPath)
	if err != nil {
		t.Fatalf("OpenEventReader: %v", err)
	}
	defer reader.Close()
	page, err := reader.QueryEvents(t.Context(), EventQuery{})
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if page.Total != 1 {
		t.Fatalf("stored total = %d, want 1", page.Total)
	}
	assertEventIDs(t, page.Events, "evt_attack_keep")
	stop()
}

func TestQueueFullDropCounterThroughSocket(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	opts := Options{
		SocketPath:    socket,
		QueueCapacity: 2,
	}
	srv, err := Listen(opts)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	readDone := make(chan error, 1)
	go func() {
		readDone <- srv.readLoop(ctx)
	}()

	for i := 0; i < 5; i++ {
		sendDatagram(t, socket, mustEventJSON(t, testEvent(eventID(i))))
	}
	waitFor(t, "all datagrams read", func() bool {
		return srv.Stats().Accepted == 5
	})
	waitFor(t, "queue full drop counted", func() bool {
		return srv.Stats().QueueFullDropped == 3
	})
	stats := srv.Stats()
	if stats.QueueCapacity != 2 {
		t.Fatalf("queue capacity = %d, want 2", stats.QueueCapacity)
	}
	if stats.QueueDepth > 2 {
		t.Fatalf("queue depth = %d exceeds capacity", stats.QueueDepth)
	}

	cancel()
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("readLoop: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readLoop did not stop")
	}
}

func TestServerRestartReplayAndCleanShutdown(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	dbPath := filepath.Join(base, "events.db")
	archiveDir := filepath.Join(base, "archive")
	event := testEvent("evt_restart_1")
	event.Timestamp = "2026-12-14T10:00:00Z"

	opts := Options{
		SocketPath:    socket,
		EventDBPath:   dbPath,
		ArchiveDir:    archiveDir,
		QueueCapacity: 32,
	}
	srv, stop := startTestServer(t, opts)
	sendDatagram(t, socket, mustEventJSON(t, event))
	waitFor(t, "first run persisted", func() bool {
		return srv.Stats().Persisted == 1
	})
	stop()
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after first shutdown: %v", err)
	}

	// Restart on the same socket, database, and archive. The replay must be
	// deduplicated and must not append a second archive line.
	srv2, stop2 := startTestServer(t, opts)
	sendDatagram(t, socket, mustEventJSON(t, event))
	waitFor(t, "replay deduplicated", func() bool {
		return srv2.Stats().Duplicates == 1
	})

	second := testEvent("evt_restart_2")
	second.Timestamp = "2026-12-14T11:00:00Z"
	sendDatagram(t, socket, mustEventJSON(t, second))
	waitFor(t, "new event persisted after restart", func() bool {
		return srv2.Stats().Persisted == 1 && srv2.Stats().Archived == 1
	})
	stop2()

	store, err := openEventStore(dbPath)
	if err != nil {
		t.Fatalf("reopen event store: %v", err)
	}
	count, err := store.count(context.Background())
	if err != nil {
		t.Fatalf("count events: %v", err)
	}
	if count != 2 {
		t.Fatalf("event count = %d, want 2", count)
	}
	if err := store.close(); err != nil {
		t.Fatalf("close event store: %v", err)
	}

	path, err := ArchivePath(archiveDir, second)
	if err != nil {
		t.Fatalf("ArchivePath: %v", err)
	}
	archived := decodeArchiveFile(t, path)
	if len(archived) != 2 {
		t.Fatalf("archive lines = %d, want 2", len(archived))
	}
}

func TestCleanShutdownDrainsBoundedQueue(t *testing.T) {
	base := t.TempDir()
	socket := filepath.Join(base, "events.sock")
	opts := Options{
		SocketPath:    socket,
		EventDBPath:   filepath.Join(base, "events.db"),
		ArchiveDir:    filepath.Join(base, "archive"),
		QueueCapacity: 64,
	}
	srv, stop := startTestServer(t, opts)

	const count = 20
	for i := 0; i < count; i++ {
		sendDatagram(t, socket, mustEventJSON(t, testEvent(eventID(i))))
	}
	waitFor(t, "events accepted", func() bool {
		return srv.Stats().Accepted == count
	})
	stop()

	stats := srv.Stats()
	if stats.Persisted != count {
		t.Fatalf("persisted = %d, want %d (stats: %+v)", stats.Persisted, count, stats)
	}
	if stats.QueueDepth != 0 {
		t.Fatalf("queue depth after shutdown = %d", stats.QueueDepth)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists after shutdown: %v", err)
	}
}

func TestCloseWithoutServeIsClean(t *testing.T) {
	base := t.TempDir()
	srv, err := Listen(Options{
		SocketPath:  filepath.Join(base, "events.sock"),
		EventDBPath: filepath.Join(base, "events.db"),
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func startTestServer(t *testing.T, opts Options) (*Server, func()) {
	t.Helper()
	srv, err := Listen(opts)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx)
	}()

	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("Serve: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Errorf("Serve did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return srv, stop
}

func testEvent(id string) Event {
	return Event{
		SchemaVersion:    1,
		EventID:          id,
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
		EventType:        "attack",
		RequestID:        "req_" + id,
		SiteID:           "site_a",
		PolicyRevision:   3,
		PackID:           "sha256:abc",
		Action:           "block",
		Status:           403,
		Stage:            "waf_common",
		RuleID:           "semantic.sqli",
		Family:           "sqli",
		Field:            "query",
		Confidence:       "high",
		BytesInspected:   1024,
		BodyWindowBytes:  65536,
		BodyOverlapBytes: 4096,
		DecisionReason:   "rule hit",
	}
}

func eventID(i int) string {
	return "evt_queue_" + string(rune('a'+i))
}

func mustEventJSON(t *testing.T, event Event) []byte {
	t.Helper()
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	return data
}

func sendDatagram(t *testing.T, socket string, data []byte) {
	t.Helper()
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		t.Fatalf("dial unixgram: %v", err)
	}
	defer conn.Close()
	n, err := conn.Write(data)
	if err != nil {
		t.Fatalf("write datagram: %v", err)
	}
	if n != len(data) {
		t.Fatalf("wrote %d of %d datagram bytes", n, len(data))
	}
}

func waitFor(t *testing.T, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
