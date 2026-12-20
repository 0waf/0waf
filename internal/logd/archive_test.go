package logd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func TestArchivePathAndAppend(t *testing.T) {
	root := t.TempDir()
	archive, err := openJSONLArchive(root)
	if err != nil {
		t.Fatalf("openJSONLArchive: %v", err)
	}

	first := testEvent("evt_archive_1")
	first.SiteID = "site_a"
	first.Timestamp = "2026-12-14T23:30:00-05:00"
	second := testEvent("evt_archive_2")
	second.SiteID = "site_a"
	second.Timestamp = "2026-12-15T06:00:00Z"
	otherSite := testEvent("evt_archive_3")
	otherSite.SiteID = "site_b"
	otherSite.Timestamp = first.Timestamp

	path, err := archive.append(first)
	if err != nil {
		t.Fatalf("append first: %v", err)
	}
	wantPath := filepath.Join(root, "site_a", "20261215.jsonl.zst")
	if path != wantPath {
		t.Fatalf("archive path = %q, want %q", path, wantPath)
	}
	if _, err := archive.append(second); err != nil {
		t.Fatalf("append second: %v", err)
	}
	if _, err := archive.append(otherSite); err != nil {
		t.Fatalf("append other site: %v", err)
	}

	events := decodeArchiveFile(t, path)
	if len(events) != 2 {
		t.Fatalf("site_a archive lines = %d, want 2", len(events))
	}
	if events[0].EventID != first.EventID || events[1].EventID != second.EventID {
		t.Fatalf("archive order = %q, %q", events[0].EventID, events[1].EventID)
	}

	otherPath, err := ArchivePath(root, otherSite)
	if err != nil {
		t.Fatalf("ArchivePath other site: %v", err)
	}
	if filepath.Dir(otherPath) != filepath.Join(root, "site_b") {
		t.Fatalf("other site path = %q", otherPath)
	}
	if got := decodeArchiveFile(t, otherPath); len(got) != 1 {
		t.Fatalf("site_b archive lines = %d, want 1", len(got))
	}
}

func TestArchiveReopenAndPrune(t *testing.T) {
	root := t.TempDir()
	archive, err := openJSONLArchive(root)
	if err != nil {
		t.Fatalf("openJSONLArchive: %v", err)
	}

	old := testEvent("evt_old_archive")
	old.SiteID = "old_site"
	old.Timestamp = "2020-01-02T00:00:00Z"
	if _, err := archive.append(old); err != nil {
		t.Fatalf("append old: %v", err)
	}
	current := testEvent("evt_current_archive")
	current.SiteID = "current_site"
	current.Timestamp = "2026-12-14T00:00:00Z"
	if _, err := archive.append(current); err != nil {
		t.Fatalf("append current: %v", err)
	}

	// A new archive instance over the same root appends another independent
	// zstd frame without rewriting earlier data.
	reopened, err := openJSONLArchive(root)
	if err != nil {
		t.Fatalf("reopen archive: %v", err)
	}
	current2 := testEvent("evt_current_archive_2")
	current2.SiteID = "current_site"
	current2.Timestamp = "2026-12-14T12:00:00Z"
	currentPath, err := reopened.append(current2)
	if err != nil {
		t.Fatalf("append after reopen: %v", err)
	}
	if got := decodeArchiveFile(t, currentPath); len(got) != 2 {
		t.Fatalf("current archive lines = %d, want 2", len(got))
	}

	removed, err := reopened.pruneBefore(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("pruneBefore: %v", err)
	}
	if removed != 1 {
		t.Fatalf("pruned = %d, want 1", removed)
	}
	if _, err := os.Stat(filepath.Join(root, "old_site")); !os.IsNotExist(err) {
		t.Fatalf("old site directory still exists: %v", err)
	}
	if _, err := os.Stat(currentPath); err != nil {
		t.Fatalf("current archive was removed: %v", err)
	}
}

func TestArchivePathStaysUnderRoot(t *testing.T) {
	root := t.TempDir()
	event := testEvent("evt_unsafe_site")
	event.SiteID = "../escape"
	path, err := ArchivePath(root, event)
	if err != nil {
		t.Fatalf("ArchivePath: %v", err)
	}
	relative, err := filepath.Rel(root, path)
	if err != nil {
		t.Fatalf("Rel: %v", err)
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatalf("archive path escaped root: %q", relative)
	}
}

func decodeArchiveFile(t *testing.T, path string) []Event {
	t.Helper()
	compressed, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read archive %s: %v", path, err)
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("create zstd reader: %v", err)
	}
	defer decoder.Close()
	decoded, err := io.ReadAll(decoder)
	if err != nil {
		t.Fatalf("decompress archive %s: %v", path, err)
	}

	text := strings.TrimSuffix(string(decoded), "\n")
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	events := make([]Event, 0, len(lines))
	for i, line := range lines {
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("decode archive line %d: %v", i, err)
		}
		events = append(events, event)
	}
	return events
}
