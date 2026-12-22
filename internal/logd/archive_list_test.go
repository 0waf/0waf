package logd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeTestArchiveFile(
	t *testing.T,
	root, site, filename string,
	content []byte,
) string {
	t.Helper()
	dir := filepath.Join(root, site)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, content, 0o640); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestListArchivesPaginationFilterAndSafety(t *testing.T) {
	root := t.TempDir()
	writeTestArchiveFile(t, root, "site_a", "20261220.jsonl.zst", []byte("a20"))
	writeTestArchiveFile(t, root, "site_a", "20261222.jsonl.zst", []byte("a22"))
	writeTestArchiveFile(t, root, "site_b", "20261221.jsonl.zst", []byte("b21"))
	writeTestArchiveFile(t, root, "site_a", "20261223.jsonl.zst.partial", []byte("partial"))
	writeTestArchiveFile(t, root, "site_a", "notes.txt", []byte("ignore"))

	page, err := ListArchives(root, ArchiveQuery{})
	if err != nil {
		t.Fatalf("ListArchives: %v", err)
	}
	if page.Page != 1 || page.Limit != DefaultArchivePageLimit ||
		page.Total != 3 || page.HasMore || len(page.Files) != 3 {
		t.Fatalf("default page = %+v", page)
	}
	wantOrder := []string{"2026-12-22", "2026-12-21", "2026-12-20"}
	for i, want := range wantOrder {
		if page.Files[i].Date != want {
			t.Fatalf("files[%d].Date = %q, want %q", i, page.Files[i].Date, want)
		}
	}
	if page.Files[0].SiteID != "site_a" || page.Files[0].Filename != "20261222.jsonl.zst" ||
		page.Files[0].SizeBytes != 3 || page.Files[0].ModifiedAt == "" {
		t.Fatalf("first archive = %+v", page.Files[0])
	}

	second, err := ListArchives(root, ArchiveQuery{Page: 2, Limit: 1})
	if err != nil {
		t.Fatalf("ListArchives page 2: %v", err)
	}
	if second.Total != 3 || !second.HasMore || len(second.Files) != 1 ||
		second.Files[0].Date != "2026-12-21" {
		t.Fatalf("second page = %+v", second)
	}

	filtered, err := ListArchives(root, ArchiveQuery{SiteID: "site_b"})
	if err != nil {
		t.Fatalf("ListArchives filtered: %v", err)
	}
	if filtered.Total != 1 || len(filtered.Files) != 1 ||
		filtered.Files[0].SiteID != "site_b" {
		t.Fatalf("filtered page = %+v", filtered)
	}

	missing, err := ListArchives(filepath.Join(t.TempDir(), "missing"), ArchiveQuery{})
	if err != nil || missing.Total != 0 || len(missing.Files) != 0 {
		t.Fatalf("missing root = %+v, %v", missing, err)
	}
	for _, query := range []ArchiveQuery{
		{SiteID: "../escape"},
		{SiteID: "site/a"},
		{Page: -1},
		{Limit: MaxArchivePageLimit + 1},
	} {
		if _, err := ListArchives(root, query); !errors.Is(err, ErrInvalidArchiveQuery) {
			t.Fatalf("query %+v error = %v, want ErrInvalidArchiveQuery", query, err)
		}
	}

	// Symlinked site directories and files are never listed.
	targetDir := filepath.Join(root, "real_target")
	writeTestArchiveFile(t, root, "real_target", "20261224.jsonl.zst", []byte("target"))
	if err := os.Symlink(targetDir, filepath.Join(root, "site_link")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink(
		filepath.Join(targetDir, "20261224.jsonl.zst"),
		filepath.Join(root, "site_a", "20261225.jsonl.zst"),
	); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	afterLinks, err := ListArchives(root, ArchiveQuery{})
	if err != nil {
		t.Fatalf("ListArchives after symlinks: %v", err)
	}
	if afterLinks.Total != 4 {
		t.Fatalf("symlink entries were listed: %+v", afterLinks)
	}
	for _, file := range afterLinks.Files {
		if file.SiteID == "site_link" || file.Filename == "20261225.jsonl.zst" {
			t.Fatalf("symlink entry leaked into listing: %+v", file)
		}
	}
}

func TestOpenArchiveFileValidation(t *testing.T) {
	root := t.TempDir()
	want := []byte("archive-bytes")
	path := writeTestArchiveFile(t, root, "site_a", "20261222.jsonl.zst", want)
	writeTestArchiveFile(t, root, "site_a", "20261223.jsonl.zst.partial", []byte("partial"))

	file, meta, err := OpenArchiveFile(root, "site_a", "20261222.jsonl.zst")
	if err != nil {
		t.Fatalf("OpenArchiveFile: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := file.Read(got); err != nil {
		file.Close()
		t.Fatalf("read archive: %v", err)
	}
	_ = file.Close()
	if string(got) != string(want) ||
		meta.SiteID != "site_a" ||
		meta.Date != "2026-12-22" ||
		meta.SizeBytes != int64(len(want)) ||
		meta.Filename != "20261222.jsonl.zst" {
		t.Fatalf("meta = %+v content=%q", meta, got)
	}

	if err := os.Symlink(path, filepath.Join(root, "site_a", "20261224.jsonl.zst")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	targetDir := filepath.Join(root, "target_site")
	writeTestArchiveFile(t, root, "target_site", "20261222.jsonl.zst", want)
	if err := os.Symlink(targetDir, filepath.Join(root, "linked_site")); err != nil {
		t.Fatalf("symlink site: %v", err)
	}

	cases := []struct {
		site, filename string
		wantErr        error
	}{
		{"../escape", "20261222.jsonl.zst", ErrInvalidArchivePath},
		{"site_a", "../20261222.jsonl.zst", ErrInvalidArchivePath},
		{"site_a", "20261222.jsonl.zst.partial", ErrInvalidArchivePath},
		{"site_a", "20261223.jsonl.zst", ErrArchiveNotFound},
		{"missing_site", "20261222.jsonl.zst", ErrArchiveNotFound},
		{"site_a", "20261224.jsonl.zst", ErrInvalidArchivePath},
		{"linked_site", "20261222.jsonl.zst", ErrInvalidArchivePath},
	}
	for _, testCase := range cases {
		file, _, err := OpenArchiveFile(root, testCase.site, testCase.filename)
		if file != nil {
			_ = file.Close()
		}
		if !errors.Is(err, testCase.wantErr) {
			t.Fatalf(
				"OpenArchiveFile(%q, %q) error = %v, want %v",
				testCase.site,
				testCase.filename,
				err,
				testCase.wantErr,
			)
		}
	}
}
