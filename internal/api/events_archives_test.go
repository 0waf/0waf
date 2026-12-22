package api

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/0waf/0waf/internal/store"
)

func writeAPIArchiveFixture(
	t *testing.T,
	root, site, filename string,
	content []byte,
) {
	t.Helper()
	dir := filepath.Join(root, site)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename), content, 0o640); err != nil {
		t.Fatalf("write archive fixture: %v", err)
	}
}

func TestEventArchivesAPIListPaginationAndDownload(t *testing.T) {
	root := t.TempDir()
	writeAPIArchiveFixture(t, root, "site_a", "20261220.jsonl.zst", []byte("a20"))
	writeAPIArchiveFixture(t, root, "site_a", "20261222.jsonl.zst", []byte("a22-bytes"))
	writeAPIArchiveFixture(t, root, "site_b", "20261221.jsonl.zst", []byte("b21"))
	writeAPIArchiveFixture(t, root, "site_a", "20261223.jsonl.zst.partial", []byte("partial"))

	env := newTestAPIEnv(t, func(o *Options) {
		o.Events.ArchiveDir = root
	})

	resp, body := doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/archives",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET archives = %d, body=%s", resp.StatusCode, body)
	}
	var page eventArchiveListResponse
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode archive page: %v", err)
	}
	if page.Page != 1 || page.Limit != 20 || page.Total != 3 ||
		page.HasMore || len(page.Files) != 3 {
		t.Fatalf("archive page = %+v", page)
	}
	if page.Files[0].Date != "2026-12-22" ||
		page.Files[0].Filename != "20261222.jsonl.zst" ||
		page.Files[0].SiteID != "site_a" ||
		page.Files[0].SizeBytes != int64(len("a22-bytes")) {
		t.Fatalf("first archive = %+v", page.Files[0])
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/archives?site_id=site_b&page=1&limit=1",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET filtered archives = %d, body=%s", resp.StatusCode, body)
	}
	var filtered eventArchiveListResponse
	if err := json.Unmarshal(body, &filtered); err != nil {
		t.Fatalf("decode filtered page: %v", err)
	}
	if filtered.Total != 1 || len(filtered.Files) != 1 ||
		filtered.Files[0].SiteID != "site_b" {
		t.Fatalf("filtered archives = %+v", filtered)
	}

	for _, query := range []string{
		"page=0",
		"page=abc",
		"limit=101",
		"site_id=../escape",
		"unknown=1",
	} {
		resp, body = doJSONRequest(
			t,
			http.MethodGet,
			env.ts.URL+"/api/v1/events/archives?"+query,
			"",
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET archives?%s = %d, body=%s", query, resp.StatusCode, body)
		}
	}

	resp, err := http.Get(
		env.ts.URL + "/api/v1/events/archives/site_a/20261222.jsonl.zst",
	)
	if err != nil {
		t.Fatalf("download archive: %v", err)
	}
	content, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read archive download: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(content) != "a22-bytes" {
		t.Fatalf("download = %d %q", resp.StatusCode, content)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/zstd" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := resp.Header.Get("Content-Disposition"); got != `attachment; filename="20261222.jsonl.zst"` {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}

	auditPage, err := env.st.QueryAuditLogs(
		t.Context(),
		store.AuditQuery{Action: "event_archive.download"},
	)
	if err != nil || len(auditPage.AuditLogs) != 1 {
		t.Fatalf("download audit = %+v, %v", auditPage, err)
	}
	if auditPage.AuditLogs[0].ResourceType != "event_archive" ||
		auditPage.AuditLogs[0].ResourceID != "site_a" {
		t.Fatalf("download audit entry = %+v", auditPage.AuditLogs[0])
	}

	for _, path := range []string{
		"/api/v1/events/archives/site_a/20261223.jsonl.zst.partial",
		"/api/v1/events/archives/site!/20261222.jsonl.zst",
		"/api/v1/events/archives/site_a/not-an-archive",
	} {
		status, raw := getAPIResponse(t, env.ts, path)
		if status != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, body=%s", path, status, raw)
		}
	}
	status, raw := getAPIResponse(
		t,
		env.ts,
		"/api/v1/events/archives/site_a/20261219.jsonl.zst",
	)
	if status != http.StatusNotFound {
		t.Fatalf("missing archive = %d, body=%s", status, raw)
	}
	status, raw = getAPIResponse(
		t,
		env.ts,
		"/api/v1/events/archives/site_a/20261222.jsonl.zst?download=1",
	)
	if status != http.StatusBadRequest {
		t.Fatalf("archive download with query = %d, body=%s", status, raw)
	}
}

func TestEventArchivesAPIUnavailableAndMethods(t *testing.T) {
	env := newTestAPIEnv(t, nil)
	for _, path := range []string{
		"/api/v1/events/archives",
		"/api/v1/events/archives/site_a/20261222.jsonl.zst",
	} {
		status, raw := getAPIResponse(t, env.ts, path)
		if status != http.StatusServiceUnavailable {
			t.Fatalf("GET %s = %d, body=%s", path, status, raw)
		}
	}
	for _, path := range []string{
		"/api/v1/events/archives",
		"/api/v1/events/archives/site_a/20261222.jsonl.zst",
	} {
		resp, body := doJSONRequest(t, http.MethodPost, env.ts.URL+path, `{}`, nil)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s = %d, body=%s", path, resp.StatusCode, body)
		}
	}
}
