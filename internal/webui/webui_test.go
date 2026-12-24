package webui

import (
	"bytes"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	indexMarker  = "index-marker"
	assetMarker  = "console.log('asset-marker');"
	nestedMarker = "nested-file-marker"
)

type apiCall struct {
	method string
	path   string
}

type stubAPI struct {
	calls []apiCall
}

func (s *stubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls = append(s.calls, apiCall{method: r.Method, path: r.URL.Path})
	status := http.StatusOK
	contentType := "application/json"
	body := `{"status":"api-ok"}`
	switch r.URL.Path {
	case "/healthz":
		body = `{"status":"ok","role":"control"}`
	case "/api/v1/does-not-exist":
		status = http.StatusNotFound
		contentType = "application/problem+json"
		body = `{"title":"not found","status":404}`
	case "/api/v1/readonly":
		if r.Method != http.MethodGet {
			status = http.StatusMethodNotAllowed
			contentType = "application/problem+json"
			body = `{"title":"method not allowed","status":405}`
		}
	case "/api/v1/sites":
		if r.Method == http.MethodPost {
			status = http.StatusCreated
			body = `{"id":"site_created"}`
		}
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (s *stubAPI) lastCall() (apiCall, bool) {
	if len(s.calls) == 0 {
		return apiCall{}, false
	}
	return s.calls[len(s.calls)-1], true
}

func newUIFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "index.html"),
		"<!doctype html><title>console</title><div id=\"root\">"+indexMarker+"</div>\n")
	writeTestFile(t, filepath.Join(dir, "assets", "app.js"), assetMarker+"\n")
	writeTestFile(t, filepath.Join(dir, "assets", "app.css"), "body{color:red}\n")
	writeTestFile(t, filepath.Join(dir, "assets", "nested", "chunk.js"), "console.log('chunk');\n")
	writeTestFile(t, filepath.Join(dir, "nested", "file.txt"), nestedMarker+"\n")
	writeTestFile(t, filepath.Join(dir, ".env"), "SECRET=dotenv-secret\n")
	writeTestFile(t, filepath.Join(dir, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	return dir
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func serveRequest(h http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func serveRawPath(h http.Handler, method, rawPath string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", nil)
	req.URL.Path = rawPath
	req.URL.RawPath = ""
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServesIndexAndSPAFallback(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	indexContent := readTestFile(t, filepath.Join(dir, "index.html"))
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	tests := []struct {
		name   string
		target string
	}{
		{name: "root", target: "/"},
		{name: "explicit index", target: "/index.html"},
		{name: "site deep link", target: "/sites/123"},
		{name: "events deep link", target: "/events/abc"},
		{name: "deep link with trailing slash", target: "/sites/123/"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := serveRequest(h, http.MethodGet, tc.target)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200; body=%q", tc.target, rec.Code, rec.Body.String())
			}
			if got := rec.Body.String(); got != indexContent {
				t.Fatalf("GET %s body = %q, want index content", tc.target, got)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
				t.Fatalf("GET %s Content-Type = %q, want text/html", tc.target, got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
				t.Fatalf("GET %s Cache-Control = %q, want no-cache", tc.target, got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", tc.target, got)
			}
			if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(indexContent)) {
				t.Fatalf("GET %s Content-Length = %q, want %d", tc.target, got, len(indexContent))
			}
		})
	}
}

func TestServesNestedStaticFileAndAssets(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	nestedContent := readTestFile(t, filepath.Join(dir, "nested", "file.txt"))
	rec := serveRequest(h, http.MethodGet, "/nested/file.txt")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET nested file status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != nestedContent {
		t.Fatalf("nested file body = %q", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("nested file Content-Type = %q, want text/plain", got)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(nestedContent)) {
		t.Fatalf("nested file Content-Length = %q, want %d", got, len(nestedContent))
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("nested file Cache-Control = %q, want no-cache", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("nested file X-Content-Type-Options = %q, want nosniff", got)
	}

	assetContent := readTestFile(t, filepath.Join(dir, "assets", "app.js"))
	rec = serveRequest(h, http.MethodGet, "/assets/app.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /assets/app.js status = %d, want 200", rec.Code)
	}
	if rec.Body.String() != assetContent {
		t.Fatalf("asset body = %q, want %q", rec.Body.String(), assetContent)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("asset Content-Type = %q, want javascript", got)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(assetContent)) {
		t.Fatalf("asset Content-Length = %q, want %d", got, len(assetContent))
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("asset Cache-Control = %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("asset X-Content-Type-Options = %q, want nosniff", got)
	}

	rec = serveRequest(h, http.MethodGet, "/assets/nested/chunk.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET nested asset status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("nested asset Cache-Control = %q", got)
	}
}

func TestMissingAssetsAndExtensionsReturn404(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	for _, target := range []string{
		"/assets/missing.js",
		"/assets/missing",
		"/assets/",
		"/assets",
		"/assets/nested",
		"/missing.js",
		"/missing.css",
		"/sites/v1.2",
		"/nested/missing.js",
	} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404; body=%q", target, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), indexMarker) {
			t.Fatalf("GET %s returned index HTML for a missing asset", target)
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
			t.Fatalf("GET %s Content-Type = %q, want text/plain", target, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", target, got)
		}
	}
}

func TestNeverListsDirectories(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	for _, target := range []string{"/assets/", "/assets", "/assets/nested/"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", target, rec.Code)
		}
		body := rec.Body.String()
		for _, leaked := range []string{"app.js", "app.css", "chunk.js"} {
			if strings.Contains(body, leaked) {
				t.Fatalf("GET %s leaked directory entry %q: %q", target, leaked, body)
			}
		}
	}

	rec := serveRequest(h, http.MethodGet, "/nested")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /nested status = %d, want SPA fallback 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), nestedMarker) {
		t.Fatalf("GET /nested listed or served nested file content")
	}
}

func TestRejectsTraversalNULBackslashAndDotfiles(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	dir := filepath.Join(parent, "web")
	writeTestFile(t, filepath.Join(dir, "index.html"), "<html>"+indexMarker+"</html>")
	writeTestFile(t, filepath.Join(parent, "outside.txt"), "outside-secret\n")
	writeTestFile(t, filepath.Join(dir, "nested", ".hidden"), "hidden-secret\n")
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	targets := []string{
		"/../outside.txt",
		"/sites/../../outside.txt",
		"/%2e%2e/outside.txt",
		"/%2e%2e%2foutside.txt",
		"/..%5coutside.txt",
		"/%5c..%5coutside.txt",
		"/%00",
		"/nested/%00",
		"/.env",
		"/%2eenv",
		"/.git/config",
		"/nested/.hidden",
		"/nested/%2ehidden",
	}
	for _, target := range targets {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404; body=%q", target, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, secret := range []string{"outside-secret", "hidden-secret", indexMarker} {
			if strings.Contains(body, secret) {
				t.Fatalf("GET %s body leaked %q: %q", target, secret, body)
			}
		}
	}

	// Construct requests with raw path characters that URL parsing would
	// otherwise reject before reaching the handler.
	for _, rawPath := range []string{"/nested/\x00file", "/nested\\file", "/../outside.txt", "/.env"} {
		rec := serveRawPath(h, http.MethodGet, rawPath)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("raw path %q status = %d, want 404", rawPath, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "outside-secret") ||
			strings.Contains(rec.Body.String(), indexMarker) {
			t.Fatalf("raw path %q leaked content: %q", rawPath, rec.Body.String())
		}
	}
}

func TestRejectsSymlinkEscape(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	uiDir := filepath.Join(parent, "web")
	writeTestFile(t, filepath.Join(uiDir, "index.html"), "<html>"+indexMarker+"</html>")
	outsideDir := filepath.Join(parent, "outside")
	writeTestFile(t, filepath.Join(outsideDir, "secret.txt"), "outside-secret\n")

	symlinks := []struct {
		link   string
		target string
	}{
		{link: "leak.txt", target: filepath.Join(outsideDir, "secret.txt")},
		{link: "relleak.txt", target: "../outside/secret.txt"},
		{link: "leak", target: filepath.Join(outsideDir, "secret.txt")},
		{link: "leakdir", target: outsideDir},
	}
	for _, s := range symlinks {
		if err := os.Symlink(s.target, filepath.Join(uiDir, s.link)); err != nil {
			if os.IsPermission(err) || strings.Contains(err.Error(), "not supported") {
				t.Skipf("symlinks unsupported on this platform: %v", err)
			}
			t.Fatalf("symlink %s -> %s: %v", s.link, s.target, err)
		}
	}

	h := Wrap(&stubAPI{}, Options{Dir: uiDir})
	for _, target := range []string{"/leak.txt", "/relleak.txt", "/leak", "/leakdir/secret.txt"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "outside-secret") {
			t.Fatalf("GET %s leaked outside file content", target)
		}
	}
}

func TestEscapingIndexSymlinkMakesConsoleUnavailable(t *testing.T) {
	t.Parallel()

	uiDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	writeTestFile(t, outside, "outside-secret\n")
	if err := os.Symlink(outside, filepath.Join(uiDir, "index.html")); err != nil {
		if os.IsPermission(err) || strings.Contains(err.Error(), "not supported") {
			t.Skipf("symlinks unsupported on this platform: %v", err)
		}
		t.Fatalf("symlink index: %v", err)
	}

	if err := Check(uiDir); err == nil {
		t.Fatal("Check accepted an escaping index.html symlink")
	}
	if Available(uiDir) {
		t.Fatal("Available accepted an escaping index.html symlink")
	}

	h := Wrap(&stubAPI{}, Options{Dir: uiDir})
	for _, target := range []string{"/", "/sites/test", "/index.html"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code == http.StatusOK {
			t.Fatalf("GET %s status = 200, want rejection", target)
		}
		if strings.Contains(rec.Body.String(), "outside-secret") {
			t.Fatalf("GET %s leaked escaping index content", target)
		}
	}
}

func TestMethodRestrictions(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	api := &stubAPI{}
	h := Wrap(api, Options{Dir: dir})

	for _, method := range []string{
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions,
	} {
		for _, target := range []string{"/", "/sites/123", "/assets/app.js"} {
			rec := serveRequest(h, method, target)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status = %d, want 405", method, target, rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
				t.Fatalf("%s %s Allow = %q, want GET, HEAD", method, target, got)
			}
			if strings.Contains(rec.Body.String(), indexMarker) {
				t.Fatalf("%s %s returned index HTML", method, target)
			}
		}
	}

	// API paths keep their own method handling.
	rec := serveRequest(h, http.MethodPost, "/api/v1/sites")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/sites status = %d, want API 201", rec.Code)
	}
	call, ok := api.lastCall()
	if !ok || call.method != http.MethodPost || call.path != "/api/v1/sites" {
		t.Fatalf("API call = %+v, ok=%v", call, ok)
	}
	rec = serveRequest(h, http.MethodPost, "/api/v1/readonly")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/readonly status = %d, want API 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "" {
		t.Fatalf("API 405 got UI Allow header %q", got)
	}
}

func TestHeadRequestsHaveNoBody(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	indexContent := readTestFile(t, filepath.Join(dir, "index.html"))
	assetContent := readTestFile(t, filepath.Join(dir, "assets", "app.js"))
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	tests := []struct {
		name           string
		target         string
		wantStatus     int
		wantLength     int
		wantTypePrefix string
		wantCache      string
	}{
		{
			name:           "index",
			target:         "/",
			wantStatus:     http.StatusOK,
			wantLength:     len(indexContent),
			wantTypePrefix: "text/html",
			wantCache:      "no-cache",
		},
		{
			name:           "spa fallback",
			target:         "/sites/test",
			wantStatus:     http.StatusOK,
			wantLength:     len(indexContent),
			wantTypePrefix: "text/html",
			wantCache:      "no-cache",
		},
		{
			name:           "asset",
			target:         "/assets/app.js",
			wantStatus:     http.StatusOK,
			wantLength:     len(assetContent),
			wantTypePrefix: "text/",
			wantCache:      "public, max-age=31536000, immutable",
		},
		{
			name:           "missing asset",
			target:         "/assets/missing.js",
			wantStatus:     http.StatusNotFound,
			wantTypePrefix: "text/plain",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			rec := serveRequest(h, http.MethodHead, tc.target)
			if rec.Code != tc.wantStatus {
				t.Fatalf("HEAD %s status = %d, want %d", tc.target, rec.Code, tc.wantStatus)
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("HEAD %s body = %q, want empty", tc.target, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.wantTypePrefix) {
				t.Fatalf("HEAD %s Content-Type = %q, want prefix %q", tc.target, got, tc.wantTypePrefix)
			}
			if tc.wantLength > 0 {
				if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(tc.wantLength) {
					t.Fatalf("HEAD %s Content-Length = %q, want %d", tc.target, got, tc.wantLength)
				}
			}
			if tc.wantCache != "" {
				if got := rec.Header().Get("Cache-Control"); got != tc.wantCache {
					t.Fatalf("HEAD %s Cache-Control = %q, want %q", tc.target, got, tc.wantCache)
				}
			}
		})
	}
}

func TestAPIDelegationPreservesResponsesAndHeaders(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	api := &stubAPI{}
	h := Wrap(api, Options{Dir: dir})

	tests := []struct {
		name         string
		method       string
		target       string
		wantStatus   int
		wantBody     string
		wantCTPrefix string
	}{
		{
			name:         "healthz",
			method:       http.MethodGet,
			target:       "/healthz",
			wantStatus:   http.StatusOK,
			wantBody:     `{"status":"ok","role":"control"}`,
			wantCTPrefix: "application/json",
		},
		{
			name:         "api root",
			method:       http.MethodGet,
			target:       "/api",
			wantStatus:   http.StatusOK,
			wantBody:     `{"status":"api-ok"}`,
			wantCTPrefix: "application/json",
		},
		{
			name:         "api prefix",
			method:       http.MethodGet,
			target:       "/api/v1/system/status",
			wantStatus:   http.StatusOK,
			wantBody:     `{"status":"api-ok"}`,
			wantCTPrefix: "application/json",
		},
		{
			name:         "api 404 problem",
			method:       http.MethodGet,
			target:       "/api/v1/does-not-exist",
			wantStatus:   http.StatusNotFound,
			wantBody:     `{"title":"not found","status":404}`,
			wantCTPrefix: "application/problem+json",
		},
		{
			name:         "api 405 problem",
			method:       http.MethodPost,
			target:       "/api/v1/readonly",
			wantStatus:   http.StatusMethodNotAllowed,
			wantBody:     `{"title":"method not allowed","status":405}`,
			wantCTPrefix: "application/problem+json",
		},
		{
			name:         "api post",
			method:       http.MethodPost,
			target:       "/api/v1/sites",
			wantStatus:   http.StatusCreated,
			wantBody:     `{"id":"site_created"}`,
			wantCTPrefix: "application/json",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			before := len(api.calls)
			rec := serveRequest(h, tc.method, tc.target)
			if len(api.calls) != before+1 {
				t.Fatalf("API calls = %d, want %d", len(api.calls), before+1)
			}
			call := api.calls[len(api.calls)-1]
			if call.method != tc.method || call.path != tc.target {
				t.Fatalf("API received %+v, want %s %s", call, tc.method, tc.target)
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if rec.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, tc.wantCTPrefix) {
				t.Fatalf("Content-Type = %q, want prefix %q", got, tc.wantCTPrefix)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "" {
				t.Fatalf("API response got UI X-Content-Type-Options = %q", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "" {
				t.Fatalf("API response got UI Cache-Control = %q", got)
			}
		})
	}

	// Non-API paths that merely share a prefix are handled by the SPA.
	for _, target := range []string{"/apifoo", "/healthz/extra"} {
		before := len(api.calls)
		rec := serveRequest(h, http.MethodGet, target)
		if len(api.calls) != before {
			t.Fatalf("GET %s was delegated to API", target)
		}
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), indexMarker) {
			t.Fatalf("GET %s status/body = %d %q, want SPA index", target, rec.Code, rec.Body.String())
		}
	}
}

func TestQueryStringsDoNotAffectResolution(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	h := Wrap(&stubAPI{}, Options{Dir: dir})
	indexContent := readTestFile(t, filepath.Join(dir, "index.html"))
	assetContent := readTestFile(t, filepath.Join(dir, "assets", "app.js"))

	rec := serveRequest(h, http.MethodGet, "/?utm_source=test")
	if rec.Code != http.StatusOK || rec.Body.String() != indexContent {
		t.Fatalf("GET /?query status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodGet, "/sites/123?tab=policy")
	if rec.Code != http.StatusOK || rec.Body.String() != indexContent {
		t.Fatalf("GET /sites/123?query status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodGet, "/assets/app.js?v=123")
	if rec.Code != http.StatusOK || rec.Body.String() != assetContent {
		t.Fatalf("GET /assets/app.js?query status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodGet, "/assets/app.js?file=missing.css")
	if rec.Code != http.StatusOK || rec.Body.String() != assetContent {
		t.Fatalf("GET asset with misleading query status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodGet, "/.env?x=1")
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "dotenv-secret") {
		t.Fatalf("GET /.env?query status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodGet, "/assets/missing.js?v=1")
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), indexMarker) {
		t.Fatalf("GET missing asset?query status/body = %d %q", rec.Code, rec.Body.String())
	}
}

func TestMissingDirectoryBehavior(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if Check(missing) == nil {
		t.Fatal("Check accepted a missing directory")
	}
	if Available(missing) {
		t.Fatal("Available accepted a missing directory")
	}

	api := &stubAPI{}
	h := Wrap(api, Options{Dir: missing})

	for _, target := range []string{"/", "/sites/test", "/assets/app.js"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s status = %d, want 503", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "web console is not installed") {
			t.Fatalf("GET %s body = %q, want installed message", target, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
			t.Fatalf("GET %s Content-Type = %q, want text/plain", target, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s X-Content-Type-Options = %q, want nosniff", target, got)
		}
	}

	rec := serveRequest(h, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("GET /healthz with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "" {
		t.Fatalf("healthz got UI header %q", got)
	}

	rec = serveRequest(h, http.MethodGet, "/api/v1/system/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"api-ok"`) {
		t.Fatalf("GET API with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveRequest(h, http.MethodHead, "/")
	if rec.Code != http.StatusServiceUnavailable || rec.Body.Len() != 0 {
		t.Fatalf("HEAD / with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}
}

func TestEmptyDirectoryBehavior(t *testing.T) {
	t.Parallel()

	empty := t.TempDir()
	if Check(empty) == nil {
		t.Fatal("Check accepted an empty directory")
	}
	if Available(empty) {
		t.Fatal("Available accepted an empty directory")
	}

	api := &stubAPI{}
	h := Wrap(api, Options{Dir: empty})

	for _, target := range []string{"/", "/sites/test", "/events/abc"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s status = %d, want 503", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "web console is not installed") {
			t.Fatalf("GET %s body = %q", target, rec.Body.String())
		}
	}
	for _, target := range []string{"/assets/app.js", "/missing.js"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404", target, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
			t.Fatalf("GET %s Content-Type = %q, want text/plain", target, got)
		}
	}

	rec := serveRequest(h, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz with empty UI status = %d, want 200", rec.Code)
	}

	// Existing regular files are still served even when index.html is absent.
	writeTestFile(t, filepath.Join(empty, "only.txt"), "only-file\n")
	rec = serveRequest(h, http.MethodGet, "/only.txt")
	if rec.Code != http.StatusOK || rec.Body.String() != "only-file\n" {
		t.Fatalf("GET /only.txt status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveRequest(h, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET / without index status = %d, want 503", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "only.txt") {
		t.Fatalf("GET / listed directory content: %q", rec.Body.String())
	}
}

func TestNonDirectoryRootBehavior(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "not-a-directory")
	writeTestFile(t, file, "not a directory\n")
	if Check(file) == nil {
		t.Fatal("Check accepted a regular file as UI root")
	}
	if Available(file) {
		t.Fatal("Available accepted a regular file as UI root")
	}

	h := Wrap(&stubAPI{}, Options{Dir: file})
	for _, target := range []string{"/", "/assets/app.js"} {
		rec := serveRequest(h, http.MethodGet, target)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s status = %d, want 503", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "web console is not installed") {
			t.Fatalf("GET %s body = %q", target, rec.Body.String())
		}
	}
	if rec := serveRequest(h, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz status = %d, want 200", rec.Code)
	}
}

func TestUnreadableRootBehavior(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("running as root: chmod 000 directory remains readable")
	}
	dir := newUIFixture(t)
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("chmod UI root: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o755)
	})

	h := Wrap(&stubAPI{}, Options{Dir: dir})
	rec := serveRequest(h, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET / with unreadable UI status = %d, want 503", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "web console is not installed") {
		t.Fatalf("GET / body = %q", rec.Body.String())
	}
	if rec := serveRequest(h, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz with unreadable UI status = %d, want 200", rec.Code)
	}
}

func TestDisabledUIDirReturnsAPIUnchanged(t *testing.T) {
	t.Parallel()

	api := &stubAPI{}
	wrapped := Wrap(api, Options{Dir: ""})
	if wrapped != api {
		t.Fatal("Wrap with empty Dir did not return the original API handler")
	}
	if got := Wrap(nil, Options{Dir: ""}); got != nil {
		t.Fatal("Wrap(nil, empty Dir) returned a non-nil handler")
	}
	if Available("") {
		t.Fatal("Available accepted an empty directory")
	}
	if Check("") == nil {
		t.Fatal("Check accepted an empty directory")
	}
	resolved, err := ResolveDir("")
	if err != nil || resolved != "" {
		t.Fatalf("ResolveDir(\"\") = %q, %v; want empty, nil", resolved, err)
	}

	for _, target := range []string{"/", "/sites/test", "/assets/app.js"} {
		rec := serveRequest(wrapped, http.MethodGet, target)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `{"status":"api-ok"}`) {
			t.Fatalf("GET %s with disabled UI status/body = %d %q", target, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "" {
			t.Fatalf("GET %s got UI header %q", target, got)
		}
	}
}

func TestResolveDir(t *testing.T) {
	t.Parallel()

	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	resolved, err := ResolveDir("web/../ui/dist")
	if err != nil {
		t.Fatalf("ResolveDir relative: %v", err)
	}
	if want := filepath.Join(cwd, "ui", "dist"); resolved != want {
		t.Fatalf("ResolveDir relative = %q, want %q", resolved, want)
	}
	resolved, err = ResolveDir("/tmp/a/../b")
	if err != nil {
		t.Fatalf("ResolveDir absolute: %v", err)
	}
	if resolved != "/tmp/b" {
		t.Fatalf("ResolveDir absolute = %q, want /tmp/b", resolved)
	}
	if _, err := ResolveDir("bad\x00path"); err == nil {
		t.Fatal("ResolveDir accepted a NUL byte")
	}
}

func TestLoggerReceivesDiagnosticsForUnavailableDirectory(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	missing := filepath.Join(t.TempDir(), "absent")
	h := Wrap(&stubAPI{}, Options{Dir: missing, Logger: logger})

	if rec := serveRequest(h, http.MethodGet, "/"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET / status = %d, want 503", rec.Code)
	}
	if !strings.Contains(logs.String(), "web console directory is unavailable") {
		t.Fatalf("logs = %q, want unavailable diagnostic", logs.String())
	}
}

func TestUIResponseSecurityHeadersAndHTTPSHSTS(t *testing.T) {
	t.Parallel()

	dir := newUIFixture(t)
	h := Wrap(&stubAPI{}, Options{Dir: dir})

	for _, target := range []string{"/", "/assets/app.js", "/assets/missing.js"} {
		rec := serveRequest(h, http.MethodGet, target)
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s X-Content-Type-Options = %q", target, got)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("%s X-Frame-Options = %q", target, got)
		}
		if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
			t.Fatalf("%s Referrer-Policy = %q", target, got)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'"} {
			if !strings.Contains(csp, want) {
				t.Fatalf("%s CSP %q missing %q", target, csp, want)
			}
		}
		if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
			t.Fatalf("%s plain HTTP response set HSTS %q", target, got)
		}
	}

	// Method errors and unavailable UI responses keep the headers too.
	rec := serveRequest(h, http.MethodPost, "/")
	if rec.Code != http.StatusMethodNotAllowed ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("POST / response = %d headers=%v", rec.Code, rec.Header())
	}

	// Direct TLS and an HTTPS-forwarding hint enable HSTS.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("HTTPS UI response missing Strict-Transport-Security")
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("forwarded HTTPS UI response missing Strict-Transport-Security")
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}
