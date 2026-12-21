// Package webui serves the built web console static assets alongside the
// control-plane HTTP API.
//
// Static file access is confined to a configured root directory with
// os.OpenRoot. Requests for /api, /api/..., and /healthz are delegated to the
// API handler unchanged; every other request is served from the static root
// with SPA fallback to index.html for extensionless client-side routes.
package webui

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/0waf/0waf/internal/securityheaders"
)

const (
	// DefaultDir is the default installation directory of the built web
	// console static assets.
	DefaultDir = "/usr/share/waf/web"

	indexFile          = "index.html"
	assetsDir          = "assets"
	unavailableMessage = "web console is not installed"
)

var errNotRegular = errors.New("not a regular file")

// Options configures the combined API and static web console handler.
type Options struct {
	// Dir is the root directory containing the built web console (index.html
	// and its assets). An empty Dir disables UI serving: Wrap returns the API
	// handler unchanged.
	Dir string
	// Logger receives diagnostics for unexpected filesystem errors while
	// serving the console. A nil Logger discards logs.
	Logger *slog.Logger
}

// Wrap returns a handler that routes /api, /api/..., and /healthz to api
// unchanged and serves the static web console from options.Dir for every
// other path. When options.Dir is empty, api is returned unchanged.
func Wrap(api http.Handler, options Options) http.Handler {
	if options.Dir == "" {
		return api
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &handler{
		api:    api,
		dir:    options.Dir,
		logger: logger,
	}
}

// ResolveDir resolves dir to an absolute cleaned path for startup diagnostics
// and serving. An empty dir means UI serving is disabled and is returned
// unchanged. Paths containing a NUL byte are rejected.
func ResolveDir(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	if strings.IndexByte(dir, 0) >= 0 {
		return "", errors.New("path contains a NUL byte")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return abs, nil
}

// Check reports whether dir can currently serve the web console. It returns
// nil when dir is a readable directory containing a regular index.html.
func Check(dir string) error {
	if dir == "" {
		return errors.New("web console directory is not configured")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open web console directory: %w", err)
	}
	defer root.Close()
	info, err := root.Stat(indexFile)
	if err != nil {
		return fmt.Errorf("stat web console index: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("web console index is not a regular file")
	}
	f, err := root.Open(indexFile)
	if err != nil {
		return fmt.Errorf("open web console index: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close web console index: %w", err)
	}
	return nil
}

// Available reports whether dir can currently serve the web console.
func Available(dir string) bool {
	return Check(dir) == nil
}

type handler struct {
	api    http.Handler
	dir    string
	logger *slog.Logger
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isAPIPath(r.URL.Path) {
		if h.api == nil {
			http.NotFound(w, r)
			return
		}
		h.api.ServeHTTP(w, r)
		return
	}
	h.serveUI(w, r)
}

func isAPIPath(p string) bool {
	return p == "/api" || strings.HasPrefix(p, "/api/") || p == "/healthz"
}

func (h *handler) serveUI(w http.ResponseWriter, r *http.Request) {
	securityheaders.Apply(w.Header(), requestIsHTTPS(r))
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writePlain(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	cleanPath, ok := cleanURLPath(r.URL.Path)
	if !ok {
		writePlain(w, r, http.StatusNotFound, "not found")
		return
	}

	root, err := os.OpenRoot(h.dir)
	if err != nil {
		h.logger.Debug("web console directory is unavailable",
			"ui_dir", h.dir, "error", err)
		writePlain(w, r, http.StatusServiceUnavailable, unavailableMessage)
		return
	}
	defer root.Close()

	rel := strings.TrimPrefix(cleanPath, "/")
	if rel != "" {
		f, err := openRegular(root, rel)
		switch {
		case err == nil:
			defer f.Close()
			h.serveFile(w, r, cleanPath, f)
			return
		case errors.Is(err, fs.ErrNotExist),
			errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, errNotRegular):
			// Apply the missing-path SPA fallback and 404 rules below.
		default:
			// Escaping symlinks, permission errors, and other invalid paths
			// never fall back to index.html and never expose file contents.
			h.logger.Debug("rejected web console path",
				"ui_dir", h.dir, "path", cleanPath, "error", err)
			writePlain(w, r, http.StatusNotFound, "not found")
			return
		}
	}

	if isAssetPath(cleanPath) || hasExtension(cleanPath) {
		writePlain(w, r, http.StatusNotFound, "not found")
		return
	}

	index, err := openRegular(root, indexFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotRegular) {
			h.logger.Debug("web console index is unavailable",
				"ui_dir", h.dir, "error", err)
		}
		writePlain(w, r, http.StatusServiceUnavailable, unavailableMessage)
		return
	}
	defer index.Close()
	h.serveFile(w, r, "/"+indexFile, index)
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// The production control wrapper validates trusted proxies and also sets
	// HSTS. For direct handler tests, honor an explicit HTTPS forwarding hint.
	for _, value := range r.Header.Values("X-Forwarded-Proto") {
		parts := strings.Split(value, ",")
		last := strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
		if last == "https" {
			return true
		}
	}
	return false
}

// openRegular opens rel only when it resolves to a regular file within root.
func openRegular(root *os.Root, rel string) (*os.File, error) {
	info, err := root.Stat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	openedInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, errNotRegular
	}
	return f, nil
}

func (h *handler) serveFile(w http.ResponseWriter, r *http.Request, cleanPath string, f *os.File) {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writePlain(w, r, http.StatusNotFound, "not found")
		return
	}
	if isAssetPath(cleanPath) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if contentType := mime.TypeByExtension(path.Ext(cleanPath)); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	http.ServeContent(w, r, path.Base(cleanPath), info.ModTime(), f)
}

func writePlain(w http.ResponseWriter, r *http.Request, status int, message string) {
	body := message + "\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

func isAssetPath(cleanPath string) bool {
	return cleanPath == "/"+assetsDir || strings.HasPrefix(cleanPath, "/"+assetsDir+"/")
}

func hasExtension(cleanPath string) bool {
	return path.Ext(cleanPath) != ""
}

// cleanURLPath rejects traversal, backslash escapes, NUL bytes, and hidden
// dotfile segments before any filesystem access occurs.
func cleanURLPath(raw string) (string, bool) {
	if raw == "" {
		raw = "/"
	}
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	if strings.IndexByte(raw, 0) >= 0 || strings.IndexByte(raw, '\\') >= 0 {
		return "", false
	}
	segments := strings.Split(raw, "/")
	cleaned := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment == "" {
			continue
		}
		// Reject ".", "..", and hidden dotfiles such as .env or .git.
		if strings.HasPrefix(segment, ".") {
			return "", false
		}
		cleaned = append(cleaned, segment)
	}
	if len(cleaned) == 0 {
		return "/", true
	}
	return "/" + strings.Join(cleaned, "/"), true
}
