package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/api"
	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/webui"
)

func TestBuildAuthOptionsEnvironmentBootstrap(t *testing.T) {
	t.Setenv(config.AdminPasswordEnv, "")

	disabled, err := buildAuthOptions(config.AuthConfig{Enabled: false})
	if err != nil {
		t.Fatalf("disabled buildAuthOptions: %v", err)
	}
	if disabled.Enabled {
		t.Fatal("disabled auth config produced enabled options")
	}

	enabled := config.AuthConfig{
		Enabled:           true,
		AdminUsername:     "admin",
		SessionTTLSeconds: 600,
		CookieSecure:      true,
		MaxFailedAttempts: 3,
		LockoutSeconds:    60,
	}
	if _, err := buildAuthOptions(enabled); err == nil {
		t.Fatal("buildAuthOptions accepted auth enabled without hash or env bootstrap")
	}

	t.Setenv(config.AdminPasswordEnv, "bootstrap-startup-password")
	options, err := buildAuthOptions(enabled)
	if err != nil {
		t.Fatalf("buildAuthOptions with env bootstrap: %v", err)
	}
	if !options.Enabled || options.AdminUsername != "admin" ||
		options.PasswordHash == "" || options.PasswordHash == "bootstrap-startup-password" ||
		options.MaxFailedAttempts != 3 {
		t.Fatalf("bootstrap options = %+v", options)
	}
	if err := auth.ValidatePasswordHash(options.PasswordHash); err != nil {
		t.Fatalf("bootstrap hash is not valid Argon2id PHC: %v", err)
	}
	ok, err := auth.VerifyPassword(options.PasswordHash, "bootstrap-startup-password")
	if err != nil || !ok {
		t.Fatalf("bootstrap hash verify = %v, %v", ok, err)
	}
	ok, err = auth.VerifyPassword(options.PasswordHash, "wrong-password")
	if err != nil || ok {
		t.Fatalf("bootstrap hash accepted wrong password: %v, %v", ok, err)
	}

	configuredHash, err := auth.HashPassword("configured-password", auth.Params{
		Memory:     1024,
		Time:       1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	})
	if err != nil {
		t.Fatalf("HashPassword configured: %v", err)
	}
	configured := enabled
	configured.PasswordHash = configuredHash
	options, err = buildAuthOptions(configured)
	if err != nil {
		t.Fatalf("buildAuthOptions configured: %v", err)
	}
	if options.PasswordHash != configuredHash {
		t.Fatalf("configured hash was not preserved")
	}

	invalid := enabled
	invalid.PasswordHash = "not-a-valid-hash"
	if _, err := buildAuthOptions(invalid); err == nil {
		t.Fatal("buildAuthOptions accepted an invalid configured hash")
	}
}

func TestUsageTextReflectsCurrentSubcommands(t *testing.T) {
	t.Parallel()

	for _, want := range []string{
		"wafd control --config <path> [--ui-dir <path>]",
		"wafd deployer",
		"wafd logd",
		"wafd log-send",
		"wafd validate",
		"wafd pack --policy <json> --out <pack> [--rules <json>]",
		"waf-eval",
	} {
		if !strings.Contains(usageText, want) {
			t.Fatalf("usageText missing %q", want)
		}
	}
	for _, stale := range []string{
		"Phase 2A",
		"placeholder",
		"omitted in Phase 0",
		"--pinned-rules",
	} {
		if strings.Contains(usageText, stale) {
			t.Fatalf("usageText still contains stale text %q", stale)
		}
	}
}

func TestBuildCertificateOptions(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Deployer.ArtifactsRoot = "/var/lib/waf/artifacts"
	options, err := buildCertificateOptions(cfg)
	if err != nil {
		t.Fatalf("buildCertificateOptions without key: %v", err)
	}
	if options.MasterKey != nil {
		t.Fatal("unconfigured master key produced a key")
	}
	if options.MaterializeDir != "/var/lib/waf/artifacts/certs" {
		t.Fatalf("default materialize dir = %q", options.MaterializeDir)
	}

	cfg.Control.Certificates.MaterializeDir = "/srv/waf/materialized-certs"
	options, err = buildCertificateOptions(cfg)
	if err != nil {
		t.Fatalf("buildCertificateOptions explicit dir: %v", err)
	}
	if options.MaterializeDir != "/srv/waf/materialized-certs" {
		t.Fatalf("explicit materialize dir = %q", options.MaterializeDir)
	}

	rawKey := bytes.Repeat([]byte{0x42}, 32)
	keyPath := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(rawKey)+"\n"), 0o600); err != nil {
		t.Fatalf("write master key: %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod master key: %v", err)
	}
	cfg.Control.Certificates.MasterKeyFile = keyPath
	options, err = buildCertificateOptions(cfg)
	if err != nil {
		t.Fatalf("buildCertificateOptions with key: %v", err)
	}
	if options.MasterKey == nil {
		t.Fatal("configured master key was not loaded")
	}
	sum := sha256.Sum256(rawKey)
	if options.MasterKey.Fingerprint() != hex.EncodeToString(sum[:]) {
		t.Fatalf("master key fingerprint = %q", options.MasterKey.Fingerprint())
	}
	if options.MaterializeDir != "/srv/waf/materialized-certs" {
		t.Fatalf("materialize dir with key = %q", options.MaterializeDir)
	}

	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatalf("chmod loose key: %v", err)
	}
	if _, err := buildCertificateOptions(cfg); err == nil ||
		!strings.Contains(err.Error(), "0400 or 0600") {
		t.Fatalf("loose key error = %v, want permission error", err)
	}

	cfg.Control.Certificates.MasterKeyFile = filepath.Join(t.TempDir(), "missing.key")
	if _, err := buildCertificateOptions(cfg); err == nil {
		t.Fatal("missing master key file was accepted")
	}
}

type controlStubCall struct {
	method string
	path   string
}

type controlStubAPI struct {
	calls []controlStubCall
}

func (s *controlStubAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.calls = append(s.calls, controlStubCall{method: r.Method, path: r.URL.Path})
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","role":"control"}`))
	case "/api/v1/system/status":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","role":"control"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"title":"not found","status":404}`))
	}
}

func TestParseControlFlags(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	flags, err := parseControlFlags([]string{"--config", "/etc/waf/waf.yaml"}, &stderr)
	if err != nil {
		t.Fatalf("parseControlFlags defaults: %v", err)
	}
	if flags.configPath != "/etc/waf/waf.yaml" {
		t.Fatalf("config path = %q", flags.configPath)
	}
	if webui.DefaultDir != "/usr/share/waf/web" {
		t.Fatalf("webui.DefaultDir = %q, want /usr/share/waf/web", webui.DefaultDir)
	}
	if flags.uiDir != "/usr/share/waf/web" {
		t.Fatalf("default ui dir = %q, want /usr/share/waf/web", flags.uiDir)
	}

	flags, err = parseControlFlags(
		[]string{"--config", "/etc/waf/waf.yaml", "--ui-dir", "/srv/waf/web"},
		&stderr,
	)
	if err != nil {
		t.Fatalf("parseControlFlags explicit ui dir: %v", err)
	}
	if flags.uiDir != "/srv/waf/web" {
		t.Fatalf("explicit ui dir = %q, want /srv/waf/web", flags.uiDir)
	}

	for _, emptyArg := range [][]string{
		{"--config", "/etc/waf/waf.yaml", "--ui-dir", ""},
		{"--config", "/etc/waf/waf.yaml", "--ui-dir="},
	} {
		flags, err = parseControlFlags(emptyArg, &stderr)
		if err != nil {
			t.Fatalf("parseControlFlags %v: %v", emptyArg, err)
		}
		if flags.uiDir != "" {
			t.Fatalf("empty ui dir flag = %q, want empty", flags.uiDir)
		}
	}

	flags, err = parseControlFlags(
		[]string{"--config", "/etc/waf/waf.yaml", "--ui-dir", "web/dist"},
		&stderr,
	)
	if err != nil {
		t.Fatalf("parseControlFlags relative ui dir: %v", err)
	}
	if !filepath.IsAbs(flags.uiDir) ||
		!strings.HasSuffix(flags.uiDir, filepath.Join("web", "dist")) {
		t.Fatalf("relative ui dir = %q, want absolute .../web/dist", flags.uiDir)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing config", args: []string{}, want: "--config is required"},
		{name: "missing config value", args: []string{"--config"}, want: "flag needs an argument"},
		{
			name: "unexpected argument",
			args: []string{"--config", "/etc/waf/waf.yaml", "extra"},
			want: "unexpected arguments",
		},
		{
			name: "missing ui dir value",
			args: []string{"--config", "/etc/waf/waf.yaml", "--ui-dir"},
			want: "flag needs an argument",
		},
		{
			name: "nul in ui dir",
			args: []string{"--config", "/etc/waf/waf.yaml", "--ui-dir", "/tmp/a\x00b"},
			want: "--ui-dir",
		},
		{
			name: "unknown flag",
			args: []string{"--config", "/etc/waf/waf.yaml", "--bogus"},
			want: "flag provided but not defined",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			_, err := parseControlFlags(tc.args, &buf)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseControlFlags(%v) error = %v, want %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestBuildControlHandlerPresentAbsentAndDisabled(t *testing.T) {
	t.Parallel()

	uiDir := t.TempDir()
	writeControlTestFile(t, filepath.Join(uiDir, "index.html"), "<!doctype html><div>control-index</div>\n")
	writeControlTestFile(t, filepath.Join(uiDir, "assets", "app.js"), "console.log('control-asset');\n")

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	apiStub := &controlStubAPI{}
	handler, available := buildControlHandler(apiStub, uiDir, logger)
	if !available {
		t.Fatal("buildControlHandler reported present UI directory unavailable")
	}
	if strings.Contains(logs.String(), "not available") {
		t.Fatalf("unexpected startup warning for available UI: %s", logs.String())
	}

	rec := serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "control-index") {
		t.Fatalf("GET / status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("GET / Cache-Control = %q, want no-cache", got)
	}

	rec = serveControlHandler(handler, http.MethodGet, "/sites/test")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "control-index") {
		t.Fatalf("GET /sites/test status/body = %d %q", rec.Code, rec.Body.String())
	}

	rec = serveControlHandler(handler, http.MethodGet, "/assets/app.js")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "control-asset") {
		t.Fatalf("GET /assets/app.js status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("GET /assets/app.js Cache-Control = %q", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("GET /assets/app.js Content-Type = %q", got)
	}

	rec = serveControlHandler(handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"control"`) {
		t.Fatalf("GET /healthz status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "" {
		t.Fatalf("GET /healthz got UI header %q", got)
	}
	if len(apiStub.calls) == 0 || apiStub.calls[len(apiStub.calls)-1].path != "/healthz" {
		t.Fatalf("API stub calls = %+v, want /healthz", apiStub.calls)
	}

	rec = serveControlHandler(handler, http.MethodGet, "/api/v1/missing")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"status":404`) {
		t.Fatalf("GET /api/v1/missing status/body = %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "control-index") {
		t.Fatal("API 404 was replaced by the SPA index")
	}

	missingDir := filepath.Join(t.TempDir(), "missing")
	logs.Reset()
	handler, available = buildControlHandler(&controlStubAPI{}, missingDir, logger)
	if available {
		t.Fatal("buildControlHandler reported missing UI directory available")
	}
	if !strings.Contains(logs.String(), "web console UI is not available") ||
		!strings.Contains(logs.String(), "ui_available") {
		t.Fatalf("missing UI warning log = %s", logs.String())
	}

	rec = serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "web console is not installed") {
		t.Fatalf("GET / with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"control"`) {
		t.Fatalf("GET /healthz with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/api/v1/system/status")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"control"`) {
		t.Fatalf("GET API with missing UI status/body = %d %q", rec.Code, rec.Body.String())
	}

	disabledAPI := &controlStubAPI{}
	handler, available = buildControlHandler(disabledAPI, "", logger)
	if available {
		t.Fatal("buildControlHandler reported disabled UI available")
	}
	if handler != disabledAPI {
		t.Fatal("empty uiDir did not leave the API handler unchanged")
	}
	rec = serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"status":404`) {
		t.Fatalf("GET / with disabled UI status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "" {
		t.Fatalf("disabled UI got unexpected UI header %q", got)
	}
}

func TestControlHandlerWithRealAPIAndUIStates(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	apiHandler := api.NewWithOptions(st, logger, api.Options{})

	uiDir := t.TempDir()
	writeControlTestFile(t, filepath.Join(uiDir, "index.html"), "<!doctype html><div>console-ui-marker</div>\n")
	writeControlTestFile(t, filepath.Join(uiDir, "assets", "index-abc123.js"), "console.log('bundle');\n")

	handler, available := buildControlHandler(apiHandler, uiDir, logger)
	if !available {
		t.Fatal("present UI directory reported unavailable")
	}

	rec := serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console-ui-marker") {
		t.Fatalf("GET / status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/sites/test")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "console-ui-marker") {
		t.Fatalf("GET /sites/test status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/assets/index-abc123.js")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "bundle") {
		t.Fatalf("GET asset status/body = %d %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("asset Cache-Control = %q", got)
	}

	rec = serveControlHandler(handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"role":"control"`) {
		t.Fatalf("GET /healthz status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/api/v1/system/status")
	if rec.Code != http.StatusOK ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") ||
		!strings.Contains(rec.Body.String(), `"role":"control"`) {
		t.Fatalf("GET /api/v1/system/status status/type/body = %d %q %q",
			rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/api/v1/does-not-exist")
	if rec.Code != http.StatusNotFound ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") ||
		strings.Contains(rec.Body.String(), "console-ui-marker") {
		t.Fatalf("GET API 404 status/type/body = %d %q %q",
			rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodPost, "/api/v1/system/status")
	if rec.Code != http.StatusMethodNotAllowed ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("POST API 405 status/type/body = %d %q %q",
			rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	handler, available = buildControlHandler(apiHandler, filepath.Join(t.TempDir(), "absent"), logger)
	if available {
		t.Fatal("absent UI directory reported available")
	}
	rec = serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "web console is not installed") {
		t.Fatalf("GET / with absent UI status/body = %d %q", rec.Code, rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz with absent UI status = %d, want 200", rec.Code)
	}
	rec = serveControlHandler(handler, http.MethodGet, "/api/v1/system/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET API with absent UI status = %d, want 200", rec.Code)
	}

	handler, available = buildControlHandler(apiHandler, "", logger)
	if available {
		t.Fatal("disabled UI reported available")
	}
	rec = serveControlHandler(handler, http.MethodGet, "/")
	if rec.Code != http.StatusNotFound ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("GET / with disabled UI status/type/body = %d %q %q",
			rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	rec = serveControlHandler(handler, http.MethodGet, "/healthz")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz with disabled UI status = %d, want 200", rec.Code)
	}
}

func serveControlHandler(h http.Handler, method, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWrapControlHandlerEnforcesSecureExternalExposure(t *testing.T) {
	t.Parallel()

	inner := &controlStubAPI{}
	handler, err := wrapControlHandler(inner, []string{"10.0.0.0/8"}, true)
	if err != nil {
		t.Fatalf("wrapControlHandler: %v", err)
	}

	request := func(remote, proto string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = remote
		if proto != "" {
			req.Header.Set("X-Forwarded-Proto", proto)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := request("203.0.113.10:4321", "")
	if rec.Code != http.StatusUpgradeRequired ||
		rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("plain remote request = status %d headers %v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	rec = request("203.0.113.10:4321", "https")
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("untrusted spoofed X-Forwarded-Proto status = %d, want 426", rec.Code)
	}
	rec = request("10.0.0.5:4321", "http")
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("trusted proxy HTTP status = %d, want 426", rec.Code)
	}
	rec = request("10.0.0.5:4321", "https")
	if rec.Code != http.StatusOK || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("trusted proxy HTTPS response = %d headers %v", rec.Code, rec.Header())
	}
	rec = request("127.0.0.1:4321", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback local recovery status = %d, want 200", rec.Code)
	}
}

func TestControlRequiresSecureTransport(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		listen        string
		allowInsecure bool
		want          bool
	}{
		{name: "loopback default", listen: "127.0.0.1:8443", want: false},
		{name: "non-loopback default", listen: "0.0.0.0:8443", want: true},
		{name: "non-loopback allow insecure", listen: "0.0.0.0:8443", allowInsecure: true, want: false},
		{name: "loopback allow insecure", listen: "127.0.0.1:8443", allowInsecure: true, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.ControlConfig{Listen: tc.listen, AllowInsecure: tc.allowInsecure}
			if got := cfg.RequiresSecureTransport(); got != tc.want {
				t.Fatalf("RequiresSecureTransport() = %v, want %v", got, tc.want)
			}
		})
	}
}

func writeControlTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
