package deployer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/pkg/pack"
)

func TestValidateStatusURLAndHTTPStatusReader(t *testing.T) {
	t.Parallel()

	valid := []string{
		"http://127.0.0.1/__waf/status",
		"http://127.0.0.1:8080/__waf/status",
		"http://127.0.0.2/__waf/status",
		"http://localhost:8080/__waf/status",
		"https://localhost/__waf/status",
		"http://[::1]:8443/__waf/status",
	}
	for _, rawURL := range valid {
		if err := ValidateStatusURL(rawURL); err != nil {
			t.Fatalf("ValidateStatusURL(%q): %v", rawURL, err)
		}
		if _, err := NewHTTPStatusReader(rawURL, nil); err != nil {
			t.Fatalf("NewHTTPStatusReader(%q): %v", rawURL, err)
		}
	}

	invalid := []string{
		"",
		"/__waf/status",
		"127.0.0.1/__waf/status",
		"ftp://127.0.0.1/__waf/status",
		"http://example.com/__waf/status",
		"http://0.0.0.0/__waf/status",
		"http://127.0.0.1:0/__waf/status",
		"http://127.0.0.1:65536/__waf/status",
		"http://127.0.0.1@example.com/__waf/status",
		"http://[::1/__waf/status",
	}
	for _, rawURL := range invalid {
		if err := ValidateStatusURL(rawURL); err == nil {
			t.Fatalf("ValidateStatusURL accepted %q", rawURL)
		}
		if _, err := NewHTTPStatusReader(rawURL, nil); err == nil {
			t.Fatalf("NewHTTPStatusReader accepted %q", rawURL)
		}
	}
}

func TestHTTPStatusReaderReadsOnlyLoopback(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__waf/status" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{
			"schema_version": 1,
			"pack_id": "sha256:`+strings.Repeat("a", 64)+`",
			"pack_format": 2,
			"config_sha256": "sha256:`+strings.Repeat("b", 64)+`",
			"mode": "enforce"
		}`)
	}))
	t.Cleanup(ts.Close)

	reader, err := NewHTTPStatusReader(ts.URL+"/__waf/status", NewStatusHTTPClient())
	if err != nil {
		t.Fatalf("NewHTTPStatusReader: %v", err)
	}
	observed, err := reader.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if observed.PackID != "sha256:"+strings.Repeat("a", 64) ||
		observed.ConfigSHA256 != "sha256:"+strings.Repeat("b", 64) {
		t.Fatalf("observed = %+v", observed)
	}

	t.Run("http error", func(t *testing.T) {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
		}))
		t.Cleanup(bad.Close)
		badReader, err := NewHTTPStatusReader(bad.URL, NewStatusHTTPClient())
		if err != nil {
			t.Fatalf("NewHTTPStatusReader: %v", err)
		}
		if _, err := badReader.Status(context.Background()); err == nil {
			t.Fatal("Status succeeded for HTTP 503")
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{not-json`)
		}))
		t.Cleanup(bad.Close)
		badReader, err := NewHTTPStatusReader(bad.URL, NewStatusHTTPClient())
		if err != nil {
			t.Fatalf("NewHTTPStatusReader: %v", err)
		}
		if _, err := badReader.Status(context.Background()); err == nil {
			t.Fatal("Status succeeded for invalid JSON")
		}
	})

	t.Run("rejects non-loopback redirect", func(t *testing.T) {
		redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://example.com/__waf/status", http.StatusFound)
		}))
		t.Cleanup(redirect.Close)
		redirectReader, err := NewHTTPStatusReader(redirect.URL, NewStatusHTTPClient())
		if err != nil {
			t.Fatalf("NewHTTPStatusReader: %v", err)
		}
		_, err = redirectReader.Status(context.Background())
		if err == nil || !strings.Contains(err.Error(), "not loopback") {
			t.Fatalf("redirect error = %v, want non-loopback rejection", err)
		}
	})
}

func TestPackIdentityMatches(t *testing.T) {
	t.Parallel()

	artifact, err := pack.CompileV2(pack.Policy{Sites: []pack.Site{{
		ID:         "site_drift",
		Mode:       "enforce",
		FailMode:   "open",
		BlockLevel: "high",
	}}})
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	packPath := filepath.Join(t.TempDir(), "active.pack")
	mustWriteFile(t, packPath, artifact.Bytes, 0o600)

	payloadID, ok, err := PackPayloadSHA256(packPath)
	if err != nil || !ok {
		t.Fatalf("PackPayloadSHA256 = %q, %v, %v", payloadID, ok, err)
	}
	if payloadID != artifact.PayloadID() {
		t.Fatalf("payload id = %q, want %q", payloadID, artifact.PayloadID())
	}
	if payloadID == artifact.PackID() {
		t.Fatal("test pack payload hash unexpectedly equals file hash")
	}

	if !PackIdentityMatches(packPath, artifact.PackID(), artifact.PackID()) {
		t.Fatal("exact file hash match was rejected")
	}
	if !PackIdentityMatches(
		filepath.Join(t.TempDir(), "missing.pack"),
		artifact.PackID(),
		artifact.PackID(),
	) {
		t.Fatal("legacy exact hash match required a readable artifact")
	}
	if !PackIdentityMatches(packPath, artifact.PackID(), artifact.PayloadID()) {
		t.Fatal("verified payload identity did not match active pack file")
	}
	if PackIdentityMatches(
		packPath,
		"sha256:"+strings.Repeat("f", 64),
		artifact.PayloadID(),
	) {
		t.Fatal("payload identity matched a mismatched pack-file hash")
	}
	if PackIdentityMatches(
		filepath.Join(t.TempDir(), "missing.pack"),
		artifact.PackID(),
		artifact.PayloadID(),
	) {
		t.Fatal("payload identity trusted an unreadable pack artifact")
	}
	if PackIdentityMatches(packPath, artifact.PackID(), "sha256:"+strings.Repeat("e", 64)) {
		t.Fatal("wrong observed payload identity matched")
	}

	corruptPath := filepath.Join(t.TempDir(), "corrupt.pack")
	mustWriteFile(t, corruptPath, []byte("not a pack"), 0o600)
	if _, ok, err := PackPayloadSHA256(corruptPath); err != nil || ok {
		t.Fatalf("PackPayloadSHA256(corrupt) = ok=%v err=%v, want ok=false nil", ok, err)
	}
	if PackIdentityMatches(corruptPath, artifact.PackID(), artifact.PayloadID()) {
		t.Fatal("payload identity trusted a malformed pack artifact")
	}

	tampered := append([]byte(nil), artifact.Bytes...)
	tampered[len(tampered)-1] ^= 0xff
	tamperedPath := filepath.Join(t.TempDir(), "tampered.pack")
	mustWriteFile(t, tamperedPath, tampered, 0o600)
	if PackIdentityMatches(tamperedPath, artifact.PackID(), artifact.PayloadID()) {
		t.Fatal("payload identity trusted a tampered pack artifact")
	}

	symlinkPath := filepath.Join(t.TempDir(), "symlink.pack")
	if err := os.Symlink(packPath, symlinkPath); err != nil {
		t.Fatalf("symlink pack: %v", err)
	}
	if PackIdentityMatches(symlinkPath, artifact.PackID(), artifact.PayloadID()) {
		t.Fatal("payload identity trusted a symlinked pack artifact")
	}

	missing := filepath.Join(t.TempDir(), "missing.pack")
	if _, ok, err := PackPayloadSHA256(missing); ok || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PackPayloadSHA256(missing) = ok=%v err=%v", ok, err)
	}
}
