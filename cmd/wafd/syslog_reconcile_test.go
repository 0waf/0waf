package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func TestLoadInitialSyslogConfigUsesPersistedOverride(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	override := config.DefaultSyslogConfig()
	override.Enabled = true
	override.Transport = "tcp"
	override.Address = "127.0.0.1:5514"
	override.Sources.Audit = true
	encoded, digest, err := syslogfwd.EncodeConfig(override)
	if err != nil {
		t.Fatalf("EncodeConfig: %v", err)
	}
	if _, err := st.SaveSyslogConfig(ctx, string(encoded), digest, ""); err != nil {
		t.Fatalf("SaveSyslogConfig: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := config.Default()
	cfg.Control.Database = dbPath
	cfg.Syslog.Enabled = false
	got, initErr := loadInitialSyslogConfig(cfg)
	if initErr != "" {
		t.Fatalf("unexpected init error: %s", initErr)
	}
	if got != override {
		t.Fatalf("effective config = %+v, want override %+v", got, override)
	}
}

func TestLoadInitialSyslogConfigFailsClosedOnInvalidOverrideTLS(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	override := config.DefaultSyslogConfig()
	override.Enabled = true
	override.Transport = "tls"
	override.Address = "127.0.0.1:6514"
	override.TLS.CAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
	encoded, digest, err := syslogfwd.EncodeConfig(override)
	if err != nil {
		t.Fatalf("EncodeConfig: %v", err)
	}
	if _, err := st.SaveSyslogConfig(ctx, string(encoded), digest, ""); err != nil {
		t.Fatalf("SaveSyslogConfig: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := config.Default()
	cfg.Control.Database = dbPath
	baseline := cfg.Syslog
	got, initErr := loadInitialSyslogConfig(cfg)
	if got != baseline || !strings.Contains(initErr, "persisted syslog override is invalid") {
		t.Fatalf("got=%+v initErr=%q, want baseline and error", got, initErr)
	}
}
