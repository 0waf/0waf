package main

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func TestLoadInitialEventRetentionConfigUsesPersistedOverride(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.SaveEventRetentionConfig(ctx, 7, 14, ""); err != nil {
		t.Fatalf("SaveEventRetentionConfig: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := config.Default()
	cfg.Control.Database = dbPath
	got, initErr := loadInitialEventRetentionConfig(cfg)
	if initErr != "" {
		t.Fatalf("unexpected init error: %s", initErr)
	}
	if got.RetentionDays != 7 || got.ArchiveRetentionDays != 14 {
		t.Fatalf("effective retention = %+v, want 7/14", got)
	}
}

func TestLoadInitialEventRetentionConfigRejectsOutOfRangeOverride(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.SaveEventRetentionConfig(ctx, 4000, 14, ""); err != nil {
		t.Fatalf("SaveEventRetentionConfig: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	cfg := config.Default()
	cfg.Control.Database = dbPath
	baseline := baselineEventRetention(cfg)
	got, initErr := loadInitialEventRetentionConfig(cfg)
	if got != baseline ||
		!strings.Contains(initErr, "persisted event retention override is invalid") {
		t.Fatalf("got=%+v initErr=%q, want baseline and error", got, initErr)
	}
}

func TestReconcileEventRetentionConfigAppliesPersistedOverride(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dbPath := filepath.Join(base, "control.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.SaveEventRetentionConfig(ctx, 5, 6, ""); err != nil {
		t.Fatalf("SaveEventRetentionConfig: %v", err)
	}

	controlSocket := filepath.Join(base, "control.sock")
	srv, err := logd.Listen(logd.Options{
		SocketPath:           filepath.Join(base, "events.sock"),
		ControlSocket:        controlSocket,
		EventDBPath:          filepath.Join(base, "events.db"),
		ArchiveDir:           filepath.Join(base, "archive"),
		QueueCapacity:        8,
		RetentionDays:        30,
		ArchiveRetentionDays: 180,
	})
	if err != nil {
		t.Fatalf("logd.Listen: %v", err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(serveCtx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	admin := syslogfwd.NewAdminClient(controlSocket)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := admin.RetentionStatus(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("logd control socket did not become ready")
		}
		time.Sleep(10 * time.Millisecond)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	reconcileEventRetentionConfig(
		ctx,
		st,
		config.EventRetentionConfig{RetentionDays: 30, ArchiveRetentionDays: 180},
		controlSocket,
		admin,
		logger,
	)
	got, err := admin.RetentionStatus(ctx)
	if err != nil {
		t.Fatalf("RetentionStatus: %v", err)
	}
	if got.RetentionDays != 5 || got.ArchiveRetentionDays != 6 {
		t.Fatalf("reconciled retention = %+v, want 5/6", got)
	}
}
