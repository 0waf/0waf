package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func runLogd(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("logd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: wafd logd --config <path>

Receive bounded schema version 1 WAF events on the configured Unix datagram
socket. Valid events are redacted, queued, persisted to the event SQLite
database, and appended to per-site/date JSONL.zstd archives. Malformed,
oversized, or queue-dropped events only affect observation counters.

The NGINX event emitter and the admin event query API are separate, not part
of this command.

Flags:
`)
		fs.PrintDefaults()
	}
	configPath := fs.String("config", "", "path to the shared YAML/JSON config (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("logd: unexpected arguments: %v", fs.Args())
	}
	if *configPath == "" {
		return errors.New("logd: --config is required")
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("logd: %w", err)
	}

	effectiveSyslog, syslogInitErr := loadInitialSyslogConfig(cfg)
	baseLogger := newLogger(stderr)
	var serverRef atomic.Pointer[logd.Server]
	logger := slog.New(syslogfwd.NewTeeHandler(
		baseLogger.Handler(),
		syslogfwd.SourceLogd,
		func(rec syslogfwd.OpsRecord) {
			if srv := serverRef.Load(); srv != nil {
				srv.EnqueueLocalLog(rec)
			}
		},
	))
	initialRetention, retentionErr := loadInitialEventRetentionConfig(cfg)
	if retentionErr != "" {
		logger.Warn(
			"persisted event retention override ignored",
			"error", retentionErr,
		)
	}
	srv, err := logd.Listen(logd.Options{
		SocketPath:            cfg.Logd.Socket,
		ForwardSocket:         cfg.Logd.ForwardSocket,
		ControlSocket:         cfg.Logd.ControlSocket,
		Logger:                logger,
		ForwardLogger:         baseLogger,
		Syslog:                effectiveSyslog,
		SyslogInitError:       syslogInitErr,
		EventDBPath:           cfg.Logd.EventDatabase,
		ArchiveDir:            cfg.Logd.ArchiveDir,
		QueueCapacity:         cfg.Logd.QueueCapacity,
		RequestSamples:        cfg.Logd.RequestSamples,
		MaxRequestSampleBytes: cfg.Logd.MaxRequestSampleBytes,
		RetentionDays:         initialRetention.RetentionDays,
		ArchiveRetentionDays:  initialRetention.ArchiveRetentionDays,
		DiskWatermarkPercent:  cfg.Logd.DiskWatermarkPercent,
		MaxDatabaseBytes:      cfg.Logd.MaxDatabaseBytes,
		MaxEventRows:          cfg.Logd.MaxEventRows,
	})
	if err != nil {
		return fmt.Errorf("logd: %w", err)
	}
	serverRef.Store(srv)
	defer func() {
		if err := srv.Close(); err != nil {
			logger.Error("close logd event sink", "error", err)
		}
	}()

	ctx, stop := commandContext()
	defer stop()
	logger.Info("logd event sink listening",
		"socket", srv.SocketPath(),
		"event_database", cfg.Logd.EventDatabase,
		"archive_dir", cfg.Logd.ArchiveDir,
		"queue_capacity", cfg.Logd.QueueCapacity,
		"request_samples", cfg.Logd.RequestSamples,
		"max_request_sample_bytes", cfg.Logd.MaxRequestSampleBytes,
		"retention_days", initialRetention.RetentionDays,
		"archive_retention_days", initialRetention.ArchiveRetentionDays,
		"disk_watermark_percent", cfg.Logd.DiskWatermarkPercent,
		"max_database_bytes", cfg.Logd.MaxDatabaseBytes,
		"max_event_rows", cfg.Logd.MaxEventRows,
		"event_schema_version", logd.SchemaVersion,
	)
	if err := srv.Serve(ctx); err != nil {
		return fmt.Errorf("logd: %w", err)
	}
	logger.Info("logd event sink stopped", "stats", srv.Stats())
	return nil
}

func loadInitialSyslogConfig(cfg config.Config) (config.SyslogConfig, string) {
	baseline := cfg.Syslog
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	snapshot, found, err := store.ReadSyslogConfigSnapshot(
		ctx,
		cfg.Control.Database,
	)
	if err != nil {
		return baseline, "read persisted syslog override: " + err.Error()
	}
	if !found {
		return baseline, ""
	}
	sum := sha256.Sum256([]byte(snapshot.ConfigJSON))
	actual := hex.EncodeToString(sum[:])
	if !strings.EqualFold(actual, snapshot.SHA256) {
		return baseline, "persisted syslog override checksum mismatch"
	}
	decoded, err := syslogfwd.DecodeConfig([]byte(snapshot.ConfigJSON))
	if err != nil {
		return baseline, "persisted syslog override is invalid: " + err.Error()
	}
	if err := syslogfwd.ValidateRuntimeConfig(decoded); err != nil {
		return baseline, "persisted syslog override is invalid: " + err.Error()
	}
	return decoded, ""
}
