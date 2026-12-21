package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/logd"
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

	logger := newLogger(stderr)
	srv, err := logd.Listen(logd.Options{
		SocketPath:            cfg.Logd.Socket,
		Logger:                logger,
		EventDBPath:           cfg.Logd.EventDatabase,
		ArchiveDir:            cfg.Logd.ArchiveDir,
		QueueCapacity:         cfg.Logd.QueueCapacity,
		RequestSamples:        cfg.Logd.RequestSamples,
		MaxRequestSampleBytes: cfg.Logd.MaxRequestSampleBytes,
		RetentionDays:         cfg.Logd.RetentionDays,
		ArchiveRetentionDays:  cfg.Logd.ArchiveRetentionDays,
		DiskWatermarkPercent:  cfg.Logd.DiskWatermarkPercent,
		MaxDatabaseBytes:      cfg.Logd.MaxDatabaseBytes,
		MaxEventRows:          cfg.Logd.MaxEventRows,
	})
	if err != nil {
		return fmt.Errorf("logd: %w", err)
	}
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
		"retention_days", cfg.Logd.RetentionDays,
		"archive_retention_days", cfg.Logd.ArchiveRetentionDays,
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
