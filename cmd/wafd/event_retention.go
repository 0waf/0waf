package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func baselineEventRetention(cfg config.Config) config.EventRetentionConfig {
	return config.EventRetentionConfig{
		RetentionDays:        cfg.Logd.RetentionDays,
		ArchiveRetentionDays: cfg.Logd.ArchiveRetentionDays,
	}
}

func loadInitialEventRetentionConfig(
	cfg config.Config,
) (config.EventRetentionConfig, string) {
	baseline := baselineEventRetention(cfg)
	if cfg.Control.Database == "" {
		return baseline, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	record, found, err := store.ReadEventRetentionConfigSnapshot(
		ctx,
		cfg.Control.Database,
	)
	if err != nil {
		return baseline, "read persisted event retention override: " + err.Error()
	}
	if !found {
		return baseline, ""
	}
	override := config.EventRetentionConfig{
		RetentionDays:        record.RetentionDays,
		ArchiveRetentionDays: record.ArchiveRetentionDays,
	}
	if err := override.Validate(); err != nil {
		return baseline, "persisted event retention override is invalid: " + err.Error()
	}
	return override, ""
}

func reconcileEventRetentionConfig(
	parent context.Context,
	st *store.Store,
	baseline config.EventRetentionConfig,
	controlSocket string,
	admin *syslogfwd.AdminClient,
	logger *slog.Logger,
) {
	if controlSocket == "" || st == nil || admin == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()

	record, err := st.GetEventRetentionConfig(ctx)
	desired := baseline
	if err == nil {
		candidate := config.EventRetentionConfig{
			RetentionDays:        record.RetentionDays,
			ArchiveRetentionDays: record.ArchiveRetentionDays,
		}
		if validateErr := candidate.Validate(); validateErr != nil {
			logger.Error(
				"persisted event retention override is invalid; retention left unchanged",
				"error", validateErr,
			)
			return
		}
		desired = candidate
	} else if !errors.Is(err, store.ErrNotFound) {
		logger.Error(
			"load persisted event retention override",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
		return
	}
	if _, err := admin.ApplyRetention(ctx, desired); err != nil {
		logger.Warn(
			"apply event retention configuration to logd",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
	}
}
