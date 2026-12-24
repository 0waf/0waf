package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

func reconcileSyslogConfig(
	parent context.Context,
	st *store.Store,
	baseline config.SyslogConfig,
	controlSocket string,
	admin *syslogfwd.AdminClient,
	logger *slog.Logger,
) {
	if controlSocket == "" || admin == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()

	record, err := st.GetSyslogConfig(ctx)
	desired := baseline
	if err == nil {
		sum := sha256.Sum256([]byte(record.ConfigJSON))
		if !strings.EqualFold(hex.EncodeToString(sum[:]), record.SHA256) {
			logger.Error("persisted syslog override checksum mismatch; forwarding left disabled")
			return
		}
		decoded, decodeErr := syslogfwd.DecodeConfig([]byte(record.ConfigJSON))
		if decodeErr != nil {
			logger.Error(
				"persisted syslog override is invalid; forwarding left disabled",
				"error", syslogfwd.SanitizeText(decodeErr.Error(), 256),
			)
			return
		}
		desired = decoded
	} else if !errors.Is(err, store.ErrNotFound) {
		logger.Error(
			"load persisted syslog override",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
		return
	}
	if _, err := admin.Apply(ctx, desired); err != nil {
		logger.Warn(
			"apply syslog configuration to logd",
			"error", syslogfwd.SanitizeText(err.Error(), 256),
		)
	}
}
