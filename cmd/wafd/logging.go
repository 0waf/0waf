package main

import (
	"io"
	"log/slog"

	"github.com/0waf/0waf/internal/syslogfwd"
)

func newDaemonLogger(
	w io.Writer,
	source string,
	local *syslogfwd.LocalClient,
) *slog.Logger {
	base := newLogger(w)
	if local == nil {
		return base
	}
	return slog.New(syslogfwd.NewTeeHandler(
		base.Handler(),
		source,
		func(rec syslogfwd.OpsRecord) {
			local.SendOps(rec)
		},
	))
}
