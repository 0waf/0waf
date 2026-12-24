package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/syslogfwd"
)

func runLogSend(args []string, stdin io.Reader, stderr io.Writer) error {
	fs := flag.NewFlagSet("log-send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "path to the local log forward socket")
	source := fs.String("source", syslogfwd.SourceEntrypoint, "operational log source")
	level := fs.String("level", syslogfwd.OpsLevelInfo, "log level (debug|info|warn|error)")
	pid := fs.Int("pid", 0, "origin process id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("log-send: unexpected arguments: %v", fs.Args())
	}
	if *socket == "" {
		return errors.New("log-send: --socket is required")
	}
	if *pid < 0 {
		return errors.New("log-send: --pid must not be negative")
	}
	reader := stdin
	if reader == nil {
		reader = strings.NewReader("")
	}
	data, err := io.ReadAll(io.LimitReader(reader, syslogfwd.MaxOpsMessageBytes+1))
	if err != nil {
		return fmt.Errorf("log-send: read message: %w", err)
	}
	if len(data) > syslogfwd.MaxOpsMessageBytes {
		return errors.New("log-send: message is too large")
	}
	message := strings.TrimRight(string(data), "\r\n")
	if message == "" {
		return nil
	}
	payload, err := syslogfwd.EncodeOpsIngest(
		*source,
		*level,
		*pid,
		message,
		nil,
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("log-send: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := syslogfwd.SendIngestOnce(ctx, *socket, payload); err != nil {
		return fmt.Errorf("log-send: %w", err)
	}
	return nil
}
