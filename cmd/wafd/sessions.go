package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
)

const (
	pruneSessionsCommand  = "prune-sessions"
	revokeSessionsCommand = "revoke-sessions"
)

type sessionMaintenanceSummary struct {
	Command  string `json:"command"`
	DryRun   bool   `json:"dry_run"`
	Affected int64  `json:"affected"`
}

const pruneSessionsUsage = `Usage: wafd prune-sessions --config <path> [--include-revoked] [--dry-run]

Offline operator command that removes expired rows from the admin_sessions
table in the control database. A session is expired when expires_at <= now.
With --include-revoked, already-revoked sessions are deleted as well.

The command loads strict config, opens control.database through the store
package, and prints one deterministic non-secret JSON summary to stdout.
--dry-run reports the count that would be affected without modifying rows.

Flags:
`

const revokeSessionsUsage = `Usage: wafd revoke-sessions --config <path> [--dry-run]

Offline operator command that marks every non-revoked admin session revoked
at one consistent UTC timestamp in the control database. Only the
admin_sessions table is modified. Already-revoked sessions are left
unchanged, so repeated invocations are idempotent.

The command loads strict config, opens control.database through the store
package, and prints one deterministic non-secret JSON summary to stdout.
--dry-run reports the count that would be affected without modifying rows.

Flags:
`

type sessionMaintenanceFlags struct {
	configPath     string
	dryRun         bool
	includeRevoked bool
}

// parseSessionMaintenanceFlags defines and parses the flags shared by the
// offline session maintenance commands. includeRevoked adds the flag that
// only prune-sessions accepts.
func parseSessionMaintenanceFlags(
	args []string,
	command, usage string,
	stderr io.Writer,
	includeRevokedFlag bool,
) (sessionMaintenanceFlags, error) {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	var flags sessionMaintenanceFlags
	fs.StringVar(&flags.configPath, "config", "", "path to the shared YAML/JSON config (required)")
	if includeRevokedFlag {
		fs.BoolVar(&flags.includeRevoked, "include-revoked", false, "also delete already-revoked sessions")
	}
	fs.BoolVar(&flags.dryRun, "dry-run", false, "report the affected count without modifying rows")
	if err := fs.Parse(args); err != nil {
		return sessionMaintenanceFlags{}, err
	}
	if fs.NArg() != 0 {
		return sessionMaintenanceFlags{}, fmt.Errorf("%s: unexpected arguments: %v", command, fs.Args())
	}
	if flags.configPath == "" {
		return sessionMaintenanceFlags{}, fmt.Errorf("%s: --config is required", command)
	}
	return flags, nil
}

// openSessionMaintenanceStore loads the strict config and opens the control
// database for an offline maintenance command. The caller must call stop and
// close the returned store.
func openSessionMaintenanceStore(
	command, configPath string,
) (context.Context, context.CancelFunc, *store.Store, error) {
	databasePath, err := loadSessionMaintenanceDatabase(command, configPath)
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, stop := commandContext()
	st, err := store.Open(ctx, databasePath)
	if err != nil {
		stop()
		return nil, nil, nil, fmt.Errorf("%s: open database: %w", command, err)
	}
	return ctx, stop, st, nil
}

type sessionMaintenanceSpec struct {
	command        string
	usage          string
	includeRevoked bool
	count          func(context.Context, *store.Store, time.Time, bool) (int64, error)
	apply          func(context.Context, *store.Store, time.Time, bool) (int64, error)
}

func runSessionMaintenance(
	args []string,
	stdout, stderr io.Writer,
	now func() time.Time,
	spec sessionMaintenanceSpec,
) error {
	flags, err := parseSessionMaintenanceFlags(
		args, spec.command, spec.usage, stderr, spec.includeRevoked,
	)
	if err != nil {
		return err
	}
	ctx, stop, st, err := openSessionMaintenanceStore(spec.command, flags.configPath)
	if err != nil {
		return err
	}
	defer stop()
	defer func() { _ = st.Close() }()

	// Capture one consistent UTC instant for the whole operation.
	maintenanceNow := now().UTC()

	var affected int64
	if flags.dryRun {
		affected, err = spec.count(ctx, st, maintenanceNow, flags.includeRevoked)
	} else {
		affected, err = spec.apply(ctx, st, maintenanceNow, flags.includeRevoked)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", spec.command, err)
	}

	summary := sessionMaintenanceSummary{
		Command:  spec.command,
		DryRun:   flags.dryRun,
		Affected: affected,
	}
	if err := writeSessionMaintenanceSummary(stdout, summary); err != nil {
		return fmt.Errorf("%s: %w", spec.command, err)
	}
	return nil
}

// runPruneSessions implements the offline `wafd prune-sessions` operator
// command. It never prints session token hashes or other secrets.
func runPruneSessions(args []string, stdout, stderr io.Writer) error {
	return runPruneSessionsWithNow(args, stdout, stderr, time.Now)
}

func runPruneSessionsWithNow(
	args []string,
	stdout, stderr io.Writer,
	now func() time.Time,
) error {
	return runSessionMaintenance(args, stdout, stderr, now, sessionMaintenanceSpec{
		command:        pruneSessionsCommand,
		usage:          pruneSessionsUsage,
		includeRevoked: true,
		count: func(ctx context.Context, st *store.Store, at time.Time, include bool) (int64, error) {
			return st.CountAdminSessionsToPrune(ctx, at, include)
		},
		apply: func(ctx context.Context, st *store.Store, at time.Time, include bool) (int64, error) {
			return st.PruneAdminSessions(ctx, at, include)
		},
	})
}

// runRevokeSessions implements the offline `wafd revoke-sessions` operator
// command. It only updates admin_sessions and never prints session token
// hashes or other secrets.
func runRevokeSessions(args []string, stdout, stderr io.Writer) error {
	return runRevokeSessionsWithNow(args, stdout, stderr, time.Now)
}

func runRevokeSessionsWithNow(
	args []string,
	stdout, stderr io.Writer,
	now func() time.Time,
) error {
	return runSessionMaintenance(args, stdout, stderr, now, sessionMaintenanceSpec{
		command: revokeSessionsCommand,
		usage:   revokeSessionsUsage,
		count: func(ctx context.Context, st *store.Store, at time.Time, _ bool) (int64, error) {
			return st.CountAdminSessionsToRevoke(ctx)
		},
		apply: func(ctx context.Context, st *store.Store, at time.Time, _ bool) (int64, error) {
			return st.RevokeAllAdminSessions(ctx, at)
		},
	})
}

func loadSessionMaintenanceDatabase(command, configPath string) (string, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return "", fmt.Errorf("%s: %w", command, err)
	}
	if cfg.Control.Database == "" {
		return "", fmt.Errorf("%s: control.database is required", command)
	}
	return cfg.Control.Database, nil
}

func writeSessionMaintenanceSummary(
	stdout io.Writer,
	summary sessionMaintenanceSummary,
) error {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(summary); err != nil {
		return fmt.Errorf("encode summary: %w", err)
	}
	if _, err := stdout.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	return nil
}
