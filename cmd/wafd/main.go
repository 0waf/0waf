// Command wafd is the WAF control-plane, local deployer, event sink, and pack
// compiler binary.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

const usageText = `Usage:
  wafd control --config <path> [--ui-dir <path>]
  wafd deployer --config <path>
  wafd logd --config <path>
  wafd validate --config <path>
  wafd rotate-master-key --config <path> --new-master-key-file <path>
  wafd hash-password
  wafd prune-sessions --config <path> [--include-revoked] [--dry-run]
  wafd revoke-sessions --config <path> [--dry-run]
  wafd log-send --socket <path> [--source <source>] [--level <level>] [--pid <pid>]
  wafd pack --policy <json> --out <pack> [--rules <json>]
  wafd help

The config file is YAML or JSON with strict unknown-field rejection.

  control   SQLite-backed control API and listener/site apply endpoints, with
            optional single-admin sessions, CSRF protection, and append-only
            audit logging (control.auth.enabled defaults to false). Serves the
            built web console from --ui-dir (default /usr/share/waf/web; empty
            disables UI serving).
  deployer  Local Unix-socket deployer that atomically installs artifacts,
            runs nginx -t, reloads, and reads back observed status. With
            --nginx-module, it generates a main wrapper that loads the WAF
            module and includes active.conf (override with
            --nginx-main-config).
  logd      Local event sink: validates/redacts events, queues them into
            SQLite, and writes per-site/date compressed archives.
  validate  Read-only config preflight: loads and validates the shared config
            and prints one JSON summary to stdout without opening databases,
            sockets, or services. Password hashes and certificate master key
            paths or contents are never printed.
  rotate-master-key
            Offline operator command (requires wafd control to be stopped).
            Re-encrypts every stored certificate private key from
            control.certificates.master_key_file to --new-master-key-file and
            re-encrypts the stored rule-feed subscription token (when present)
            in one SQLite transaction, appends a safe audit entry, leaves both
            key files untouched, and prints one non-secret JSON summary. Any
            failure leaves the database unchanged.
  hash-password
            Offline Argon2id PHC password hashing. Reads the password from
            stdin only (one trailing newline is stripped), rejects empty,
            NUL-containing, or over-1024-byte input, and writes exactly one
            PHC string to stdout. Passwords are never accepted on argv or
            through environment variables and are never logged.
  prune-sessions
            Offline operator command that deletes expired admin sessions
            (expires_at <= now) from control.database in one transaction.
            --include-revoked also deletes already-revoked sessions.
            --dry-run reports the affected count without modifying rows.
            Prints one deterministic non-secret JSON summary.
  revoke-sessions
            Offline operator command that marks every non-revoked admin
            session revoked in one transaction, touching only admin_sessions.
            --dry-run reports the affected count without modifying rows.
            Prints one deterministic non-secret JSON summary.
  log-send  Internal one-shot helper that reads a bounded operational log
            message from stdin and sends it to the local logd ingest socket.
            Failures do not affect callers that treat forwarding as best-effort.
  pack      Deterministic Pack v2 rule pack compiler.

Policy simulation is provided by the external waf-eval tool, not a wafd
subcommand.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "wafd:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	return runWithInput(args, os.Stdin, stdout, stderr)
}

func runWithInput(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return errors.New("subcommand is required")
	}

	switch args[0] {
	case "control":
		return runControl(args[1:], stderr)
	case "deployer":
		return runDeployer(args[1:], stderr)
	case "logd":
		return runLogd(args[1:], stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "rotate-master-key":
		return runRotateMasterKey(args[1:], stdout, stderr)
	case "hash-password":
		return runHashPassword(args[1:], stdin, stdout, stderr)
	case "prune-sessions":
		return runPruneSessions(args[1:], stdout, stderr)
	case "revoke-sessions":
		return runRevokeSessions(args[1:], stdout, stderr)
	case "log-send":
		return runLogSend(args[1:], stdin, stderr)
	case "pack":
		return runPack(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return nil
	default:
		fmt.Fprint(stderr, usageText)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
}

func commandContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}
