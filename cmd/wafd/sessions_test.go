package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
)

func sessionsTestHash(index int) string {
	return fmt.Sprintf("%064x", index)
}

func writeSessionsTestFile(
	t *testing.T,
	dir, name, content string,
) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func sessionsTestConfigYAML(database string) string {
	return fmt.Sprintf(`control:
  listen: 127.0.0.1:18443
  database: %q
`, database)
}

func seedCLIAdminSession(
	t *testing.T,
	ctx context.Context,
	st *store.Store,
	index int,
	actor string,
	createdAt, expiresAt time.Time,
) string {
	t.Helper()
	hash := sessionsTestHash(index)
	if err := st.CreateAdminSession(ctx, hash, actor, createdAt, expiresAt); err != nil {
		t.Fatalf("CreateAdminSession(%d): %v", index, err)
	}
	return hash
}

func assertNoSessionSecrets(
	t *testing.T,
	label string,
	output []byte,
	hashes ...string,
) {
	t.Helper()
	if bytes.Contains(bytes.ToLower(output), []byte("token_hash")) {
		t.Fatalf("%s leaked token_hash in output: %s", label, output)
	}
	for _, hash := range hashes {
		if bytes.Contains(output, []byte(hash)) {
			t.Fatalf("%s leaked session token hash %q in output: %s", label, hash, output)
		}
	}
}

func TestPruneSessionsCommandDryRunAndApply(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control.db")
	configPath := writeSessionsTestFile(
		t,
		dir,
		"waf.yaml",
		sessionsTestConfigYAML(dbPath),
	)
	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	// Pass a non-UTC instant to verify the command normalizes to UTC.
	nowFunc := func() time.Time {
		return fixedNow.In(time.FixedZone("CST", 8*60*60))
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	expiredActive := seedCLIAdminSession(
		t, ctx, st, 1, "admin",
		fixedNow.Add(-2*time.Hour), fixedNow.Add(-time.Minute),
	)
	expiredRevoked := seedCLIAdminSession(
		t, ctx, st, 2, "admin",
		fixedNow.Add(-3*time.Hour), fixedNow.Add(-2*time.Hour),
	)
	if _, err := st.RevokeAdminSession(
		ctx, expiredRevoked, fixedNow.Add(-90*time.Minute),
	); err != nil {
		t.Fatalf("RevokeAdminSession(expiredRevoked): %v", err)
	}
	activeRevoked := seedCLIAdminSession(
		t, ctx, st, 3, "admin",
		fixedNow.Add(-time.Hour), fixedNow.Add(time.Hour),
	)
	if _, err := st.RevokeAdminSession(
		ctx, activeRevoked, fixedNow.Add(-30*time.Minute),
	); err != nil {
		t.Fatalf("RevokeAdminSession(activeRevoked): %v", err)
	}
	active := seedCLIAdminSession(
		t, ctx, st, 4, "admin",
		fixedNow.Add(-time.Hour), fixedNow.Add(time.Hour),
	)
	site, _, err := st.CreateSiteWithRevision(
		ctx,
		store.Site{ID: "site_01jsessions", Name: "sessions.example"},
		`{"schema_version":1}`,
		"",
		"2026-12-15T10:00:00Z",
		nil,
	)
	if err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close seed store: %v", err)
	}

	allHashes := []string{expiredActive, expiredRevoked, activeRevoked, active}

	// Dry-run with default --include-revoked=false counts only expired rows.
	var stdout, stderr bytes.Buffer
	if err := runPruneSessionsWithNow(
		[]string{"--config", configPath, "--dry-run"},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("prune-sessions --dry-run: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	wantDryRun := "{\"command\":\"prune-sessions\",\"dry_run\":true,\"affected\":2}\n"
	if stdout.String() != wantDryRun {
		t.Fatalf("dry-run stdout = %q, want %q", stdout.String(), wantDryRun)
	}
	assertNoSessionSecrets(t, "prune dry-run", stdout.Bytes(), allHashes...)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after dry-run: %v", err)
	}
	for _, hash := range allHashes {
		if _, err := st.GetAdminSession(ctx, hash); err != nil {
			t.Fatalf("dry-run removed session %s: %v", hash, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after dry-run: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := runPruneSessionsWithNow(
		[]string{"--config", configPath},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("prune-sessions apply: %v", err)
	}
	wantApply := "{\"command\":\"prune-sessions\",\"dry_run\":false,\"affected\":2}\n"
	if stdout.String() != wantApply {
		t.Fatalf("apply stdout = %q, want %q", stdout.String(), wantApply)
	}
	assertNoSessionSecrets(t, "prune apply", stdout.Bytes(), allHashes...)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after apply: %v", err)
	}
	for _, hash := range []string{expiredActive, expiredRevoked} {
		if _, err := st.GetAdminSession(ctx, hash); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("expired session %s error = %v, want ErrNotFound", hash, err)
		}
	}
	for _, hash := range []string{activeRevoked, active} {
		if _, err := st.GetAdminSession(ctx, hash); err != nil {
			t.Fatalf("session %s was pruned unexpectedly: %v", hash, err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after apply: %v", err)
	}

	// Repeating the same prune is idempotent.
	stdout.Reset()
	stderr.Reset()
	if err := runPruneSessionsWithNow(
		[]string{"--config", configPath},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("second prune-sessions apply: %v", err)
	}
	wantRepeat := "{\"command\":\"prune-sessions\",\"dry_run\":false,\"affected\":0}\n"
	if stdout.String() != wantRepeat {
		t.Fatalf("repeat stdout = %q, want %q", stdout.String(), wantRepeat)
	}

	// --include-revoked dry-run counts the active revoked row without deleting it.
	stdout.Reset()
	stderr.Reset()
	if err := runPruneSessionsWithNow(
		[]string{"--config", configPath, "--include-revoked", "--dry-run"},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("prune-sessions --include-revoked --dry-run: %v", err)
	}
	wantIncludeDryRun := "{\"command\":\"prune-sessions\",\"dry_run\":true,\"affected\":1}\n"
	if stdout.String() != wantIncludeDryRun {
		t.Fatalf(
			"--include-revoked dry-run stdout = %q, want %q",
			stdout.String(),
			wantIncludeDryRun,
		)
	}
	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after include-revoked dry-run: %v", err)
	}
	if _, err := st.GetAdminSession(ctx, activeRevoked); err != nil {
		t.Fatalf("include-revoked dry-run removed session: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after include-revoked dry-run: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := runPruneSessionsWithNow(
		[]string{"--config", configPath, "--include-revoked"},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("prune-sessions --include-revoked: %v", err)
	}
	wantIncludeApply := "{\"command\":\"prune-sessions\",\"dry_run\":false,\"affected\":1}\n"
	if stdout.String() != wantIncludeApply {
		t.Fatalf(
			"--include-revoked apply stdout = %q, want %q",
			stdout.String(),
			wantIncludeApply,
		)
	}
	assertNoSessionSecrets(t, "prune include-revoked", stdout.Bytes(), allHashes...)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after include-revoked apply: %v", err)
	}
	if _, err := st.GetAdminSession(ctx, activeRevoked); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked session error = %v, want ErrNotFound", err)
	}
	if _, err := st.GetAdminSession(ctx, active); err != nil {
		t.Fatalf("active session removed: %v", err)
	}
	sites, err := st.ListSites(ctx)
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if len(sites) != 1 || sites[0] != site {
		t.Fatalf("sites changed by prune: %+v", sites)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after include-revoked apply: %v", err)
	}
}

func TestRevokeSessionsCommandDryRunAndApply(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control.db")
	configPath := writeSessionsTestFile(
		t,
		dir,
		"waf.yaml",
		sessionsTestConfigYAML(dbPath),
	)
	fixedNow := time.Date(2026, 12, 15, 12, 0, 0, 123456789, time.UTC)
	nowFunc := func() time.Time {
		return fixedNow.In(time.FixedZone("CST", 8*60*60))
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	activeA := seedCLIAdminSession(
		t, ctx, st, 1, "admin",
		fixedNow.Add(-time.Hour), fixedNow.Add(2*time.Hour),
	)
	activeB := seedCLIAdminSession(
		t, ctx, st, 2, "admin",
		fixedNow.Add(-time.Hour), fixedNow.Add(2*time.Hour),
	)
	expiredNotRevoked := seedCLIAdminSession(
		t, ctx, st, 3, "admin",
		fixedNow.Add(-3*time.Hour), fixedNow.Add(-time.Hour),
	)
	alreadyRevoked := seedCLIAdminSession(
		t, ctx, st, 4, "admin",
		fixedNow.Add(-2*time.Hour), fixedNow.Add(2*time.Hour),
	)
	originalRevokedAt := fixedNow.Add(-30 * time.Minute)
	if _, err := st.RevokeAdminSession(
		ctx, alreadyRevoked, originalRevokedAt,
	); err != nil {
		t.Fatalf("RevokeAdminSession(alreadyRevoked): %v", err)
	}
	site, _, err := st.CreateSiteWithRevision(
		ctx,
		store.Site{ID: "site_01jrevokesessions", Name: "revoke-sessions.example"},
		`{"schema_version":1}`,
		"",
		"2026-12-15T10:00:00Z",
		nil,
	)
	if err != nil {
		t.Fatalf("CreateSiteWithRevision: %v", err)
	}
	audit, err := st.RecordAudit(ctx, store.AuditEntry{
		TS:           "2026-12-15T10:00:00Z",
		Actor:        "admin",
		Action:       "auth.login",
		ResourceType: "session",
		Result:       store.AuditResultSuccess,
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close seed store: %v", err)
	}

	allHashes := []string{activeA, activeB, expiredNotRevoked, alreadyRevoked}

	var stdout, stderr bytes.Buffer
	if err := runRevokeSessionsWithNow(
		[]string{"--config", configPath, "--dry-run"},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("revoke-sessions --dry-run: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}
	wantDryRun := "{\"command\":\"revoke-sessions\",\"dry_run\":true,\"affected\":3}\n"
	if stdout.String() != wantDryRun {
		t.Fatalf("dry-run stdout = %q, want %q", stdout.String(), wantDryRun)
	}
	assertNoSessionSecrets(t, "revoke dry-run", stdout.Bytes(), allHashes...)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after dry-run: %v", err)
	}
	for _, hash := range []string{activeA, activeB, expiredNotRevoked} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s) after dry-run: %v", hash, err)
		}
		if session.RevokedAt != nil {
			t.Fatalf("dry-run revoked session %s at %s", hash, session.RevokedAt)
		}
	}
	session, err := st.GetAdminSession(ctx, alreadyRevoked)
	if err != nil {
		t.Fatalf("GetAdminSession(alreadyRevoked) after dry-run: %v", err)
	}
	if session.RevokedAt == nil || !session.RevokedAt.Equal(originalRevokedAt) {
		t.Fatalf("already-revoked timestamp changed during dry-run: %v", session.RevokedAt)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after dry-run: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := runRevokeSessionsWithNow(
		[]string{"--config", configPath},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("revoke-sessions apply: %v", err)
	}
	wantApply := "{\"command\":\"revoke-sessions\",\"dry_run\":false,\"affected\":3}\n"
	if stdout.String() != wantApply {
		t.Fatalf("apply stdout = %q, want %q", stdout.String(), wantApply)
	}
	assertNoSessionSecrets(t, "revoke apply", stdout.Bytes(), allHashes...)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen after apply: %v", err)
	}
	for _, hash := range []string{activeA, activeB, expiredNotRevoked} {
		session, err := st.GetAdminSession(ctx, hash)
		if err != nil {
			t.Fatalf("GetAdminSession(%s) after apply: %v", hash, err)
		}
		if session.RevokedAt == nil || !session.RevokedAt.Equal(fixedNow) {
			t.Fatalf("session %s revoked_at = %v, want %s", hash, session.RevokedAt, fixedNow)
		}
	}
	if _, err := st.GetActiveAdminSession(ctx, activeA, fixedNow); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("active session error = %v, want ErrSessionInvalid", err)
	}
	session, err = st.GetAdminSession(ctx, alreadyRevoked)
	if err != nil {
		t.Fatalf("GetAdminSession(alreadyRevoked) after apply: %v", err)
	}
	if session.RevokedAt == nil || !session.RevokedAt.Equal(originalRevokedAt) {
		t.Fatalf("already-revoked timestamp was overwritten: %v", session.RevokedAt)
	}
	sites, err := st.ListSites(ctx)
	if err != nil {
		t.Fatalf("ListSites: %v", err)
	}
	if len(sites) != 1 || sites[0] != site {
		t.Fatalf("sites changed by revoke: %+v", sites)
	}
	audits, err := st.QueryAuditLogs(ctx, store.AuditQuery{Limit: 10})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(audits.AuditLogs) != 1 || audits.AuditLogs[0].ID != audit.ID {
		t.Fatalf("audit logs changed by revoke: %+v", audits.AuditLogs)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close after apply: %v", err)
	}

	// Second invocation and dry-run are idempotent and preserve timestamps.
	stdout.Reset()
	stderr.Reset()
	if err := runRevokeSessionsWithNow(
		[]string{"--config", configPath},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("second revoke-sessions apply: %v", err)
	}
	wantRepeat := "{\"command\":\"revoke-sessions\",\"dry_run\":false,\"affected\":0}\n"
	if stdout.String() != wantRepeat {
		t.Fatalf("repeat stdout = %q, want %q", stdout.String(), wantRepeat)
	}
	stdout.Reset()
	stderr.Reset()
	if err := runRevokeSessionsWithNow(
		[]string{"--config", configPath, "--dry-run"},
		&stdout,
		&stderr,
		nowFunc,
	); err != nil {
		t.Fatalf("post-apply dry-run: %v", err)
	}
	wantDryRunAfter := "{\"command\":\"revoke-sessions\",\"dry_run\":true,\"affected\":0}\n"
	if stdout.String() != wantDryRunAfter {
		t.Fatalf("post-apply dry-run stdout = %q, want %q", stdout.String(), wantDryRunAfter)
	}
}

func TestSessionsCommandsInvalidConfigAndFlags(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control.db")
	validConfig := writeSessionsTestFile(
		t,
		dir,
		"valid.yaml",
		sessionsTestConfigYAML(dbPath),
	)
	unknownFieldConfig := writeSessionsTestFile(
		t,
		dir,
		"unknown.yaml",
		sessionsTestConfigYAML(dbPath)+"  unknown_field: true\n",
	)
	emptyDatabaseConfig := writeSessionsTestFile(
		t,
		dir,
		"empty-db.yaml",
		"control:\n  database: \"\"\n",
	)
	notADir := writeSessionsTestFile(t, dir, "not-a-dir", "file\n")
	badDatabaseConfig := writeSessionsTestFile(
		t,
		dir,
		"bad-db.yaml",
		sessionsTestConfigYAML(filepath.Join(notADir, "control.db")),
	)
	missingConfig := filepath.Join(dir, "missing.yaml")

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "prune missing config flag",
			args:    []string{"prune-sessions"},
			wantErr: "--config is required",
		},
		{
			name:    "revoke missing config flag",
			args:    []string{"revoke-sessions"},
			wantErr: "--config is required",
		},
		{
			name:    "prune unknown flag",
			args:    []string{"prune-sessions", "--config", validConfig, "--bogus"},
			wantErr: "flag provided but not defined",
		},
		{
			name:    "revoke unknown flag",
			args:    []string{"revoke-sessions", "--config", validConfig, "--bogus"},
			wantErr: "flag provided but not defined",
		},
		{
			name:    "revoke rejects include-revoked",
			args:    []string{"revoke-sessions", "--config", validConfig, "--include-revoked"},
			wantErr: "flag provided but not defined",
		},
		{
			name:    "prune unexpected argument",
			args:    []string{"prune-sessions", "--config", validConfig, "extra"},
			wantErr: "unexpected arguments",
		},
		{
			name:    "revoke unexpected argument",
			args:    []string{"revoke-sessions", "--config", validConfig, "extra"},
			wantErr: "unexpected arguments",
		},
		{
			name:    "prune missing config file",
			args:    []string{"prune-sessions", "--config", missingConfig},
			wantErr: "open config",
		},
		{
			name:    "revoke unknown config field",
			args:    []string{"revoke-sessions", "--config", unknownFieldConfig},
			wantErr: "unknown_field",
		},
		{
			name:    "prune empty database",
			args:    []string{"prune-sessions", "--config", emptyDatabaseConfig},
			wantErr: "control.database",
		},
		{
			name:    "revoke database open failure",
			args:    []string{"revoke-sessions", "--config", badDatabaseConfig},
			wantErr: "open database",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(test.args, &stdout, &stderr)
			if err == nil {
				t.Fatal("run succeeded, want error")
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, test.wantErr)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty on failure", stdout.String())
			}
		})
	}
}

func TestSessionsCommandsHelpAndTopLevelUsage(t *testing.T) {
	t.Run("prune help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := run([]string{"prune-sessions", "--help"}, &stdout, &stderr)
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("run --help: %v", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
		for _, want := range []string{
			"Usage: wafd prune-sessions --config <path> [--include-revoked] [--dry-run]",
			"--include-revoked",
			"--dry-run",
			"admin_sessions",
		} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("prune help missing %q:\n%s", want, stderr.String())
			}
		}
	})
	t.Run("revoke help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		err := run([]string{"revoke-sessions", "--help"}, &stdout, &stderr)
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("run --help: %v", err)
		}
		if stdout.Len() != 0 {
			t.Fatalf("stdout = %q, want empty", stdout.String())
		}
		for _, want := range []string{
			"Usage: wafd revoke-sessions --config <path> [--dry-run]",
			"--dry-run",
			"admin_sessions",
		} {
			if !strings.Contains(stderr.String(), want) {
				t.Fatalf("revoke help missing %q:\n%s", want, stderr.String())
			}
		}
		if strings.Contains(stderr.String(), "--include-revoked") {
			t.Fatalf("revoke help unexpectedly documents --include-revoked:\n%s", stderr.String())
		}
	})
	t.Run("top-level help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if err := run([]string{"help"}, &stdout, &stderr); err != nil {
			t.Fatalf("run help: %v", err)
		}
		if stderr.Len() != 0 {
			t.Fatalf("stderr = %q, want empty", stderr.String())
		}
		for _, want := range []string{
			"wafd hash-password",
			"wafd prune-sessions --config <path> [--include-revoked] [--dry-run]",
			"wafd revoke-sessions --config <path> [--dry-run]",
		} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("usage missing %q:\n%s", want, stdout.String())
			}
		}
	})
}

func TestSessionsCommandsTopLevelDispatch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "control.db")
	configPath := writeSessionsTestFile(
		t,
		dir,
		"waf.yaml",
		sessionsTestConfigYAML(dbPath),
	)
	now := time.Now().UTC()

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	expired := seedCLIAdminSession(
		t, ctx, st, 1, "admin",
		now.Add(-2*time.Hour), now.Add(-time.Hour),
	)
	active := seedCLIAdminSession(
		t, ctx, st, 2, "admin",
		now.Add(-time.Hour), now.Add(time.Hour),
	)
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if err := run(
		[]string{"prune-sessions", "--config", configPath},
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("run prune-sessions: %v", err)
	}
	wantPrune := "{\"command\":\"prune-sessions\",\"dry_run\":false,\"affected\":1}\n"
	if stdout.String() != wantPrune {
		t.Fatalf("prune stdout = %q, want %q", stdout.String(), wantPrune)
	}
	assertNoSessionSecrets(t, "top-level prune", stdout.Bytes(), expired, active)

	stdout.Reset()
	stderr.Reset()
	if err := run(
		[]string{"revoke-sessions", "--config", configPath},
		&stdout,
		&stderr,
	); err != nil {
		t.Fatalf("run revoke-sessions: %v", err)
	}
	wantRevoke := "{\"command\":\"revoke-sessions\",\"dry_run\":false,\"affected\":1}\n"
	if stdout.String() != wantRevoke {
		t.Fatalf("revoke stdout = %q, want %q", stdout.String(), wantRevoke)
	}
	assertNoSessionSecrets(t, "top-level revoke", stdout.Bytes(), expired, active)

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	if _, err := st.GetActiveAdminSession(ctx, active, time.Now().UTC()); !errors.Is(err, store.ErrSessionInvalid) {
		t.Fatalf("active session error = %v, want ErrSessionInvalid", err)
	}
}
