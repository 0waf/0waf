package geoip_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type geoipScriptResult struct {
	stdout   string
	stderr   string
	exitCode int
}

func geoipRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	return root
}

func geoipScriptPath(root string) string {
	return filepath.Join(root, "scripts", "e2e-geoip.py")
}

func geoipEnv(t *testing.T, overrides map[string]string) []string {
	t.Helper()
	omit := make(map[string]bool, len(overrides))
	for name := range overrides {
		omit[name] = true
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		name, _, found := strings.Cut(entry, "=")
		if found && omit[name] {
			continue
		}
		env = append(env, entry)
	}
	for name, value := range overrides {
		env = append(env, name+"="+value)
	}
	return env
}

func runGeoIPScript(
	t *testing.T,
	script string,
	dir string,
	env []string,
	args ...string,
) geoipScriptResult {
	t.Helper()
	cmd := exec.Command("python3", append([]string{script}, args...)...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return geoipScriptResult{
			stdout:   stdout.String(),
			stderr:   stderr.String(),
			exitCode: 0,
		}
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run %s: %v", script, err)
	}
	return geoipScriptResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exitErr.ExitCode(),
	}
}

func TestE2EGeoIPScriptHelp(t *testing.T) {
	root := geoipRepoRoot(t)
	script := geoipScriptPath(root)

	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat %s: %v", script, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("%s mode = %04o, want executable bits set", script, info.Mode().Perm())
	}
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read %s: %v", script, err)
	}
	if !bytes.HasPrefix(data, []byte("#!/usr/bin/env python3\n")) {
		t.Fatal("scripts/e2e-geoip.py must start with the python3 shebang")
	}

	res := runGeoIPScript(t, script, t.TempDir(), geoipEnv(t, nil), "--help")
	if res.exitCode != 0 {
		t.Fatalf("--help failed: %d\nstdout:\n%s\nstderr:\n%s", res.exitCode, res.stdout, res.stderr)
	}
	if res.stderr != "" {
		t.Fatalf("--help wrote to stderr: %s", res.stderr)
	}
	for _, want := range []string{
		"scripts/e2e-geoip.py",
		"--geoip-db",
		"GEOIP_DB",
		"--require",
		"SKIP",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("--help output is missing %q:\n%s", want, res.stdout)
		}
	}
}

func TestE2EGeoIPScriptSkipsWhenDockerUnavailable(t *testing.T) {
	root := geoipRepoRoot(t)
	script := geoipScriptPath(root)
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "docker-stub-called")
	stubPath := filepath.Join(binDir, "docker")
	stub := "#!/bin/sh\n" +
		"printf 'called\\n' >> \"$STUB_MARKER\"\n" +
		"exit 1\n"
	if err := os.WriteFile(stubPath, []byte(stub), 0o755); err != nil {
		t.Fatalf("write docker stub: %v", err)
	}
	env := geoipEnv(t, map[string]string{
		"PATH":        binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STUB_MARKER": marker,
		"GEOIP_DB":    "",
	})
	res := runGeoIPScript(t, script, t.TempDir(), env)
	if res.exitCode != 0 {
		t.Fatalf(
			"script exit = %d, want 0\nstdout:\n%s\nstderr:\n%s",
			res.exitCode,
			res.stdout,
			res.stderr,
		)
	}
	if !strings.Contains(res.stdout, "SKIP:") ||
		!strings.Contains(res.stdout, "GeoIP E2E: 0 passed, 1 skipped") {
		t.Fatalf("missing explicit Docker SKIP line/summary:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "PASS:") {
		t.Fatalf("skipped run reported PASS:\n%s", res.stdout)
	}

	res = runGeoIPScript(t, script, t.TempDir(), env, "--require")
	if res.exitCode == 0 {
		t.Fatalf("--require with unavailable Docker exited 0:\n%s", res.stdout)
	}
	combined := res.stdout + res.stderr
	for _, want := range []string{"SKIP:", "FAIL:", "--require"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("--require output missing %q:\n%s", want, combined)
		}
	}
}

func TestE2EGeoIPScriptRejectsExplicitBadDatabase(t *testing.T) {
	root := geoipRepoRoot(t)
	script := geoipScriptPath(root)

	t.Run("missing env path", func(t *testing.T) {
		db := filepath.Join(t.TempDir(), "missing.mmdb")
		env := geoipEnv(t, map[string]string{"GEOIP_DB": db})
		res := runGeoIPScript(t, script, t.TempDir(), env)
		if res.exitCode == 0 {
			t.Fatalf("missing GEOIP_DB exit = 0, want non-zero\nstdout:\n%s", res.stdout)
		}
		if !strings.Contains(res.stderr, "FAIL:") || !strings.Contains(res.stderr, "does not exist") {
			t.Fatalf("missing GEOIP_DB did not report explicit failure:\nstderr:\n%s", res.stderr)
		}
		if strings.Contains(res.stdout, "PASS:") {
			t.Fatalf("failed run reported PASS:\n%s", res.stdout)
		}
	})

	t.Run("missing option path", func(t *testing.T) {
		db := filepath.Join(t.TempDir(), "missing-option.mmdb")
		env := geoipEnv(t, map[string]string{"GEOIP_DB": ""})
		res := runGeoIPScript(t, script, t.TempDir(), env, "--geoip-db", db)
		if res.exitCode == 0 {
			t.Fatalf("missing --geoip-db exit = 0, want non-zero\nstdout:\n%s", res.stdout)
		}
		if !strings.Contains(res.stderr, "FAIL:") || !strings.Contains(res.stderr, "does not exist") {
			t.Fatalf("missing --geoip-db did not report explicit failure:\nstderr:\n%s", res.stderr)
		}
	})

	t.Run("directory path", func(t *testing.T) {
		db := t.TempDir()
		env := geoipEnv(t, map[string]string{"GEOIP_DB": db})
		res := runGeoIPScript(t, script, t.TempDir(), env)
		if res.exitCode == 0 {
			t.Fatalf("directory GEOIP_DB exit = 0, want non-zero\nstdout:\n%s", res.stdout)
		}
		if !strings.Contains(res.stderr, "FAIL:") || !strings.Contains(res.stderr, "not a regular file") {
			t.Fatalf("directory GEOIP_DB did not report explicit failure:\nstderr:\n%s", res.stderr)
		}
	})

	t.Run("invalid database content", func(t *testing.T) {
		db := filepath.Join(t.TempDir(), "invalid.mmdb")
		if err := os.WriteFile(db, []byte("this is not an MMDB database\n"), 0o600); err != nil {
			t.Fatalf("write invalid database: %v", err)
		}
		env := geoipEnv(t, map[string]string{"GEOIP_DB": db})
		res := runGeoIPScript(t, script, t.TempDir(), env)
		if res.exitCode == 0 {
			t.Fatalf("invalid GEOIP_DB exit = 0, want non-zero\nstdout:\n%s", res.stdout)
		}
		if !strings.Contains(res.stderr, "FAIL:") || !strings.Contains(res.stderr, "MMDB") {
			t.Fatalf("invalid GEOIP_DB did not report explicit failure:\nstderr:\n%s", res.stderr)
		}
		if strings.Contains(res.stdout, "PASS:") {
			t.Fatalf("failed run reported PASS:\n%s", res.stdout)
		}
	})
}
