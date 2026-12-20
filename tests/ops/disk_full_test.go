package ops_test

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func runDiskFullScript(
	t *testing.T,
	root string,
	dir string,
	env []string,
	timeout time.Duration,
	args ...string,
) scriptResult {
	t.Helper()
	return runPythonScript(
		t,
		dir,
		env,
		timeout,
		scriptPath(root, "e2e-disk-full.py"),
		args...,
	)
}

func TestDiskFullScriptHelpDocumentsRequirementsAndCleanup(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	script := scriptPath(root, "e2e-disk-full.py")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat %s: %v", script, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("scripts/e2e-disk-full.py is not executable (mode %v)", info.Mode().Perm())
	}
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("#!/usr/bin/env python3\n")) {
		t.Fatal("scripts/e2e-disk-full.py must start with the python3 shebang")
	}

	result := runDiskFullScript(t, root, t.TempDir(), nil, 15*time.Second, "--help")
	if result.err != nil {
		t.Fatalf("--help failed: %v\nstdout:\n%s\nstderr:\n%s", result.err, result.stdout, result.stderr)
	}
	if result.stderr != "" {
		t.Fatalf("--help wrote to stderr: %q", result.stderr)
	}
	for _, want := range []string{
		"scripts/e2e-disk-full.py",
		"--help",
		"--require",
		"tmpfs",
		"2 MiB",
		"ENOSPC",
		"SKIP",
		"PASS",
		"FAIL",
		"SUMMARY: [disk-full]",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("--help output missing %q\nstdout:\n%s", want, result.stdout)
		}
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("--help changed repository status")
	}
}

func TestDiskFullScriptRejectsUnknownOptions(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	result := runDiskFullScript(t, root, t.TempDir(), nil, 15*time.Second, "--bogus-option")
	if result.err == nil {
		t.Fatalf("unknown option exited 0, want non-zero\nstdout:\n%s", result.stdout)
	}
	if code := result.exitCode(t); code == 0 {
		t.Fatalf("unknown option exit code = 0")
	}
	if !strings.Contains(result.stderr, "unrecognized arguments") {
		t.Fatalf("unknown option stderr = %q, want unrecognized arguments", result.stderr)
	}
	for _, forbidden := range []string{"PASS:", "SKIP:", "FAIL:", "SUMMARY:"} {
		if strings.Contains(result.stdout, forbidden) || strings.Contains(result.stderr, forbidden) {
			t.Fatalf("unknown option emitted %q:\nstdout:\n%s\nstderr:\n%s", forbidden, result.stdout, result.stderr)
		}
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("invalid option handling changed repository status")
	}
}

func TestDiskFullScriptSkipsExplicitlyWithoutDocker(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)
	env, marker := dockerStubEnv(t)

	result := runDiskFullScript(t, root, t.TempDir(), env, 15*time.Second)
	if result.err != nil {
		t.Fatalf(
			"Docker-unavailable run failed: %v\nstdout:\n%s\nstderr:\n%s",
			result.err,
			result.stdout,
			result.stderr,
		)
	}
	for _, want := range []string{
		"SKIP: [disk-full]",
		"SUMMARY: [disk-full] SKIP",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("skip output missing %q\nstdout:\n%s", want, result.stdout)
		}
	}
	for _, forbidden := range []string{"PASS:", "FAIL:"} {
		if strings.Contains(result.stdout, forbidden) || strings.Contains(result.stderr, forbidden) {
			t.Fatalf("skip run reported %q:\nstdout:\n%s\nstderr:\n%s", forbidden, result.stdout, result.stderr)
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("docker stub was not invoked: %v", err)
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("skip run changed repository status")
	}
}
