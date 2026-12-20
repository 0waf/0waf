package ops_test

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func runReloadFailureScript(
	t *testing.T,
	script string,
	dir string,
	env []string,
	args ...string,
) scriptResult {
	t.Helper()
	return runPythonScript(t, dir, env, 15*time.Second, script, args...)
}

func TestReloadFailureE2EScriptHelpDocumentsContract(t *testing.T) {
	root := repoRoot(t)
	script := scriptPath(root, "e2e-reload-failure.py")
	statusBefore := repoStatus(t, root)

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
		t.Fatal("scripts/e2e-reload-failure.py must start with the python3 shebang")
	}

	for _, args := range [][]string{{"--help"}, {"-h"}} {
		res := runReloadFailureScript(t, script, t.TempDir(), os.Environ(), args...)
		if code := res.exitCode(t); code != 0 {
			t.Fatalf(
				"%v exit = %d, want 0\nstdout:\n%s\nstderr:\n%s",
				args,
				code,
				res.stdout,
				res.stderr,
			)
		}
		if res.stderr != "" {
			t.Fatalf("%v wrote to stderr: %q", args, res.stderr)
		}
		for _, want := range []string{
			"scripts/e2e-reload-failure.py",
			"--help",
			"--require",
			"SKIP",
			"reload",
			"rollback",
		} {
			if !strings.Contains(res.stdout, want) {
				t.Errorf("%v output missing %q\nstdout:\n%s", args, want, res.stdout)
			}
		}
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("help handling changed repository status")
	}
}

func TestReloadFailureE2EScriptSkipsWhenDockerUnavailable(t *testing.T) {
	root := repoRoot(t)
	script := scriptPath(root, "e2e-reload-failure.py")
	statusBefore := repoStatus(t, root)
	env, marker := dockerStubEnv(t)

	res := runReloadFailureScript(t, script, t.TempDir(), env)
	if code := res.exitCode(t); code != 0 {
		t.Fatalf(
			"script exit = %d, want 0\nstdout:\n%s\nstderr:\n%s",
			code,
			res.stdout,
			res.stderr,
		)
	}
	if !strings.Contains(res.stdout, "SKIP:") ||
		!strings.Contains(res.stdout, "0 passed, 0 failed, 1 skipped") {
		t.Fatalf("missing skip output/summary:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "PASS:") {
		t.Fatalf("skipped run reported PASS:\n%s", res.stdout)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("docker stub was not invoked: %v", err)
	}

	res = runReloadFailureScript(t, script, t.TempDir(), env, "--require")
	if code := res.exitCode(t); code == 0 {
		t.Fatalf("--require with unavailable Docker exited 0:\n%s", res.stdout)
	}
	combined := res.stdout + res.stderr
	for _, want := range []string{"SKIP:", "FAIL:", "--require"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("--require output missing %q:\n%s", want, combined)
		}
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("skip path changed repository status")
	}
}

func TestReloadFailureE2EScriptRejectsUnknownOptions(t *testing.T) {
	root := repoRoot(t)
	script := scriptPath(root, "e2e-reload-failure.py")
	statusBefore := repoStatus(t, root)

	for _, args := range [][]string{
		{"--bogus-option"},
		{"extra-argument"},
	} {
		args := args
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			res := runReloadFailureScript(t, script, t.TempDir(), os.Environ(), args...)
			if code := res.exitCode(t); code != 2 {
				t.Fatalf("%v exit = %d, want 2\nstderr:\n%s", args, code, res.stderr)
			}
			if !strings.Contains(res.stderr, "usage:") {
				t.Fatalf("%v stderr missing usage text:\n%s", args, res.stderr)
			}
			if strings.Contains(res.stdout, "SKIP:") || strings.Contains(res.stdout, "PASS:") {
				t.Fatalf("%v started or skipped a live run:\n%s", args, res.stdout)
			}
		})
	}
	if repoStatus(t, root) != statusBefore {
		t.Fatal("unknown option handling changed repository status")
	}
}
