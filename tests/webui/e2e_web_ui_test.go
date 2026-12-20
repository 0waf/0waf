package webui_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

const scriptRunTimeout = 20 * time.Second

var isolatedScriptEnvKeys = []string{
	"CHROME_BIN",
	"WEB_UI_PORT",
	"PLAYWRIGHT_BROWSERS_PATH",
	"TMPDIR",
}

type scriptResult struct {
	stdout   string
	stderr   string
	exitCode int
}

func webUITestRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	return root
}

func webUITestScriptPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(webUITestRepoRoot(t), "scripts", "e2e-web-ui.py")
}

func isolatedScriptEnv(t *testing.T, overrides map[string]string) []string {
	t.Helper()
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key := entry
		if index := strings.IndexByte(entry, '='); index >= 0 {
			key = entry[:index]
		}
		if slices.Contains(isolatedScriptEnvKeys, key) {
			continue
		}
		if _, overridden := overrides[key]; overridden {
			continue
		}
		env = append(env, entry)
	}
	keys := make([]string, 0, len(overrides))
	for key := range overrides {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		env = append(env, key+"="+overrides[key])
	}
	return env
}

func runWebUIScript(t *testing.T, script string, env []string, args ...string) scriptResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), scriptRunTimeout)
	defer cancel()

	cmdArgs := append([]string{script}, args...)
	cmd := exec.CommandContext(ctx, "python3", cmdArgs...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("script timed out; stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v", script, err)
		}
		exitCode = exitErr.ExitCode()
	}
	return scriptResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exitCode,
	}
}

func TestWebUIScriptHelpDocumentsContract(t *testing.T) {
	script := webUITestScriptPath(t)

	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat script: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("script mode = %04o, want executable", info.Mode().Perm())
	}

	content, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	text := string(content)
	if !strings.HasPrefix(text, "#!/usr/bin/env python3\n") {
		t.Fatal("scripts/e2e-web-ui.py must start with the python3 shebang")
	}
	if strings.Contains(text, "/home/admin") {
		t.Fatal("script contains a host-specific /home/admin path")
	}

	for _, args := range [][]string{{"--help"}, {"-h"}} {
		result := runWebUIScript(t, script, isolatedScriptEnv(t, map[string]string{
			"TMPDIR": t.TempDir(),
		}), args...)
		if result.exitCode != 0 {
			t.Fatalf("%v exit code = %d, want 0; stderr=%q", args, result.exitCode, result.stderr)
		}
		combined := result.stdout + result.stderr
		for _, needle := range []string{
			"SKIP",
			"WEB_UI_PORT",
			"CHROME_BIN",
			"PLAYWRIGHT_BROWSERS_PATH",
			"--chrome-bin",
			"--port",
			"--require",
			"--help",
			"Playwright",
			"playwright",
			"chromium",
		} {
			if !strings.Contains(combined, needle) {
				t.Fatalf("help output missing %q; output=%q", needle, combined)
			}
		}
		for _, forbidden := range []string{
			"AGENT_BROWSER_BIN",
			"agent-browser",
			"browser_driver.mjs",
		} {
			if strings.Contains(combined, forbidden) {
				t.Fatalf("help output still mentions %q; output=%q", forbidden, combined)
			}
		}
	}
}

func TestWebUIUsesPythonPlaywright(t *testing.T) {
	root := webUITestRepoRoot(t)
	requirements := filepath.Join(root, "tests", "webui", "requirements.txt")
	data, err := os.ReadFile(requirements)
	if err != nil {
		t.Fatalf("read %s: %v", requirements, err)
	}
	if !strings.Contains(string(data), "playwright==") {
		t.Fatalf("%s does not pin playwright: %q", requirements, string(data))
	}
	if _, err := os.Stat(filepath.Join(root, "tests", "webui", "browser_driver.mjs")); !os.IsNotExist(err) {
		t.Fatalf("tests/webui/browser_driver.mjs still exists (err=%v)", err)
	}
}

func TestWebUIScriptExplicitBrokenBrowserFailsInsteadOfSkipping(t *testing.T) {
	script := webUITestScriptPath(t)
	missingBin := filepath.Join(t.TempDir(), "missing-browser")

	tests := []struct {
		name      string
		overrides map[string]string
		args      []string
		wantText  string
	}{
		{
			name:      "CHROME_BIN missing",
			overrides: map[string]string{"CHROME_BIN": missingBin},
			wantText:  "CHROME_BIN",
		},
		{
			name:      "cli chrome-bin missing",
			overrides: map[string]string{},
			args:      []string{"--chrome-bin", missingBin},
			wantText:  "CHROME_BIN",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := runWebUIScript(
				t,
				script,
				isolatedScriptEnv(t, tc.overrides),
				tc.args...,
			)
			if result.exitCode == 0 {
				t.Fatalf("exit code = 0, want non-zero; stdout=%q stderr=%q", result.stdout, result.stderr)
			}
			combined := result.stdout + result.stderr
			if !strings.Contains(combined, tc.wantText) {
				t.Fatalf("failure output missing %q; stdout=%q stderr=%q", tc.wantText, result.stdout, result.stderr)
			}
			if strings.Contains(combined, "E2E web UI result: SKIP") {
				t.Fatalf("explicit broken browser must not SKIP; stdout=%q stderr=%q", result.stdout, result.stderr)
			}
			if !strings.Contains(combined, "E2E web UI result: FAIL") {
				t.Fatalf("explicit broken browser did not produce a FAIL summary; stdout=%q stderr=%q", result.stdout, result.stderr)
			}
		})
	}
}

func TestWebUIScriptRejectsUnknownOptionsAndMissingValues(t *testing.T) {
	script := webUITestScriptPath(t)
	tests := []struct {
		name string
		args []string
	}{
		{name: "unknown long option", args: []string{"--definitely-unknown"}},
		{name: "unknown short option", args: []string{"-z"}},
		{name: "missing web-dist value", args: []string{"--chrome-bin"}},
		{name: "missing port value", args: []string{"--port"}},
		{name: "non-numeric port", args: []string{"--port", "not-a-port"}},
		{name: "out-of-range port", args: []string{"--port", "70000"}},
		{name: "unexpected positional argument", args: []string{"unexpected-positional"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := runWebUIScript(
				t,
				script,
				isolatedScriptEnv(t, map[string]string{"TMPDIR": t.TempDir()}),
				tc.args...,
			)
			if result.exitCode == 0 {
				t.Fatalf("args %v exited 0, want non-zero; stdout=%q stderr=%q", tc.args, result.stdout, result.stderr)
			}
			combined := result.stdout + result.stderr
			if !strings.Contains(combined, "usage:") {
				t.Fatalf("invalid arguments did not show usage; stdout=%q stderr=%q", result.stdout, result.stderr)
			}
			if strings.Contains(combined, "E2E web UI result: PASS") {
				t.Fatalf("invalid arguments reported PASS; stdout=%q stderr=%q", result.stdout, result.stderr)
			}
		})
	}
}
