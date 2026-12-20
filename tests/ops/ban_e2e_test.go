package ops_test

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBanE2EScriptHelpDocumentsContract(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	script := scriptPath(root, "e2e-ban.py")
	info, err := os.Stat(script)
	if err != nil {
		t.Fatalf("stat %s: %v", script, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("scripts/e2e-ban.py is not executable (mode %v)", info.Mode().Perm())
	}
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("read script: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("#!/usr/bin/env python3\n")) {
		t.Fatal("scripts/e2e-ban.py must start with the python3 shebang")
	}

	res := runPythonScript(t, root, nil, 15*time.Second, script, "--help")
	if res.err != nil {
		t.Fatalf("scripts/e2e-ban.py --help failed: %v\n%s", res.err, res.combined())
	}
	if res.stderr != "" {
		t.Fatalf("--help wrote to stderr: %q", res.stderr)
	}
	for _, want := range []string{
		"scripts/e2e-ban.py",
		"--require",
		"SKIP",
		"Docker Compose",
		"ban management",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("--help output is missing %q:\n%s", want, res.stdout)
		}
	}

	acceptance, err := os.ReadFile(scriptPath(root, "acceptance.py"))
	if err != nil {
		t.Fatalf("read scripts/acceptance.py: %v", err)
	}
	if !strings.Contains(string(acceptance), `"scripts/e2e-ban.py"`) {
		t.Fatal("scripts/acceptance.py E2E_SCRIPTS is missing scripts/e2e-ban.py")
	}
}

func TestBanE2EScriptSkipsExplicitlyWithoutDocker(t *testing.T) {
	root := repoRoot(t)
	script := scriptPath(root, "e2e-ban.py")
	env, marker := dockerStubEnv(t)

	res := runPythonScript(t, root, env, 15*time.Second, script)
	out := res.combined()
	if res.err != nil {
		t.Fatalf("script without docker should exit 0: %v\n%s", res.err, out)
	}
	for _, want := range []string{"SKIP:", "Docker Compose", "E2E ban result: SKIP"} {
		if !strings.Contains(out, want) {
			t.Fatalf("skip output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PASS:") {
		t.Fatalf("skip output must not report PASS:\n%s", out)
	}
	if data, err := os.ReadFile(marker); err != nil || !strings.Contains(string(data), "called") {
		t.Fatalf("fake docker stub was not invoked: err=%v data=%q", err, string(data))
	}

	res = runPythonScript(t, root, env, 15*time.Second, script, "--require")
	out = res.combined()
	if res.err == nil {
		t.Fatalf("--require with unavailable docker must fail:\n%s", out)
	}
	for _, want := range []string{"SKIP:", "FAIL:", "--require", "E2E ban result: FAIL"} {
		if !strings.Contains(out, want) {
			t.Fatalf("--require output is missing %q:\n%s", want, out)
		}
	}
}
