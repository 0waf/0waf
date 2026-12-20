package ops_test

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestBlockPageE2EScriptHelpAndSkip(t *testing.T) {
	t.Parallel()

	root := repoRoot(t)
	script := scriptPath(root, "e2e-block-page.py")
	res := runPythonScript(t, root, nil, 15*time.Second, script, "--help")
	if res.err != nil {
		t.Fatalf("scripts/e2e-block-page.py --help failed: %v\n%s", res.err, res.combined())
	}
	for _, want := range []string{
		"scripts/e2e-block-page.py",
		"--require",
		"custom block-page",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("--help output is missing %q:\n%s", want, res.stdout)
		}
	}

	acceptance, err := os.ReadFile(scriptPath(root, "acceptance.py"))
	if err != nil {
		t.Fatalf("read scripts/acceptance.py: %v", err)
	}
	if !strings.Contains(string(acceptance), `"scripts/e2e-block-page.py"`) {
		t.Fatal("scripts/acceptance.py E2E_SCRIPTS is missing scripts/e2e-block-page.py")
	}

	env, _ := dockerStubEnv(t)
	skip := runPythonScript(t, root, env, 15*time.Second, script)
	out := skip.combined()
	if skip.err != nil {
		t.Fatalf("script without docker should exit 0: %v\n%s", skip.err, out)
	}
	for _, want := range []string{"SKIP:", "Docker Compose", "E2E block-page result: SKIP"} {
		if !strings.Contains(out, want) {
			t.Fatalf("skip output is missing %q:\n%s", want, out)
		}
	}
	required := runPythonScript(t, root, env, 15*time.Second, script, "--require")
	if required.err == nil {
		t.Fatalf("--require with unavailable docker must fail:\n%s", required.combined())
	}
}
