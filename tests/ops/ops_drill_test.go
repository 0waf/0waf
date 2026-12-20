package ops_test

import (
	"strings"
	"testing"
	"time"
)

func runOpsDrill(
	t *testing.T,
	root string,
	dir string,
	timeout time.Duration,
	args ...string,
) scriptResult {
	t.Helper()
	return runBashScript(
		t,
		dir,
		nil,
		timeout,
		scriptPath(root, "ops-drill.sh"),
		args...,
	)
}

func TestOpsDrillHelpDocumentsDrillsAndSkipSemantics(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	result := runOpsDrill(t, root, t.TempDir(), 15*time.Second, "--help")
	if result.err != nil {
		t.Fatalf("--help failed: %v\nstdout:\n%s\nstderr:\n%s", result.err, result.stdout, result.stderr)
	}
	if result.stderr != "" {
		t.Fatalf("--help wrote to stderr: %q", result.stderr)
	}
	for _, want := range []string{
		"upgrade-rollback",
		"deployer-down",
		"logd-disk-pressure",
		"PASS",
		"FAIL",
		"SKIP",
		"drills:",
		"--only",
		"current-binary",
		"full-filesystem",
		"NGINX reload",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("--help output missing %q\nstdout:\n%s", want, result.stdout)
		}
	}
	requireRepoUnchanged(t, root, statusBefore, "--help")
}

func TestOpsDrillRejectsUnknownOptions(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)
	workDir := t.TempDir()

	t.Run("unknown option", func(t *testing.T) {
		result := runOpsDrill(t, root, workDir, 15*time.Second, "--bogus-option")
		if result.err == nil {
			t.Fatalf("unknown option exited 0, want non-zero\nstdout:\n%s", result.stdout)
		}
		if code := result.exitCode(t); code == 0 {
			t.Fatalf("unknown option exit code = 0")
		}
		if !strings.Contains(result.stderr, "unknown option") {
			t.Fatalf("unknown option stderr = %q, want 'unknown option'", result.stderr)
		}
		if strings.Contains(result.stdout, "drills:") {
			t.Fatalf("unknown option ran drills:\n%s", result.stdout)
		}
	})

	t.Run("unknown drill", func(t *testing.T) {
		result := runOpsDrill(t, root, workDir, 15*time.Second, "--only", "does-not-exist")
		if result.err == nil {
			t.Fatalf("unknown drill exited 0, want non-zero\nstdout:\n%s", result.stdout)
		}
		if !strings.Contains(result.stderr, "unknown drill") {
			t.Fatalf("unknown drill stderr = %q, want 'unknown drill'", result.stderr)
		}
	})

	t.Run("missing only value", func(t *testing.T) {
		result := runOpsDrill(t, root, workDir, 15*time.Second, "--only")
		if result.err == nil {
			t.Fatalf("missing --only value exited 0, want non-zero")
		}
		if !strings.Contains(result.stderr, "missing value for --only") {
			t.Fatalf("missing --only stderr = %q", result.stderr)
		}
	})

	t.Run("next option is not only value", func(t *testing.T) {
		result := runOpsDrill(t, root, workDir, 15*time.Second, "--only", "--help")
		if result.err == nil {
			t.Fatalf("--only --help exited 0, want non-zero")
		}
		if !strings.Contains(result.stderr, "missing value for --only") {
			t.Fatalf("--only --help stderr = %q", result.stderr)
		}
		if strings.Contains(result.stdout, "Usage:") {
			t.Fatalf("--only --help printed help instead of reporting a missing value:\n%s",
				result.stdout)
		}
	})

	requireRepoUnchanged(t, root, statusBefore, "invalid option handling")
}

func TestOpsDrillDeployerDown(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	result := runOpsDrill(
		t,
		root,
		t.TempDir(),
		120*time.Second,
		"--only",
		"deployer-down",
	)
	if result.err != nil {
		t.Fatalf(
			"deployer-down drill failed: %v\nstdout:\n%s\nstderr:\n%s",
			result.err,
			result.stdout,
			result.stderr,
		)
	}
	for _, want := range []string{
		"PASS: [deployer-down]",
		"deployer unavailable",
		"drills: 1 passed, 0 failed, 0 skipped",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("deployer-down output missing %q\nstdout:\n%s", want, result.stdout)
		}
	}
	if strings.Contains(result.stdout, "FAIL:") || strings.Contains(result.stderr, "FAIL:") {
		t.Fatalf("deployer-down reported FAIL:\nstdout:\n%s\nstderr:\n%s", result.stdout, result.stderr)
	}
	requireRepoUnchanged(t, root, statusBefore, "deployer-down drill")
}

func TestOpsDrillUpgradeRollback(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	result := runOpsDrill(
		t,
		root,
		t.TempDir(),
		180*time.Second,
		"--only",
		"upgrade-rollback",
	)
	if result.err != nil {
		t.Fatalf(
			"upgrade-rollback drill failed: %v\nstdout:\n%s\nstderr:\n%s",
			result.err,
			result.stdout,
			result.stderr,
		)
	}
	for _, want := range []string{
		"PASS: [upgrade-rollback]",
		"/healthz 200",
		"not an old-schema binary compatibility test",
		"drills: 1 passed, 0 failed, 0 skipped",
	} {
		if !strings.Contains(result.stdout, want) {
			t.Errorf("upgrade-rollback output missing %q\nstdout:\n%s", want, result.stdout)
		}
	}
	if strings.Contains(result.stdout, "FAIL:") || strings.Contains(result.stderr, "FAIL:") {
		t.Fatalf("upgrade-rollback reported FAIL:\nstdout:\n%s\nstderr:\n%s", result.stdout, result.stderr)
	}
	requireRepoUnchanged(t, root, statusBefore, "upgrade-rollback drill")
}

func TestOpsDrillLogdDiskPressure(t *testing.T) {
	root := repoRoot(t)
	statusBefore := repoStatus(t, root)

	result := runOpsDrill(
		t,
		root,
		t.TempDir(),
		120*time.Second,
		"--only",
		"logd-disk-pressure",
	)
	if result.err != nil {
		t.Fatalf(
			"logd-disk-pressure drill failed: %v\nstdout:\n%s\nstderr:\n%s",
			result.err,
			result.stdout,
			result.stderr,
		)
	}
	passed := strings.Contains(result.stdout, "PASS: [logd-disk-pressure]")
	skipped := strings.Contains(result.stdout, "SKIP: [logd-disk-pressure]")
	if !passed && !skipped {
		t.Fatalf(
			"logd-disk-pressure neither PASS nor SKIP:\nstdout:\n%s\nstderr:\n%s",
			result.stdout,
			result.stderr,
		)
	}
	switch {
	case passed:
		if !strings.Contains(result.stdout, "drills: 1 passed, 0 failed, 0 skipped") {
			t.Fatalf("logd-disk-pressure PASS summary mismatch:\n%s", result.stdout)
		}
		if !strings.Contains(result.stdout, "not a real full-filesystem") {
			t.Fatalf("logd-disk-pressure PASS missing bounded-simulation limitation:\n%s", result.stdout)
		}
	case skipped:
		if !strings.Contains(result.stdout, "drills: 0 passed, 0 failed, 1 skipped") {
			t.Fatalf("logd-disk-pressure SKIP summary mismatch:\n%s", result.stdout)
		}
	}
	if strings.Contains(result.stdout, "FAIL:") || strings.Contains(result.stderr, "FAIL:") {
		t.Fatalf("logd-disk-pressure reported FAIL:\nstdout:\n%s\nstderr:\n%s", result.stdout, result.stderr)
	}
	requireRepoUnchanged(t, root, statusBefore, "logd-disk-pressure drill")
}
