package ops_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type scriptResult struct {
	stdout string
	stderr string
	err    error
}

func (r scriptResult) combined() string {
	return r.stdout + r.stderr
}

func (r scriptResult) exitCode(t *testing.T) int {
	t.Helper()
	return exitCode(t, r.err)
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	t.Fatalf("unexpected script error type: %v", err)
	return -1
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	return root
}

func scriptPath(root, name string) string {
	return filepath.Join(root, "scripts", name)
}

func repoStatus(t *testing.T, root string) string {
	t.Helper()
	cmd := exec.Command("git", "status", "--porcelain=v1", "--untracked-files=all")
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git status in %s: %v\n%s", root, err, output)
	}
	return string(output)
}

func requireRepoUnchanged(t *testing.T, root, before, action string) {
	t.Helper()
	after := repoStatus(t, root)
	if after != before {
		t.Fatalf(
			"%s changed repository status:\nbefore:\n%s\nafter:\n%s",
			action,
			before,
			after,
		)
	}
}

func runScript(
	t *testing.T,
	dir string,
	env []string,
	timeout time.Duration,
	command string,
	args ...string,
) scriptResult {
	t.Helper()
	cmd := exec.Command(command, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	} else {
		cmd.Env = os.Environ()
	}
	// Use a dedicated process group so timeout cleanup reaches children.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s %v: %v", command, args, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return scriptResult{
			stdout: stdout.String(),
			stderr: stderr.String(),
			err:    err,
		}
	case <-timer.C:
		pid := cmd.Process.Pid
		_ = syscall.Kill(-pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
		}
		t.Fatalf(
			"%s %v timed out after %s\nstdout:\n%s\nstderr:\n%s",
			command,
			args,
			timeout,
			stdout.String(),
			stderr.String(),
		)
		return scriptResult{}
	}
}

func runBashScript(
	t *testing.T,
	dir string,
	env []string,
	timeout time.Duration,
	script string,
	args ...string,
) scriptResult {
	t.Helper()
	return runScript(
		t,
		dir,
		env,
		timeout,
		"bash",
		append([]string{script}, args...)...,
	)
}

func runPythonScript(
	t *testing.T,
	dir string,
	env []string,
	timeout time.Duration,
	script string,
	args ...string,
) scriptResult {
	t.Helper()
	return runScript(
		t,
		dir,
		env,
		timeout,
		"python3",
		append([]string{script}, args...)...,
	)
}

func dockerStubEnv(t *testing.T) ([]string, string) {
	t.Helper()
	binDir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "docker-stub-called")
	stubPath := filepath.Join(binDir, "docker")
	stub := "#!/bin/sh\n" +
		"printf 'called\\n' >> \"$STUB_MARKER\"\n" +
		"printf 'stub docker unavailable\\n' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(stubPath, []byte(stub), 0o755); err != nil {
		t.Fatalf("write docker stub: %v", err)
	}

	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name == "PATH" || name == "STUB_MARKER" {
			continue
		}
		env = append(env, entry)
	}
	env = append(
		env,
		"PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"STUB_MARKER="+marker,
	)
	return env, marker
}
