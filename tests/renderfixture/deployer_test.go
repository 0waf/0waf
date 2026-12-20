package renderfixture_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/tests/renderfixture"
)

type fakeRunner struct {
	mu sync.Mutex

	testErr    error
	reloadErrs []error
	desired    deployer.ObservedState

	testCalls   int
	reloadCalls int
	statusCalls int
}

func (f *fakeRunner) Test(ctx context.Context, req deployer.TestRequest) error {
	f.mu.Lock()
	f.testCalls++
	testErr := f.testErr
	if testErr == nil {
		f.desired = deployer.ObservedState{
			ConfigSHA256: req.ConfigSHA256,
			PackID:       req.PackID,
		}
	}
	f.mu.Unlock()

	if testErr != nil {
		return testErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Stat(req.ConfigPath); err != nil {
		return err
	}
	if _, err := os.Stat(req.PackPath); err != nil {
		return err
	}
	if req.Prefix == "" || req.InstallRoot == "" || req.ActiveConfigPath == "" {
		return errors.New("fake runner received incomplete test request")
	}
	return nil
}

func (f *fakeRunner) Reload(ctx context.Context) error {
	f.mu.Lock()
	f.reloadCalls++
	var err error
	if len(f.reloadErrs) > 0 {
		err = f.reloadErrs[0]
		f.reloadErrs = f.reloadErrs[1:]
	}
	f.mu.Unlock()

	if err != nil {
		return err
	}
	return ctx.Err()
}

func (f *fakeRunner) StatusReader() deployer.StatusReader {
	return &fakeStatusReader{runner: f}
}

type fakeStatusReader struct {
	runner *fakeRunner
}

func (r *fakeStatusReader) Status(ctx context.Context) (deployer.ObservedState, error) {
	r.runner.mu.Lock()
	r.runner.statusCalls++
	observed := r.runner.desired
	r.runner.mu.Unlock()
	return observed, ctx.Err()
}

func TestDeployerFakeRunnerSuccessFailureRollback(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		req, runner, applier := newDeployerFixture(t, base)
		result, err := applier.Apply(context.Background(), req)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if result.State != deployer.StateActive || result.RolledBack {
			t.Fatalf("result = %+v", result)
		}
		testCalls, reloadCalls, statusCalls := runner.counts()
		if testCalls != 1 || reloadCalls != 1 || statusCalls != 1 {
			t.Fatalf(
				"runner calls test=%d reload=%d status=%d",
				testCalls,
				reloadCalls,
				statusCalls,
			)
		}
		assertFileSHA256(
			t,
			filepath.Join(base, "install", "nginx", "active.conf"),
			req.ConfigSHA256,
		)
	})

	t.Run("nginx_test_failure_rolls_back", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		previous := seedPreviousActive(t, base)
		req, runner, applier := newDeployerFixture(t, base)
		runner.testErr = errors.New("nginx: [emerg] invalid directive")

		result, err := applier.Apply(context.Background(), req)
		if err == nil {
			t.Fatal("Apply unexpectedly succeeded")
		}
		if result.State != deployer.StateFailed ||
			result.ErrorCode != deployer.ErrorCodeNginxTestFailed ||
			!result.RolledBack {
			t.Fatalf("result = %+v", result)
		}
		if got := mustReadFile(t, filepath.Join(base, "install", "nginx", "active.conf")); string(got) != string(previous) {
			t.Fatalf("active.conf = %q, want previous content", got)
		}
		testCalls, reloadCalls, statusCalls := runner.counts()
		if testCalls != 1 || reloadCalls != 1 || statusCalls != 0 {
			t.Fatalf(
				"runner calls test=%d reload=%d status=%d",
				testCalls,
				reloadCalls,
				statusCalls,
			)
		}
	})

	t.Run("reload_failure_rolls_back", func(t *testing.T) {
		t.Parallel()

		base := t.TempDir()
		previous := seedPreviousActive(t, base)
		req, runner, applier := newDeployerFixture(t, base)
		runner.reloadErrs = []error{errors.New("nginx reload failed")}

		result, err := applier.Apply(context.Background(), req)
		if err == nil {
			t.Fatal("Apply unexpectedly succeeded")
		}
		if result.State != deployer.StateFailed ||
			result.ErrorCode != deployer.ErrorCodeReloadFailed ||
			!result.RolledBack {
			t.Fatalf("result = %+v", result)
		}
		if got := mustReadFile(t, filepath.Join(base, "install", "nginx", "active.conf")); string(got) != string(previous) {
			t.Fatalf("active.conf = %q, want previous content", got)
		}
		_, reloadCalls, statusCalls := runner.counts()
		if reloadCalls != 2 || statusCalls != 0 {
			t.Fatalf("runner calls reload=%d status=%d", reloadCalls, statusCalls)
		}
	})
}

func newDeployerFixture(
	t *testing.T,
	base string,
) (deployer.Request, *fakeRunner, *deployer.Applier) {
	t.Helper()

	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	mustMkdir(t, artifacts)

	packPath := filepath.Join(artifacts, "render.pack")
	packBytes := []byte("WAF_PACK-fake-runner-pack\n")
	mustWriteFile(t, packPath, packBytes)

	spec, err := renderfixture.Build(renderfixture.Options{
		PackPath:        packPath,
		ListenAddress:   "127.0.0.1",
		ListenPort:      18080,
		UpstreamAddress: "127.0.0.1:18081",
		StatusListen:    "127.0.0.1:18082",
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	configBytes, err := renderfixture.RenderCombined(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	configPath := filepath.Join(artifacts, "render.conf")
	mustWriteFile(t, configPath, configBytes)

	runner := &fakeRunner{}
	applier, err := deployer.NewApplier(deployer.ApplierOptions{
		ArtifactsRoot:   artifacts,
		InstallRoot:     installRoot,
		ObserveTimeout:  100 * time.Millisecond,
		ObserveInterval: -1,
		RollbackTimeout: time.Second,
	}, runner, nil)
	if err != nil {
		t.Fatalf("NewApplier: %v", err)
	}

	return deployer.Request{
		Generation:   1,
		ApplyID:      "apply_render_smoke",
		ConfigPath:   configPath,
		ConfigSHA256: sha256ForBytes(configBytes),
		PackPath:     packPath,
		PackID:       sha256ForBytes(packBytes),
	}, runner, applier
}

func seedPreviousActive(t *testing.T, base string) []byte {
	t.Helper()
	previous := []byte("server { listen 80; } # previous active\n")
	mustWriteFile(
		t,
		filepath.Join(base, "install", "nginx", "active.conf"),
		previous,
	)
	return previous
}

func (f *fakeRunner) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.testCalls, f.reloadCalls, f.statusCalls
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	mustMkdir(t, filepath.Dir(path))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func sha256ForBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func assertFileSHA256(t *testing.T, path, want string) {
	t.Helper()
	if got := sha256ForBytes(mustReadFile(t, path)); got != want {
		t.Fatalf("%s sha256 = %s, want %s", path, got, want)
	}
}
