package deployer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/pkg/pack"
)

func TestApplySuccess(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, configBytes, packBytes := writeValidArtifacts(t, artifacts)

	runner := &fakeRunner{}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if result.State != StateActive {
		t.Fatalf("state = %q, want active (detail %q)", result.State, result.Detail)
	}
	if result.ObservedConfigSHA256 != req.ConfigSHA256 || result.ObservedPackID != req.PackID {
		t.Fatalf("observed state = %+v", result)
	}
	if result.ErrorCode != "" || result.RolledBack {
		t.Fatalf("unexpected failure result: %+v", result)
	}

	testCalls, reloadCalls, observeCalls := runner.counts()
	if testCalls != 1 || reloadCalls != 1 || observeCalls != 1 {
		t.Fatalf("runner calls test=%d reload=%d observe=%d", testCalls, reloadCalls, observeCalls)
	}

	active := filepath.Join(installRoot, "nginx", "active.conf")
	gotActive := mustReadFile(t, active)
	if string(gotActive) != string(configBytes) {
		t.Fatalf("active.conf content = %q", gotActive)
	}
	assertFileHash(t, active, req.ConfigSHA256)

	packPath := versionedArtifactPath(installRoot, "packs", req.PackID, ".pack")
	if got := mustReadFile(t, packPath); string(got) != string(packBytes) {
		t.Fatalf("installed pack content mismatch")
	}
	assertFileHash(t, packPath, req.PackID)

	historyPath := versionedArtifactPath(installRoot, filepath.Join("nginx", "history"), req.ConfigSHA256, ".conf")
	if got := mustReadFile(t, historyPath); string(got) != string(configBytes) {
		t.Fatalf("history config content mismatch")
	}
}

func TestApplyNginxTestFailureRollsBack(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	runner := &fakeRunner{testErr: errors.New("nginx: [emerg] invalid directive")}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeNginxTestFailed {
		t.Fatalf("result = %+v", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
	testCalls, reloadCalls, observeCalls := runner.counts()
	if testCalls != 1 || reloadCalls != 1 || observeCalls != 0 {
		t.Fatalf("runner calls test=%d reload=%d observe=%d", testCalls, reloadCalls, observeCalls)
	}
	if _, err := os.Stat(versionedArtifactPath(installRoot, "packs", req.PackID, ".pack")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pack installed after failed nginx -t: %v", err)
	}
}

func TestApplyReloadFailureRollsBack(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	runner := &fakeRunner{reloadErrs: []error{errors.New("nginx reload failed")}}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeReloadFailed {
		t.Fatalf("result = %+v", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
	_, reloadCalls, observeCalls := runner.counts()
	if reloadCalls != 2 || observeCalls != 0 {
		t.Fatalf("runner calls reload=%d observe=%d, want reload rollback", reloadCalls, observeCalls)
	}
}

func TestApplyObservedMismatchRollsBack(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	wrongObserved := ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       "sha256:" + strings.Repeat("0", 64),
	}
	runner := &fakeRunner{statusOverride: &wrongObserved}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeObservedMismatch {
		t.Fatalf("result = %+v", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	if result.ObservedPackID != wrongObserved.PackID {
		t.Fatalf("observed pack = %q, want %q", result.ObservedPackID, wrongObserved.PackID)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
	_, reloadCalls, observeCalls := runner.counts()
	if reloadCalls != 2 || observeCalls != 1 {
		t.Fatalf("runner calls reload=%d observe=%d", reloadCalls, observeCalls)
	}
}

func TestApplyObservedMismatchWithoutPreviousBaselineReportsRollbackFailed(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, configBytes, _ := writeValidArtifacts(t, artifacts)
	wrongObserved := ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       "sha256:" + strings.Repeat("0", 64),
	}
	runner := &fakeRunner{statusOverride: &wrongObserved}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeRollbackFailed {
		t.Fatalf("result = %+v, want failed %s", result, ErrorCodeRollbackFailed)
	}
	if result.RolledBack {
		t.Fatalf("result reported rollback without a previous baseline: %+v", result)
	}
	if !strings.Contains(result.Detail, "no previous active.conf baseline") {
		t.Fatalf("result detail = %q, want missing-baseline explanation", result.Detail)
	}
	active := filepath.Join(installRoot, "nginx", "active.conf")
	if got := mustReadFile(t, active); string(got) != string(configBytes) {
		t.Fatalf("active.conf = %q, want reloaded candidate preserved", got)
	}
	testCalls, reloadCalls, observeCalls := runner.counts()
	if testCalls != 1 || reloadCalls != 1 || observeCalls != 1 {
		t.Fatalf("runner calls test=%d reload=%d observe=%d, want candidate only",
			testCalls, reloadCalls, observeCalls)
	}
}

func TestApplyNginxTestFailureWithoutPreviousBaselineUsesOriginalCode(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	runner := &fakeRunner{testErr: errors.New("nginx: [emerg] invalid directive")}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeNginxTestFailed {
		t.Fatalf("result = %+v, want failed %s", result, ErrorCodeNginxTestFailed)
	}
	if result.RolledBack {
		t.Fatalf("result reported rollback without a previous baseline: %+v", result)
	}
	if _, err := os.Stat(filepath.Join(installRoot, "nginx", "active.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active.conf exists after pre-reload failure: %v", err)
	}
	testCalls, reloadCalls, observeCalls := runner.counts()
	if testCalls != 1 || reloadCalls != 0 || observeCalls != 0 {
		t.Fatalf("runner calls test=%d reload=%d observe=%d",
			testCalls, reloadCalls, observeCalls)
	}
}

func TestApplyRetriesObservedStateUntilMatch(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)

	runner := &fakeRunner{
		statusQueue: []ObservedState{{
			ConfigSHA256: "sha256:" + strings.Repeat("0", 64),
			PackID:       req.PackID,
		}},
	}
	applier := newTestApplier(t, artifacts, installRoot, runner)
	applier.opts.ObserveTimeout = 200 * time.Millisecond
	applier.opts.ObserveInterval = time.Millisecond

	result, err := applier.Apply(context.Background(), req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if result.State != StateActive {
		t.Fatalf("state = %q, detail %q", result.State, result.Detail)
	}
	_, _, observeCalls := runner.counts()
	if observeCalls != 2 {
		t.Fatalf("observe calls = %d, want 2", observeCalls)
	}
}

func TestNewApplierDefaultAndConfiguredTimeouts(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)

	t.Run("zero uses defaults", func(t *testing.T) {
		t.Parallel()

		applier, err := NewApplier(ApplierOptions{
			ArtifactsRoot: artifacts,
			InstallRoot:   installRoot,
		}, &fakeRunner{}, nil)
		if err != nil {
			t.Fatalf("NewApplier: %v", err)
		}
		if applier.opts.ObserveTimeout != DefaultObserveTimeout {
			t.Fatalf("ObserveTimeout = %s, want %s",
				applier.opts.ObserveTimeout, DefaultObserveTimeout)
		}
		if applier.opts.ObserveInterval != defaultObserveInterval {
			t.Fatalf("ObserveInterval = %s, want %s",
				applier.opts.ObserveInterval, defaultObserveInterval)
		}
		if applier.opts.RollbackTimeout != DefaultRollbackTimeout {
			t.Fatalf("RollbackTimeout = %s, want %s",
				applier.opts.RollbackTimeout, DefaultRollbackTimeout)
		}
	})

	t.Run("negative uses defaults", func(t *testing.T) {
		t.Parallel()

		applier, err := NewApplier(ApplierOptions{
			ArtifactsRoot:   artifacts,
			InstallRoot:     installRoot,
			ObserveTimeout:  -time.Second,
			RollbackTimeout: -time.Second,
		}, &fakeRunner{}, nil)
		if err != nil {
			t.Fatalf("NewApplier: %v", err)
		}
		if applier.opts.ObserveTimeout != DefaultObserveTimeout ||
			applier.opts.RollbackTimeout != DefaultRollbackTimeout {
			t.Fatalf("negative timeouts did not default: %+v", applier.opts)
		}
	})

	t.Run("explicit values preserved", func(t *testing.T) {
		t.Parallel()

		applier, err := NewApplier(ApplierOptions{
			ArtifactsRoot:   artifacts,
			InstallRoot:     installRoot,
			ObserveTimeout:  7 * time.Second,
			ObserveInterval: 250 * time.Millisecond,
			RollbackTimeout: 3 * time.Second,
		}, &fakeRunner{}, nil)
		if err != nil {
			t.Fatalf("NewApplier: %v", err)
		}
		if applier.opts.ObserveTimeout != 7*time.Second ||
			applier.opts.ObserveInterval != 250*time.Millisecond ||
			applier.opts.RollbackTimeout != 3*time.Second {
			t.Fatalf("configured timeouts changed: %+v", applier.opts)
		}
	})

	if DefaultObserveTimeout <= 3*time.Second {
		t.Fatalf("DefaultObserveTimeout = %s, want more than the old 3s wait",
			DefaultObserveTimeout)
	}
	if DefaultObserveTimeout >= DefaultApplyTimeout {
		t.Fatalf("DefaultObserveTimeout = %s must stay below DefaultApplyTimeout = %s",
			DefaultObserveTimeout, DefaultApplyTimeout)
	}
	if DefaultRollbackTimeout <= 0 || DefaultRollbackTimeout > DefaultApplyTimeout {
		t.Fatalf("DefaultRollbackTimeout = %s, want a positive bounded default",
			DefaultRollbackTimeout)
	}
}

func TestApplyObserveTimeoutMismatchReportsObservedMismatch(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	wrongObserved := ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       "sha256:" + strings.Repeat("0", 64),
	}
	runner := &fakeRunner{statusOverride: &wrongObserved}
	applier := newTimeoutTestApplier(
		t, artifacts, installRoot, runner, 50*time.Millisecond, 5*time.Millisecond,
	)

	started := time.Now()
	result, err := applier.Apply(context.Background(), req)
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeObservedMismatch {
		t.Fatalf("result = %+v, want failed observed_mismatch", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	if result.ObservedConfigSHA256 != wrongObserved.ConfigSHA256 ||
		result.ObservedPackID != wrongObserved.PackID {
		t.Fatalf("observed state = %+v, want %+v", result, wrongObserved)
	}
	if elapsed < 25*time.Millisecond {
		t.Fatalf("apply returned after %s, before the configured observe timeout", elapsed)
	}
	if elapsed >= DefaultObserveTimeout {
		t.Fatalf("apply took %s, configured short observe timeout was not used", elapsed)
	}
	_, reloadCalls, observeCalls := runner.counts()
	if reloadCalls != 2 || observeCalls < 1 {
		t.Fatalf("runner calls reload=%d observe=%d, want rollback and polling",
			reloadCalls, observeCalls)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
}

func TestApplyObserveTimeoutUnavailableReportsObserveFailed(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	runner := &fakeRunner{statusErr: errors.New("status endpoint unavailable")}
	applier := newTimeoutTestApplier(
		t, artifacts, installRoot, runner, 40*time.Millisecond, 5*time.Millisecond,
	)

	result, err := applier.Apply(context.Background(), req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeObserveFailed {
		t.Fatalf("result = %+v, want failed observe_failed", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	if result.ObservedConfigSHA256 != "" || result.ObservedPackID != "" {
		t.Fatalf("observed state = %+v, want empty unavailable state", result)
	}
	_, reloadCalls, observeCalls := runner.counts()
	if reloadCalls != 2 || observeCalls < 1 {
		t.Fatalf("runner calls reload=%d observe=%d, want rollback and polling",
			reloadCalls, observeCalls)
	}
	if got := mustReadFile(t, active); string(got) != string(previous) {
		t.Fatalf("active.conf = %q, want previous content", got)
	}
}

func TestApplyCanceledDuringObserveReportsApplyCanceled(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)
	req, _, _ := writeValidArtifacts(t, artifacts)
	active := filepath.Join(installRoot, "nginx", "active.conf")
	previous := []byte("server { listen 80; } # previous\n")
	mustWriteFile(t, active, previous, 0o640)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseRunner := &fakeRunner{}
	runner := &cancelOnStatusRunner{fakeRunner: baseRunner, cancel: cancel}
	applier := newTimeoutTestApplier(
		t, artifacts, installRoot, runner, time.Second, 5*time.Millisecond,
	)

	result, err := applier.Apply(ctx, req)
	if err == nil {
		t.Fatal("Apply unexpectedly succeeded")
	}
	if result.State != StateFailed || result.ErrorCode != ErrorCodeCanceled {
		t.Fatalf("result = %+v, want failed apply_canceled", result)
	}
	if !result.RolledBack {
		t.Fatalf("rollback not reported: %+v", result)
	}
	_, reloadCalls, _ := baseRunner.counts()
	if reloadCalls != 2 {
		t.Fatalf("reload calls = %d, want original reload plus rollback", reloadCalls)
	}
}

func TestApplyAcceptsPackPayloadIdentity(t *testing.T) {
	t.Parallel()

	artifacts, installRoot := newDeployerTestPaths(t)

	artifact, err := pack.CompileV2(pack.Policy{Sites: []pack.Site{{
		ID:         "site_demo",
		Mode:       "enforce",
		FailMode:   "open",
		BlockLevel: "high",
	}}})
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	configBytes := []byte("waf_pack /tmp/demo.pack;\nserver { listen 8080; }\n")
	configPath := filepath.Join(artifacts, "config.conf")
	packPath := filepath.Join(artifacts, "pack.pack")
	mustWriteFile(t, configPath, configBytes, 0o600)
	mustWriteFile(t, packPath, artifact.Bytes, 0o600)
	req := Request{
		Generation:   43,
		ConfigPath:   configPath,
		ConfigSHA256: sha256ForBytes(configBytes),
		PackPath:     packPath,
		PackID:       sha256ForBytes(artifact.Bytes),
		ApplyID:      "apply_payload_id",
	}
	if req.PackID == artifact.PayloadID() {
		t.Fatal("test pack file hash unexpectedly equals payload hash")
	}

	observed := ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       artifact.PayloadID(),
	}
	runner := &fakeRunner{statusOverride: &observed}
	applier := newTestApplier(t, artifacts, installRoot, runner)

	result, err := applier.Apply(context.Background(), req)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if result.State != StateActive ||
		result.ObservedConfigSHA256 != req.ConfigSHA256 ||
		result.ObservedPackID != req.PackID {
		t.Fatalf("result = %+v, want active with normalized artifact pack hash", result)
	}
}

func TestApplyRejectsUnsafeArtifacts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		mutate   func(t *testing.T, base, artifacts string, req *Request)
		wantCode string
	}{
		{
			name: "symlink",
			mutate: func(t *testing.T, base, artifacts string, req *Request) {
				t.Helper()
				target := filepath.Join(base, "outside.conf")
				mustWriteFile(t, target, []byte("outside"), 0o600)
				configPath := filepath.Join(artifacts, "config.conf")
				if err := os.Remove(configPath); err != nil {
					t.Fatalf("remove config: %v", err)
				}
				if err := os.Symlink(target, configPath); err != nil {
					t.Fatalf("symlink config: %v", err)
				}
				req.ConfigPath = configPath
				req.ConfigSHA256 = sha256ForBytes([]byte("outside"))
			},
			wantCode: ErrorCodeArtifactSymlink,
		},
		{
			name: "path escape",
			mutate: func(t *testing.T, base, artifacts string, req *Request) {
				t.Helper()
				outside := filepath.Join(base, "outside.conf")
				mustWriteFile(t, outside, []byte("outside"), 0o600)
				req.ConfigPath = outside
				req.ConfigSHA256 = sha256ForBytes([]byte("outside"))
			},
			wantCode: ErrorCodeInvalidRequest,
		},
		{
			name: "hash mismatch",
			mutate: func(_ *testing.T, _ string, _ string, req *Request) {
				req.ConfigSHA256 = "sha256:" + strings.Repeat("0", 64)
			},
			wantCode: ErrorCodeArtifactHashMismatch,
		},
		{
			name: "non-regular",
			mutate: func(t *testing.T, _ string, artifacts string, req *Request) {
				t.Helper()
				configPath := filepath.Join(artifacts, "config.conf")
				if err := os.Remove(configPath); err != nil {
					t.Fatalf("remove config: %v", err)
				}
				mustMkdir(t, configPath)
				req.ConfigPath = configPath
			},
			wantCode: ErrorCodeArtifactNotRegular,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base, artifacts, installRoot := newDeployerTestWorkspace(t)
			req, _, _ := writeValidArtifacts(t, artifacts)
			active := filepath.Join(installRoot, "nginx", "active.conf")
			previous := []byte("server { listen 80; } # previous\n")
			mustWriteFile(t, active, previous, 0o640)
			tt.mutate(t, base, artifacts, &req)

			runner := &fakeRunner{}
			applier := newTestApplier(t, artifacts, installRoot, runner)
			result, err := applier.Apply(context.Background(), req)
			if err == nil {
				t.Fatal("Apply unexpectedly succeeded")
			}
			if result.State != StateRejected || result.ErrorCode != tt.wantCode {
				t.Fatalf("result = %+v, want rejected %s", result, tt.wantCode)
			}
			if got := mustReadFile(t, active); string(got) != string(previous) {
				t.Fatalf("active.conf changed to %q", got)
			}
			testCalls, reloadCalls, observeCalls := runner.counts()
			if testCalls != 0 || reloadCalls != 0 || observeCalls != 0 {
				t.Fatalf("runner was called for rejected artifact: test=%d reload=%d observe=%d",
					testCalls, reloadCalls, observeCalls)
			}
		})
	}
}

func newTestApplier(t *testing.T, artifacts, installRoot string, runner Runner) *Applier {
	t.Helper()
	applier, err := NewApplier(ApplierOptions{
		ArtifactsRoot:   artifacts,
		InstallRoot:     installRoot,
		ObserveTimeout:  50 * time.Millisecond,
		ObserveInterval: -1,
		RollbackTimeout: time.Second,
	}, runner, nil)
	if err != nil {
		t.Fatalf("NewApplier: %v", err)
	}
	return applier
}

func newDeployerTestPaths(t *testing.T) (string, string) {
	t.Helper()
	_, artifacts, installRoot := newDeployerTestWorkspace(t)
	return artifacts, installRoot
}

func newDeployerTestWorkspace(t *testing.T) (string, string, string) {
	t.Helper()
	base := t.TempDir()
	artifacts := filepath.Join(base, "artifacts")
	installRoot := filepath.Join(base, "install")
	mustMkdir(t, artifacts)
	return base, artifacts, installRoot
}

func newTimeoutTestApplier(
	t *testing.T,
	artifacts string,
	installRoot string,
	runner Runner,
	observeTimeout time.Duration,
	observeInterval time.Duration,
) *Applier {
	t.Helper()
	applier, err := NewApplier(ApplierOptions{
		ArtifactsRoot:   artifacts,
		InstallRoot:     installRoot,
		ObserveTimeout:  observeTimeout,
		ObserveInterval: observeInterval,
		RollbackTimeout: time.Second,
	}, runner, nil)
	if err != nil {
		t.Fatalf("NewApplier: %v", err)
	}
	return applier
}

type statusReaderFunc func(context.Context) (ObservedState, error)

func (f statusReaderFunc) Status(ctx context.Context) (ObservedState, error) {
	return f(ctx)
}

type cancelOnStatusRunner struct {
	*fakeRunner
	cancel context.CancelFunc
}

func (r *cancelOnStatusRunner) StatusReader() StatusReader {
	return statusReaderFunc(func(ctx context.Context) (ObservedState, error) {
		r.cancel()
		return ObservedState{}, ctx.Err()
	})
}

func writeValidArtifacts(t *testing.T, artifacts string) (Request, []byte, []byte) {
	t.Helper()
	configBytes := []byte("server { listen 8080; }\n")
	packBytes := []byte("WAF_PACK-test-pack\n")
	configPath := filepath.Join(artifacts, "config.conf")
	packPath := filepath.Join(artifacts, "pack.pack")
	mustWriteFile(t, configPath, configBytes, 0o600)
	mustWriteFile(t, packPath, packBytes, 0o600)
	return Request{
		Generation:   42,
		ConfigPath:   configPath,
		ConfigSHA256: sha256ForBytes(configBytes),
		PackPath:     packPath,
		PackID:       sha256ForBytes(packBytes),
		ApplyID:      "apply_01jtest",
	}, configBytes, packBytes
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
}

func mustWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir parent for %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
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

func assertFileHash(t *testing.T, path, want string) {
	t.Helper()
	got := sha256ForBytes(mustReadFile(t, path))
	if got != want {
		t.Fatalf("%s sha256 = %s, want %s", path, got, want)
	}
}
