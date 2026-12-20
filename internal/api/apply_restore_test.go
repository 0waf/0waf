package api

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/deployer"
)

func TestRestorePreviousActiveConfirmsPackAndTracksApplying(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	_, _ = createListenerAPI(t, env, 18080)

	a := &API{
		store:  env.st,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now:    env.clock.Now,
		apply: applyCoordinator{
			artifactsRoot: env.artifactsRoot,
			installRoot:   env.installRoot,
			deployer:      env.deployer,
		},
	}
	if err := a.restorePreviousActive(t.Context()); err != nil {
		t.Fatalf("restorePreviousActive: %v", err)
	}
	if got := a.monitor.applying.Load(); got != 0 {
		t.Fatalf("deployerApplying after restore = %d, want 0", got)
	}

	env.deployer.response = func(req deployer.Request) (deployer.Response, error) {
		if got := a.monitor.applying.Load(); got != 1 {
			t.Errorf("deployerApplying during restore = %d, want 1", got)
		}
		return deployer.Response{
			Status:               string(deployer.StateActive),
			DesiredConfigSHA256:  req.ConfigSHA256,
			ObservedConfigSHA256: req.ConfigSHA256,
			ObservedPackID:       "sha256:" + strings.Repeat("0", 64),
		}, nil
	}
	if err := a.restorePreviousActive(t.Context()); err == nil {
		t.Fatal("restorePreviousActive accepted mismatched pack identity")
	}
	if got := a.monitor.applying.Load(); got != 0 {
		t.Fatalf("deployerApplying after failed restore = %d, want 0", got)
	}
}
