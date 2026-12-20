package deployer

import (
	"context"
	"fmt"
	"os"
	"sync"
)

type fakeRunner struct {
	mu sync.Mutex

	testErr        error
	reloadErrs     []error
	statusErrs     []error
	statusErr      error
	statusQueue    []ObservedState
	statusOverride *ObservedState

	desired      ObservedState
	lastTest     TestRequest
	events       []string
	testCalls    int
	reloadCalls  int
	observeCalls int
}

func (f *fakeRunner) Test(ctx context.Context, req TestRequest) error {
	f.mu.Lock()
	f.testCalls++
	f.events = append(f.events, "test")
	f.lastTest = req
	f.desired = ObservedState{
		ConfigSHA256: req.ConfigSHA256,
		PackID:       req.PackID,
	}
	err := f.testErr
	f.mu.Unlock()

	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Stat(req.ConfigPath); err != nil {
		return fmt.Errorf("staged config is unavailable: %w", err)
	}
	if _, err := os.Stat(req.PackPath); err != nil {
		return fmt.Errorf("staged pack is unavailable: %w", err)
	}
	if req.Prefix == "" || req.ActiveConfigPath == "" || req.InstallRoot == "" {
		return fmt.Errorf("test request is missing deployer paths: %+v", req)
	}
	return nil
}

func (f *fakeRunner) Reload(ctx context.Context) error {
	f.mu.Lock()
	f.reloadCalls++
	f.events = append(f.events, "reload")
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

func (f *fakeRunner) StatusReader() StatusReader {
	return &fakeStatusReader{runner: f}
}

func (f *fakeRunner) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.testCalls, f.reloadCalls, f.observeCalls
}

func (f *fakeRunner) eventLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

type fakeStatusReader struct {
	runner *fakeRunner
}

func (r *fakeStatusReader) Status(ctx context.Context) (ObservedState, error) {
	f := r.runner
	f.mu.Lock()
	f.observeCalls++
	var (
		observed ObservedState
		err      error
	)
	switch {
	case f.statusErr != nil:
		err = f.statusErr
	case len(f.statusErrs) > 0:
		err = f.statusErrs[0]
		f.statusErrs = f.statusErrs[1:]
	case len(f.statusQueue) > 0:
		observed = f.statusQueue[0]
		f.statusQueue = f.statusQueue[1:]
	case f.statusOverride != nil:
		observed = *f.statusOverride
	default:
		observed = f.desired
	}
	f.mu.Unlock()

	if err != nil {
		return observed, err
	}
	if err := ctx.Err(); err != nil {
		return observed, err
	}
	return observed, nil
}
