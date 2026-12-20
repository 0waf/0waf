package deployer

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func (a *Applier) observe(
	ctx context.Context,
	req Request,
	expectedPackIDs []string,
) (ObservedState, error) {
	reader := a.runner.StatusReader()
	if reader == nil {
		return ObservedState{}, errors.New("runner did not provide a status reader")
	}

	observeCtx := ctx
	if a.opts.ObserveTimeout > 0 {
		var cancel context.CancelFunc
		observeCtx, cancel = context.WithTimeout(ctx, a.opts.ObserveTimeout)
		defer cancel()
	}

	if a.opts.ObserveInterval < 0 {
		observed, err := reader.Status(observeCtx)
		if err != nil {
			return observed, fmt.Errorf("read observed state: %w", err)
		}
		if !matchesDesired(observed, req, expectedPackIDs) {
			return observed, fmt.Errorf("%w: config %q pack %q",
				errObservedMismatch, observed.ConfigSHA256, observed.PackID)
		}
		return normalizeObservedPackID(observed, req, expectedPackIDs), nil
	}

	ticker := time.NewTicker(a.opts.ObserveInterval)
	defer ticker.Stop()

	var (
		last            ObservedState
		lastErr         error
		lastMismatchErr error
	)
	for {
		observed, err := reader.Status(observeCtx)
		if err != nil {
			lastErr = fmt.Errorf("read observed state: %w", err)
		} else {
			last = observed
			if matchesDesired(observed, req, expectedPackIDs) {
				return normalizeObservedPackID(observed, req, expectedPackIDs), nil
			}
			lastMismatchErr = fmt.Errorf("%w: config %q pack %q",
				errObservedMismatch, observed.ConfigSHA256, observed.PackID)
			lastErr = lastMismatchErr
		}

		select {
		case <-observeCtx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				if lastErr != nil {
					return last, fmt.Errorf("observe canceled: %w",
						errors.Join(ctx.Err(), lastErr))
				}
				return last, ctx.Err()
			}
			if lastMismatchErr != nil {
				return last, fmt.Errorf("%w while waiting for reload: %w",
					errObservedMismatch, lastMismatchErr)
			}
			if lastErr == nil {
				lastErr = observeCtx.Err()
			}
			return last, fmt.Errorf("observed state unavailable after %s: %w",
				a.opts.ObserveTimeout, errors.Join(lastErr, observeCtx.Err()))
		case <-ticker.C:
		}
	}
}

func matchesDesired(observed ObservedState, req Request, expectedPackIDs []string) bool {
	if observed.ConfigSHA256 != req.ConfigSHA256 {
		return false
	}
	for _, packID := range expectedPackIDs {
		if observed.PackID == packID {
			return true
		}
	}
	return false
}

func normalizeObservedPackID(
	observed ObservedState,
	req Request,
	expectedPackIDs []string,
) ObservedState {
	if observed.PackID == req.PackID {
		return observed
	}
	for _, packID := range expectedPackIDs {
		if packID == observed.PackID {
			observed.PackID = req.PackID
			break
		}
	}
	return observed
}
