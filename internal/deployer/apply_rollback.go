package deployer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

type activeState struct {
	data  []byte
	mode  fs.FileMode
	sites []siteConfigState
}

type siteConfigState struct {
	name string
	data []byte
	mode fs.FileMode
}

type rollbackTiming uint8

const (
	rollbackNone rollbackTiming = iota
	rollbackBeforeReload
	rollbackAfterReload
)

var errNoPreviousActiveAfterReload = errors.New(
	"candidate active.conf was reloaded but no previous active.conf baseline exists; runtime left on candidate configuration",
)

func readActiveState(
	path string,
	sitesDir string,
	maxBytes int64,
) (*activeState, error) {
	sites, err := readSiteConfigStates(sitesDir, maxBytes)
	if err != nil {
		return nil, err
	}
	var state *activeState
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if len(sites) == 0 {
			return nil, nil
		}
		state = &activeState{mode: artifactFileMode}
	} else {
		if err != nil {
			return nil, fmt.Errorf("inspect previous active.conf: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("previous active.conf: %w", errArtifactSymlink)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("previous active.conf: %w", errArtifactNotRegular)
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("previous active.conf: %w", errArtifactTooLarge)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read previous active.conf: %w", err)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("previous active.conf: %w", errArtifactTooLarge)
		}
		mode := info.Mode().Perm()
		if mode == 0 {
			mode = artifactFileMode
		}
		state = &activeState{data: data, mode: mode}
	}
	state.sites = sites
	return state, nil
}

func (a *Applier) rollback(
	previous *activeState,
	certTxn *certificateTransaction,
	timing rollbackTiming,
) (bool, error) {
	if timing == rollbackAfterReload && (previous == nil || len(previous.data) == 0) {
		certTxn.retainInstalled()
		return false, errNoPreviousActiveAfterReload
	}

	ctx := context.Background()
	if a.opts.RollbackTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.opts.RollbackTimeout)
		defer cancel()
	}

	var errs []error
	if certTxn != nil {
		if err := certTxn.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore previous certificates: %w", err))
		}
	}

	var previousSites []siteConfigState
	if previous != nil {
		previousSites = previous.sites
	}
	if err := restoreLiveSiteConfigs(a.sitesConfigDir(), previousSites); err != nil {
		errs = append(errs, fmt.Errorf("restore previous site configs: %w", err))
	}

	activeRolledBack := false
	if previous == nil || len(previous.data) == 0 {
		if err := os.Remove(a.activeConfigPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove candidate active.conf: %w", err))
		}
	} else {
		if err := writeFileAtomic(a.activeConfigPath(), previous.data, previous.mode); err != nil {
			errs = append(errs, fmt.Errorf("restore previous active.conf: %w", err))
		} else if err := a.runner.Reload(ctx); err != nil {
			errs = append(errs, fmt.Errorf("reload previous active.conf: %w", err))
		} else {
			activeRolledBack = true
		}
	}
	if len(errs) > 0 {
		return false, errors.Join(errs...)
	}
	return activeRolledBack, nil
}

func (a *Applier) failAndRollback(
	previous *activeState,
	certTxn *certificateTransaction,
	result ApplyResult,
	code string,
	detail string,
	timing rollbackTiming,
	cause error,
) (ApplyResult, error) {
	rolledBack, rollbackErr := a.rollback(previous, certTxn, timing)
	result.State = StateFailed
	result.ErrorCode = code
	result.Detail = detail
	result.RolledBack = rolledBack

	if rollbackErr != nil {
		result.ErrorCode = ErrorCodeRollbackFailed
		result.Detail = fmt.Sprintf("%s; rollback failed: %v", detail, rollbackErr)
		return result, errors.Join(cause, fmt.Errorf("rollback previous active.conf: %w", rollbackErr))
	}
	if rolledBack {
		result.Detail += "; previous active.conf restored and reloaded"
	} else {
		result.Detail += "; no previous active.conf to restore"
	}
	return result, cause
}
