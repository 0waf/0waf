package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

const (
	deployerDriftInSync      = "in_sync"
	deployerDriftPropagating = "propagating"
	deployerDriftDrifted     = "drifted"
	deployerDriftUnknown     = "unknown"
)

const (
	deployerDriftReasonStatusUnconfigured    = "status_unconfigured"
	deployerDriftReasonStatusInvalid         = "status_invalid"
	deployerDriftReasonNoActiveConfig        = "no_active_config"
	deployerDriftReasonActiveLookupFailed    = "active_config_lookup_failed"
	deployerDriftReasonStatusUnavailable     = "status_unavailable"
	deployerDriftReasonDeployerApplying      = "deployer_applying"
	deployerDriftReasonConfigMismatch        = "config_mismatch"
	deployerDriftReasonPackMismatch          = "pack_mismatch"
	deployerDriftReasonConfigAndPackMismatch = "config_and_pack_mismatch"
)

type deployerDriftSummaryResponse struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type deployerDriftResponse struct {
	State                string `json:"state"`
	Reason               string `json:"reason,omitempty"`
	Detail               string `json:"detail"`
	ObservedConfigSHA256 string `json:"observed_config_sha256"`
	ObservedPackID       string `json:"observed_pack_id"`
	ActiveApplyID        string `json:"active_apply_id"`
	ActiveConfigSHA256   string `json:"active_config_sha256"`
	ActivePackSHA256     string `json:"active_pack_sha256"`
	CheckedAt            string `json:"checked_at"`
}

type deployerDetailResponse struct {
	Transport string                `json:"transport"`
	Status    string                `json:"status"`
	Applying  bool                  `json:"applying"`
	Detail    string                `json:"detail,omitempty"`
	Drift     deployerDriftResponse `json:"drift"`
}

func (a *API) handleSystemDeployer(w http.ResponseWriter, r *http.Request) {
	status, drift := a.inspectDeployer(r.Context())
	a.writeJSON(w, http.StatusOK, deployerDetailResponse{
		Transport: status.Transport,
		Status:    status.Status,
		Applying:  status.Applying,
		Detail:    status.Detail,
		Drift:     drift,
	})
}

func (a *API) inspectDeployer(
	ctx context.Context,
) (deployerStatusResponse, deployerDriftResponse) {
	status := a.deployerStatus(ctx)
	return status, a.evaluateDeployerDrift(ctx, status.Applying)
}

// evaluateDeployerDrift compares the latest successful apply with observed
// NGINX status. It is strictly read-only.
func (a *API) evaluateDeployerDrift(
	ctx context.Context,
	applying bool,
) deployerDriftResponse {
	drift := deployerDriftResponse{
		State:     deployerDriftUnknown,
		CheckedAt: a.utcNowNano(),
	}

	active, err := a.store.LatestApplyRecord(ctx)
	switch {
	case err == nil:
		drift.ActiveApplyID = active.ID
		drift.ActiveConfigSHA256 = active.ConfigSHA256
		drift.ActivePackSHA256 = active.PackSHA256
	case errors.Is(err, store.ErrNotFound):
		active = store.ApplyRecord{}
	default:
		drift.Reason = deployerDriftReasonActiveLookupFailed
		drift.Detail = "could not read the latest active configuration"
		a.logger.Error("read latest apply record for drift", "error", err)
		return drift
	}

	if !a.monitor.statusConfigured {
		drift.Reason = deployerDriftReasonStatusUnconfigured
		drift.Detail = "NGINX status reader is not configured (deployer.status_url is empty); runtime drift is unknown"
		return drift
	}
	if a.monitor.statusReaderErr != nil {
		drift.Reason = deployerDriftReasonStatusInvalid
		drift.Detail = "NGINX status reader configuration is invalid: " + a.monitor.statusReaderErr.Error()
		return drift
	}
	if a.monitor.statusReader == nil {
		drift.Reason = deployerDriftReasonStatusUnavailable
		drift.Detail = "NGINX status reader is not configured; runtime drift is unknown"
		return drift
	}
	if applying {
		drift.State = deployerDriftPropagating
		drift.Reason = deployerDriftReasonDeployerApplying
		drift.Detail = "local deployer is applying a configuration; runtime state is propagating"
		return drift
	}
	if active.ID == "" {
		drift.Reason = deployerDriftReasonNoActiveConfig
		drift.Detail = "no active configuration has been applied yet; runtime drift is unknown"
		return drift
	}

	statusCtx, cancel := context.WithTimeout(ctx, deployerStatusTimeout)
	defer cancel()
	observed, err := a.monitor.statusReader.Status(statusCtx)
	if err != nil {
		drift.Reason = deployerDriftReasonStatusUnavailable
		drift.Detail = "NGINX observed status is unavailable or invalid: " + err.Error()
		return drift
	}
	drift.ObservedConfigSHA256 = observed.ConfigSHA256
	drift.ObservedPackID = observed.PackID

	configMatches := observed.ConfigSHA256 != "" &&
		observed.ConfigSHA256 == active.ConfigSHA256
	packMatches := deployer.PackIdentityMatches(
		active.PackPath,
		active.PackSHA256,
		observed.PackID,
	)
	if configMatches && packMatches {
		drift.State = deployerDriftInSync
		drift.Detail = fmt.Sprintf(
			"observed runtime config and pack match active apply %s",
			active.ID,
		)
		return drift
	}

	drift.State = deployerDriftDrifted
	switch {
	case !configMatches && !packMatches:
		drift.Reason = deployerDriftReasonConfigAndPackMismatch
		drift.Detail = fmt.Sprintf(
			"observed config %q and pack %q differ from active apply %s (config %q, pack %q)",
			observed.ConfigSHA256,
			observed.PackID,
			active.ID,
			active.ConfigSHA256,
			active.PackSHA256,
		)
	case !configMatches:
		drift.Reason = deployerDriftReasonConfigMismatch
		drift.Detail = fmt.Sprintf(
			"observed config %q differs from active apply %s config %q",
			observed.ConfigSHA256,
			active.ID,
			active.ConfigSHA256,
		)
	default:
		drift.Reason = deployerDriftReasonPackMismatch
		drift.Detail = fmt.Sprintf(
			"observed pack %q differs from active apply %s pack %q",
			observed.PackID,
			active.ID,
			active.PackSHA256,
		)
	}
	return drift
}
