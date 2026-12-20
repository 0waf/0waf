package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/0waf/0waf/internal/deployer"
)

func TestSystemDeployerDriftUsesLatestApplyRecord(t *testing.T) {
	t.Parallel()
	var observed deployer.ObservedState
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(observed)
	}))
	t.Cleanup(statusServer.Close)

	env := newTestAPIEnv(t, func(options *Options) {
		options.DeployerStatus.URL = statusServer.URL + "/__waf/status"
	})

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/deployer", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET system deployer = %d, body = %s", resp.StatusCode, body)
	}
	initial := decodeJSON[deployerDetailResponse](t, body)
	if initial.Drift.State != deployerDriftUnknown ||
		initial.Drift.Reason != deployerDriftReasonNoActiveConfig {
		t.Fatalf("initial drift = %+v", initial.Drift)
	}

	seedTestListener(t, env.st, "listener_drift", 18080)
	_, _ = createSiteAPI(t, env, "drift.example", "listener_drift", "drift.example")
	active, err := env.st.LatestApplyRecord(t.Context())
	if err != nil {
		t.Fatalf("LatestApplyRecord: %v", err)
	}
	requestsBefore := env.deployer.requestCount()

	observed = deployer.ObservedState{
		ConfigSHA256: active.ConfigSHA256,
		PackID:       active.PackSHA256,
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/deployer", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET system deployer in sync = %d", resp.StatusCode)
	}
	inSync := decodeJSON[deployerDetailResponse](t, body)
	if inSync.Drift.State != deployerDriftInSync ||
		inSync.Drift.ActiveApplyID != active.ID ||
		inSync.Drift.ActiveConfigSHA256 != active.ConfigSHA256 ||
		inSync.Drift.ObservedConfigSHA256 != active.ConfigSHA256 {
		t.Fatalf("in-sync drift = %+v", inSync.Drift)
	}
	status := fetchSystemStatus(t, env.ts)
	if status.Deployer.Drift.State != deployerDriftInSync {
		t.Fatalf("system status drift = %+v", status.Deployer.Drift)
	}

	observed.ConfigSHA256 = "sha256:drifted-config"
	observed.PackID = active.PackSHA256
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/deployer", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET system deployer drifted = %d", resp.StatusCode)
	}
	drifted := decodeJSON[deployerDetailResponse](t, body)
	if drifted.Drift.State != deployerDriftDrifted ||
		drifted.Drift.Reason != deployerDriftReasonConfigMismatch {
		t.Fatalf("config drift = %+v", drifted.Drift)
	}

	observed.ConfigSHA256 = active.ConfigSHA256
	observed.PackID = "sha256:drifted-pack"
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/system/deployer", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET system deployer pack drift = %d", resp.StatusCode)
	}
	packDrift := decodeJSON[deployerDetailResponse](t, body)
	if packDrift.Drift.State != deployerDriftDrifted ||
		packDrift.Drift.Reason != deployerDriftReasonPackMismatch {
		t.Fatalf("pack drift = %+v", packDrift.Drift)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatalf("drift inspection called deployer apply: %d -> %d",
			requestsBefore, env.deployer.requestCount())
	}
}
