package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/syslogfwd"
)

type fakeSyslogAdmin struct {
	mu         sync.Mutex
	status     syslogfwd.RuntimeStatus
	statusErr  error
	applyCalls []config.SyslogConfig
	applyErr   error
	testAt     time.Time
	testErr    error
}

func (f *fakeSyslogAdmin) Status(context.Context) (syslogfwd.RuntimeStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return syslogfwd.RuntimeStatus{}, f.statusErr
	}
	status := f.status
	status.Available = true
	return status, nil
}

func (f *fakeSyslogAdmin) Apply(
	_ context.Context,
	cfg config.SyslogConfig,
) (syslogfwd.RuntimeStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls = append(f.applyCalls, cfg)
	if f.applyErr != nil {
		return syslogfwd.RuntimeStatus{}, f.applyErr
	}
	status := f.status
	status.Available = true
	status.Enabled = cfg.Enabled
	status.Transport = cfg.Transport
	status.Address = cfg.Address
	status.TLSInsecureSkipVerify = cfg.TLS.InsecureSkipVerify
	status.Lanes.Events.Enabled = cfg.Enabled && cfg.Sources.Events
	status.Lanes.Audit.Enabled = cfg.Enabled && cfg.Sources.Audit
	status.Lanes.Ops.Enabled = cfg.Enabled && cfg.Sources.Ops.Enabled
	f.status = status
	return status, nil
}

func (f *fakeSyslogAdmin) Test(context.Context) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.testErr != nil {
		return time.Time{}, f.testErr
	}
	if f.testAt.IsZero() {
		f.testAt = time.Date(2026, 12, 21, 8, 0, 0, 123, time.UTC)
	}
	return f.testAt, nil
}

func (f *fakeSyslogAdmin) applyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applyCalls)
}

func (f *fakeSyslogAdmin) lastApply() config.SyslogConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applyCalls) == 0 {
		return config.SyslogConfig{}
	}
	return f.applyCalls[len(f.applyCalls)-1]
}

func TestSyslogAPIGetPutResetAndDefaults(t *testing.T) {
	baseline := config.DefaultSyslogConfig()
	baseline.Enabled = true
	baseline.Transport = "tcp"
	baseline.Address = "baseline.example:514"
	admin := &fakeSyslogAdmin{
		status: syslogfwd.RuntimeStatus{
			Enabled:   true,
			Connected: true,
			Transport: "tcp",
			Address:   "baseline.example:514",
		},
	}
	env := newTestAPIEnv(t, func(o *Options) {
		o.Syslog = SyslogOptions{Baseline: baseline, Admin: admin}
	})

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/syslog", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET syslog = %d, body=%s", resp.StatusCode, body)
	}
	var got syslogResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if got.Source != "config" || got.HasOverride || got.Config != baseline {
		t.Fatalf("unexpected initial GET response: %+v", got)
	}
	if got.Runtime.Transport != "tcp" || got.Runtime.Address != "baseline.example:514" {
		t.Fatalf("unexpected runtime: %+v", got.Runtime)
	}

	candidate := baseline
	candidate.Address = "override.example:6514"
	candidate.Transport = "tls"
	candidate.Sources.Audit = true
	candidate.Sources.Ops.Enabled = true
	candidate.TLS.InsecureSkipVerify = true
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/syslog",
		string(mustMarshalJSON(t, candidate)),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT syslog = %d, body=%s", resp.StatusCode, body)
	}
	var updated syslogResponse
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("decode PUT response: %v", err)
	}
	if updated.Source != "override" || !updated.HasOverride || updated.Config != candidate {
		t.Fatalf("unexpected PUT response: %+v", updated)
	}
	if admin.applyCount() != 1 || admin.lastApply() != candidate {
		t.Fatalf("apply calls = %d, last = %+v", admin.applyCount(), admin.lastApply())
	}
	record, err := env.st.GetSyslogConfig(t.Context())
	if err != nil {
		t.Fatalf("GetSyslogConfig: %v", err)
	}
	var stored config.SyslogConfig
	if err := json.Unmarshal([]byte(record.ConfigJSON), &stored); err != nil {
		t.Fatalf("decode stored config: %v", err)
	}
	if stored != candidate {
		t.Fatalf("stored config = %+v", stored)
	}

	auditPage, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Action: "syslog.configure"})
	if err != nil || len(auditPage.AuditLogs) != 1 {
		t.Fatalf("audit query = %+v, %v", auditPage, err)
	}
	if strings.Contains(string(auditPage.AuditLogs[0].Detail), "override.example") ||
		strings.Contains(string(auditPage.AuditLogs[0].Detail), ".key") {
		t.Fatalf("audit detail leaked address/path: %s", auditPage.AuditLogs[0].Detail)
	}

	// Invalid config does not apply or overwrite.
	invalid := candidate
	invalid.Transport = "tcp"
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/syslog",
		string(mustMarshalJSON(t, invalid)),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status = %d, body=%s", resp.StatusCode, body)
	}
	if admin.applyCount() != 1 {
		t.Fatalf("invalid config invoked Apply: %d", admin.applyCount())
	}

	// Apply failure returns 422 and leaves persistence unchanged.
	admin.applyErr = &syslogfwd.AdminError{Detail: "TLS file missing"}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/syslog",
		string(mustMarshalJSON(t, baseline)),
		nil,
	)
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "TLS file missing") {
		t.Fatalf("apply failure = %d, body=%s", resp.StatusCode, body)
	}
	admin.applyErr = nil

	resp, body = doJSONRequest(t, http.MethodDelete, env.ts.URL+"/api/v1/syslog", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE syslog = %d, body=%s", resp.StatusCode, body)
	}
	var reset syslogResponse
	if err := json.Unmarshal(body, &reset); err != nil {
		t.Fatalf("decode DELETE response: %v", err)
	}
	if reset.Source != "config" || reset.HasOverride || reset.Config != baseline {
		t.Fatalf("unexpected DELETE response: %+v", reset)
	}
	if admin.lastApply() != baseline {
		t.Fatalf("reset did not apply baseline: %+v", admin.lastApply())
	}
	if _, err := env.st.GetSyslogConfig(t.Context()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("override still exists after reset: %v", err)
	}
}

func TestSyslogAPITestAndSystemStatus(t *testing.T) {
	baseline := config.DefaultSyslogConfig()
	baseline.Enabled = true
	baseline.Transport = "tcp"
	baseline.Address = "siem.example:514"
	admin := &fakeSyslogAdmin{
		status: syslogfwd.RuntimeStatus{
			Enabled:   true,
			Connected: true,
			Transport: "tcp",
			Address:   "siem.example:514",
		},
	}
	env := newTestAPIEnv(t, func(o *Options) {
		o.Syslog = SyslogOptions{Baseline: baseline, Admin: admin}
	})

	resp, body := doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/syslog/test", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST test = %d, body=%s", resp.StatusCode, body)
	}
	var result syslogTestResponse
	if err := json.Unmarshal(body, &result); err != nil || !result.OK || result.TestedAt == "" {
		t.Fatalf("unexpected test result: %+v, %v", result, err)
	}
	// Immediate second request is rate limited.
	resp, _ = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/syslog/test", "", nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second test status = %d", resp.StatusCode)
	}
	env.clock.Advance(2 * time.Second)
	admin.testErr = syslogfwd.ErrDisabled
	resp, body = doJSONRequest(t, http.MethodPost, env.ts.URL+"/api/v1/syslog/test", "", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("disabled test status = %d, body=%s", resp.StatusCode, body)
	}

	status := fetchSystemStatus(t, env.ts)
	if status.Syslog.Status != "ok" ||
		!status.Syslog.Enabled ||
		!status.Syslog.Connected ||
		!status.Syslog.Configured {
		t.Fatalf("unexpected system syslog status: %+v", status.Syslog)
	}

	admin.statusErr = syslogfwd.ErrAdminUnavailable
	status = fetchSystemStatus(t, env.ts)
	if status.Syslog.Status != "unavailable" || status.Status != "degraded" {
		t.Fatalf("expected unavailable/degraded: %+v overall=%s", status.Syslog, status.Status)
	}
}

func TestSyslogAPIDefaultDisabledStatus(t *testing.T) {
	env := newTestAPIEnv(t, nil)
	status := fetchSystemStatus(t, env.ts)
	if status.Syslog.Status != "disabled" || status.Syslog.Enabled {
		t.Fatalf("unexpected default status: %+v", status.Syslog)
	}
}

func TestSyslogAPIRejectsNginxLogFileOverride(t *testing.T) {
	baseline := config.DefaultSyslogConfig()
	admin := &fakeSyslogAdmin{}
	env := newTestAPIEnv(t, func(o *Options) {
		o.Syslog = SyslogOptions{Baseline: baseline, Admin: admin}
	})

	candidate := baseline
	candidate.Sources.Ops.NginxLogFile = "/etc/waf/cert-master.key"
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/syslog",
		string(mustMarshalJSON(t, candidate)),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(body), "nginx_log_file") {
		t.Fatalf("PUT nginx_log_file override = %d, body=%s", resp.StatusCode, body)
	}
	if admin.applyCount() != 0 {
		t.Fatalf("rejected nginx_log_file override applied %d times", admin.applyCount())
	}
	if _, err := env.st.GetSyslogConfig(t.Context()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rejected nginx_log_file override was persisted: %v", err)
	}
}
