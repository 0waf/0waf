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

type fakeEventRetentionAdmin struct {
	mu         sync.Mutex
	status     config.EventRetentionConfig
	statusErr  error
	applyCalls []config.EventRetentionConfig
	applyErr   error
}

func (f *fakeEventRetentionAdmin) RetentionStatus(
	context.Context,
) (config.EventRetentionConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return config.EventRetentionConfig{}, f.statusErr
	}
	return f.status, nil
}

func (f *fakeEventRetentionAdmin) ApplyRetention(
	_ context.Context,
	cfg config.EventRetentionConfig,
) (config.EventRetentionConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls = append(f.applyCalls, cfg)
	if f.applyErr != nil {
		return config.EventRetentionConfig{}, f.applyErr
	}
	f.status = cfg
	return cfg, nil
}

func (f *fakeEventRetentionAdmin) applyCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.applyCalls)
}

func (f *fakeEventRetentionAdmin) lastApply() config.EventRetentionConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applyCalls) == 0 {
		return config.EventRetentionConfig{}
	}
	return f.applyCalls[len(f.applyCalls)-1]
}

func TestEventRetentionAPIGetPutResetAndValidation(t *testing.T) {
	baseline := config.EventRetentionConfig{
		RetentionDays:        30,
		ArchiveRetentionDays: 180,
	}
	admin := &fakeEventRetentionAdmin{status: baseline}
	env := newTestAPIEnv(t, func(o *Options) {
		o.EventRetention = EventRetentionOptions{
			Baseline: baseline,
			Admin:    admin,
		}
	})

	resp, body := doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/retention",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET retention = %d, body=%s", resp.StatusCode, body)
	}
	var got eventRetentionResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode GET retention: %v", err)
	}
	if got.Source != "config" || got.HasOverride || got.Config != baseline ||
		got.Baseline != baseline || !got.Runtime.Available ||
		got.Runtime.RetentionDays != 30 ||
		got.Runtime.ArchiveRetentionDays != 180 {
		t.Fatalf("initial retention response = %+v", got)
	}

	candidate := config.EventRetentionConfig{
		RetentionDays:        7,
		ArchiveRetentionDays: 14,
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		string(mustMarshalJSON(t, candidate)),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT retention = %d, body=%s", resp.StatusCode, body)
	}
	var updated eventRetentionResponse
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("decode PUT retention: %v", err)
	}
	if updated.Source != "override" || !updated.HasOverride ||
		updated.Config != candidate || updated.UpdatedAt == "" ||
		updated.Runtime.RetentionDays != 7 ||
		updated.Runtime.ArchiveRetentionDays != 14 {
		t.Fatalf("updated retention response = %+v", updated)
	}
	if admin.applyCount() != 1 || admin.lastApply() != candidate {
		t.Fatalf("apply calls = %d, last = %+v", admin.applyCount(), admin.lastApply())
	}
	record, err := env.st.GetEventRetentionConfig(t.Context())
	if err != nil {
		t.Fatalf("GetEventRetentionConfig: %v", err)
	}
	if record.RetentionDays != 7 || record.ArchiveRetentionDays != 14 {
		t.Fatalf("stored retention = %+v", record)
	}

	auditPage, err := env.st.QueryAuditLogs(
		t.Context(),
		store.AuditQuery{Action: "event_retention.configure"},
	)
	if err != nil || len(auditPage.AuditLogs) != 1 {
		t.Fatalf("configure audit = %+v, %v", auditPage, err)
	}
	if auditPage.AuditLogs[0].ResourceType != "event_retention" ||
		auditPage.AuditLogs[0].ResourceID != "config" {
		t.Fatalf("configure audit entry = %+v", auditPage.AuditLogs[0])
	}

	for _, invalid := range []config.EventRetentionConfig{
		{RetentionDays: -1, ArchiveRetentionDays: 0},
		{RetentionDays: 30, ArchiveRetentionDays: 3651},
	} {
		resp, body = doJSONRequest(
			t,
			http.MethodPut,
			env.ts.URL+"/api/v1/events/retention",
			string(mustMarshalJSON(t, invalid)),
			nil,
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid PUT %+v = %d, body=%s", invalid, resp.StatusCode, body)
		}
	}
	if admin.applyCount() != 1 {
		t.Fatalf("invalid PUT invoked ApplyRetention: %d", admin.applyCount())
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		`{"retention_days":7}`,
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("partial PUT = %d, body=%s", resp.StatusCode, body)
	}
	if admin.applyCount() != 1 {
		t.Fatalf("partial PUT invoked ApplyRetention: %d", admin.applyCount())
	}

	admin.applyErr = &syslogfwd.AdminError{Detail: "retention rejected"}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		string(mustMarshalJSON(t, baseline)),
		nil,
	)
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), "retention rejected") {
		t.Fatalf("apply failure = %d, body=%s", resp.StatusCode, body)
	}
	admin.applyErr = nil
	if record, err := env.st.GetEventRetentionConfig(t.Context()); err != nil ||
		record.RetentionDays != 7 {
		t.Fatalf("apply failure changed stored override: %+v, %v", record, err)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/events/retention",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE retention = %d, body=%s", resp.StatusCode, body)
	}
	var reset eventRetentionResponse
	if err := json.Unmarshal(body, &reset); err != nil {
		t.Fatalf("decode DELETE retention: %v", err)
	}
	if reset.Source != "config" || reset.HasOverride ||
		reset.Config != baseline || reset.Baseline != baseline {
		t.Fatalf("reset retention response = %+v", reset)
	}
	if admin.lastApply() != baseline {
		t.Fatalf("reset did not apply baseline: %+v", admin.lastApply())
	}
	if _, err := env.st.GetEventRetentionConfig(t.Context()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("override still exists after reset: %v", err)
	}
	auditPage, err = env.st.QueryAuditLogs(
		t.Context(),
		store.AuditQuery{Action: "event_retention.reset"},
	)
	if err != nil || len(auditPage.AuditLogs) != 1 {
		t.Fatalf("reset audit = %+v, %v", auditPage, err)
	}
}

func TestEventRetentionAPIUnavailableRuntimeAndInvalidOverride(t *testing.T) {
	baseline := config.EventRetentionConfig{
		RetentionDays:        30,
		ArchiveRetentionDays: 180,
	}
	env := newTestAPIEnv(t, func(o *Options) {
		o.EventRetention = EventRetentionOptions{Baseline: baseline}
	})
	resp, body := doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/retention",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET without admin = %d, body=%s", resp.StatusCode, body)
	}
	var got eventRetentionResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.Runtime.Available || got.Source != "config" ||
		got.Config != baseline || got.Runtime.LastError == "" {
		t.Fatalf("response without admin = %+v", got)
	}
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		bodyText := ""
		if method == http.MethodPut {
			bodyText = string(mustMarshalJSON(t, baseline))
		}
		resp, body = doJSONRequest(
			t,
			method,
			env.ts.URL+"/api/v1/events/retention",
			bodyText,
			nil,
		)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s without admin = %d, body=%s", method, resp.StatusCode, body)
		}
	}

	admin := &fakeEventRetentionAdmin{
		status:    baseline,
		statusErr: syslogfwd.ErrAdminUnavailable,
	}
	env2 := newTestAPIEnv(t, func(o *Options) {
		o.EventRetention = EventRetentionOptions{Baseline: baseline, Admin: admin}
		o.Now = func() time.Time { return time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC) }
	})
	if _, err := env2.st.SaveEventRetentionConfig(t.Context(), 4000, 14, ""); err != nil {
		t.Fatalf("seed invalid override: %v", err)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env2.ts.URL+"/api/v1/events/retention",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET invalid override = %d, body=%s", resp.StatusCode, body)
	}
	var invalid eventRetentionResponse
	if err := json.Unmarshal(body, &invalid); err != nil {
		t.Fatalf("decode invalid override response: %v", err)
	}
	if invalid.Source != "override_invalid" || !invalid.HasOverride ||
		invalid.OverrideError == "" || invalid.Config != baseline ||
		invalid.Runtime.Available || invalid.Runtime.LastError == "" {
		t.Fatalf("invalid override response = %+v", invalid)
	}
}

func TestEventRetentionAndArchivesRequireSessionAndCSRF(t *testing.T) {
	baseline := config.EventRetentionConfig{
		RetentionDays:        30,
		ArchiveRetentionDays: 180,
	}
	admin := &fakeEventRetentionAdmin{status: baseline}
	root := t.TempDir()
	writeAPIArchiveFixture(t, root, "site_a", "20261222.jsonl.zst", []byte("zst"))
	env := newTestAPIEnv(t, func(o *Options) {
		o.Events.ArchiveDir = root
		o.EventRetention = EventRetentionOptions{Baseline: baseline, Admin: admin}
		o.Auth = AuthOptions{
			Enabled:           true,
			AdminUsername:     "admin",
			PasswordHash:      testArgonHash(t, "retention-pass"),
			SessionTTL:        time.Hour,
			CookieSecure:      false,
			MaxFailedAttempts: 3,
			LockoutDuration:   5 * time.Minute,
		}
	})

	for _, path := range []string{
		"/api/v1/events/retention",
		"/api/v1/events/archives",
	} {
		resp, body := doAPIRequest(t, http.MethodGet, env.ts.URL+path, "", nil, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d, body=%s", path, resp.StatusCode, body)
		}
	}
	resp, body := doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		string(mustMarshalJSON(t, baseline)),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PUT retention = %d, body=%s", resp.StatusCode, body)
	}

	cookie, session := loginAs(t, env.ts.URL, "admin", "retention-pass")
	resp, body = doAPIRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/events/archives",
		"",
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET archives = %d, body=%s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		string(mustMarshalJSON(t, baseline)),
		cookie,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("PUT retention without CSRF = %d, body=%s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/events/retention",
		string(mustMarshalJSON(t, baseline)),
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT retention with CSRF = %d, body=%s", resp.StatusCode, body)
	}
	resp, body = doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/events/retention",
		"",
		cookie,
		session.CSRFToken,
		nil,
	)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST retention = %d, body=%s", resp.StatusCode, body)
	}
}
