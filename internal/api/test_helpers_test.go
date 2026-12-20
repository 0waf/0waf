package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

type fakeDeployer struct {
	mu           sync.Mutex
	requests     []deployer.Request
	response     func(deployer.Request) (deployer.Response, error)
	availableErr error
}

func (f *fakeDeployer) Apply(
	_ context.Context,
	req deployer.Request,
) (deployer.Response, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	cb := f.response
	f.mu.Unlock()
	if cb != nil {
		return cb(req)
	}
	return activeFakeDeployerResponse(req), nil
}

func (f *fakeDeployer) Available(context.Context) error {
	return f.availableErr
}

func (f *fakeDeployer) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeDeployer) lastRequest() deployer.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		return deployer.Request{}
	}
	return f.requests[len(f.requests)-1]
}

func activeFakeDeployerResponse(req deployer.Request) deployer.Response {
	return deployer.Response{
		Status:               string(deployer.StateActive),
		DesiredConfigSHA256:  req.ConfigSHA256,
		DesiredPackID:        req.PackID,
		ObservedConfigSHA256: req.ConfigSHA256,
		ObservedPackID:       req.PackID,
		ApplyID:              req.ApplyID,
		Generation:           req.Generation,
	}
}

type testAPIClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testAPIClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testAPIClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type testAPIEnv struct {
	ts            *httptest.Server
	st            *store.Store
	deployer      *fakeDeployer
	clock         *testAPIClock
	artifactsRoot string
	installRoot   string
}

func newTestAPIEnv(
	t *testing.T,
	configure func(*Options),
) *testAPIEnv {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	base := t.TempDir()
	clock := &testAPIClock{now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	fake := &fakeDeployer{}
	options := Options{
		Now:         clock.Now,
		WAFEvalPath: writeTestWAFEval(t, ""),
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                fake,
		},
	}
	if configure != nil {
		configure(&options)
	}
	ts := httptest.NewServer(NewWithOptions(st, nil, options))
	t.Cleanup(ts.Close)
	return &testAPIEnv{
		ts:            ts,
		st:            st,
		deployer:      fake,
		clock:         clock,
		artifactsRoot: options.Apply.ArtifactsRoot,
		installRoot:   options.Apply.InstallRoot,
	}
}

func writeTestWAFEval(t *testing.T, output string) string {
	t.Helper()
	if output == "" {
		output = `{"ok":true,"action":"allow","status":0,"stage":0,"would_block":0,"internal_error":0,"allowlisted":0,"bypass_mask":0,"rule_id":"","family":"","field":"","confidence":0,"confidence_name":"","offset":0,"bytes_inspected":0,"bytes_forwarded_before_block":0,"decode_path":[]}`
	}
	path := filepath.Join(t.TempDir(), "waf-eval")
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.ReplaceAll(output, "'", "'\\''") + "'\nexit 0\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write test waf-eval: %v", err)
	}
	return path
}

func writeFailingTestWAFEval(t *testing.T, message string) string {
	t.Helper()
	output := fmt.Sprintf(`{"ok":false,"error":%q}`, message)
	path := filepath.Join(t.TempDir(), "waf-eval")
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.ReplaceAll(output, "'", "'\\''") + "'\nexit 2\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write failing test waf-eval: %v", err)
	}
	return path
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ts := httptest.NewServer(NewWithOptions(st, nil, Options{}))
	t.Cleanup(ts.Close)
	return ts
}

func seedTestListener(t *testing.T, st interface {
	CreateListener(context.Context, store.Listener) (store.Listener, error)
}, id string, port int) store.Listener {
	t.Helper()
	listener, err := st.CreateListener(context.Background(), store.Listener{
		ID:          id,
		BindAddress: "127.0.0.1",
		Port:        port,
		Protocol:    "http",
		CreatedAt:   "2026-12-15T09:00:00Z",
		UpdatedAt:   "2026-12-15T09:00:00Z",
	})
	if err != nil {
		t.Fatalf("CreateListener(%s): %v", id, err)
	}
	return listener
}

func testSiteConfigJSON(listenerID, host, upstream string) string {
	_ = upstream
	return fmt.Sprintf(`{
  "schema_version": 1,
  "listener_ids": [%q],
  "host": %q,
  "upstream": {
    "algorithm": "round_robin",
    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
  },
  "policy": {
    "mode": "observe",
    "fail_mode": "open",
    "waf": {"common": {"enabled": true, "block_level": "medium"}}
  }
}`, listenerID, host)
}

func mustMarshalJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	return data
}

func mustCreateListenerForCertTest(
	t *testing.T,
	env *certificateAPIEnv,
	input createListenerRequest,
) store.Listener {
	t.Helper()
	resp, body := doAPIRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		string(mustMarshalJSON(t, input)),
		nil,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create listener status = %d, body = %s", resp.StatusCode, body)
	}
	var listener store.Listener
	if err := json.Unmarshal(body, &listener); err != nil {
		t.Fatalf("decode listener: %v", err)
	}
	return listener
}

func siteCreateBody(t *testing.T, name, configJSON string) string {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		t.Fatalf("decode test site config: %v", err)
	}
	raw["name"] = name
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("encode test site create body: %v", err)
	}
	return string(data)
}

func doRequest(
	t *testing.T,
	method, url, body string,
	cookie *http.Cookie,
	csrf string,
	headers map[string]string,
) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set(csrfHeaderName, csrf)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func doJSONRequest(
	t *testing.T,
	method, url, body string,
	headers map[string]string,
) (*http.Response, []byte) {
	t.Helper()
	return doRequest(t, method, url, body, nil, "", headers)
}

func readRuleFixturePackage(t *testing.T) ([]byte, ruledata.Catalog) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "rules", "testdata", "rule-package.json"))
	if err != nil {
		t.Fatalf("read rule package fixture: %v", err)
	}
	catalog, err := ruledata.ParseRulePackageJSON(data)
	if err != nil {
		t.Fatalf("parse rule package fixture: %v", err)
	}
	return data, catalog
}

func importRuleFixture(t *testing.T, baseURL string) ruledata.Catalog {
	t.Helper()
	data, catalog := readRuleFixturePackage(t)
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		baseURL+"/api/v1/rule-catalog",
		string(data),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("import rule package fixture = %d, body = %s", resp.StatusCode, body)
	}
	return catalog
}

func fetchSystemStatus(t *testing.T, ts *httptest.Server) systemStatusResponse {
	t.Helper()
	resp, body := doJSONRequest(t, http.MethodGet, ts.URL+"/api/v1/system/status", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET system status = %d, body = %s", resp.StatusCode, body)
	}
	var status systemStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode system status: %v", err)
	}
	return status
}
