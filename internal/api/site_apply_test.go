package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

func decodeJSON[T any](t *testing.T, data []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode JSON %s: %v", data, err)
	}
	return out
}

func createListenerAPI(t *testing.T, env *testAPIEnv, port int) (store.Listener, string) {
	t.Helper()
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		fmt.Sprintf(`{"bind_address":"127.0.0.1","port":%d,"protocol":"http"}`, port),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST listener = %d, body = %s", resp.StatusCode, body)
	}
	return decodeJSON[store.Listener](t, body), resp.Header.Get("ETag")
}

func createSiteAPI(
	t *testing.T,
	env *testAPIEnv,
	name, listenerID, host string,
) (siteResponse, string) {
	t.Helper()
	configJSON := testSiteConfigJSON(listenerID, host, "origin_"+name)
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, name, configJSON),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	return decodeJSON[siteResponse](t, body), resp.Header.Get("ETag")
}

func TestListenerSaveAppliesImmediatelyAndFailureKeepsState(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	listener, etag := createListenerAPI(t, env, 18080)
	if listener.ID == "" || !strings.HasPrefix(listener.ID, "listener_") {
		t.Fatalf("listener = %+v", listener)
	}
	if env.deployer.requestCount() != 1 {
		t.Fatalf("deployer requests = %d, want 1", env.deployer.requestCount())
	}
	req := env.deployer.lastRequest()
	config, err := os.ReadFile(req.ConfigPath)
	if err != nil {
		t.Fatalf("read applied config: %v", err)
	}
	text := string(config)
	for _, want := range []string{
		"listen 127.0.0.1:18080;",
		"return 404;",
		"waf_status;",
		"waf_metrics;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("listener baseline config missing %q:\n%s", want, text)
		}
	}
	status := fetchSystemStatus(t, env.ts)
	if status.Publish.Status != "automatic" || !status.Publish.Applied || !status.Publish.Reloaded {
		t.Fatalf("publish status = %+v", status.Publish)
	}
	if status.Deployer.Status != "available" {
		t.Fatalf("deployer status = %+v", status.Deployer)
	}

	// Update listener: applies immediately.
	resp, body := doJSONRequest(
		t,
		http.MethodPatch,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		`{"port":18081}`,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH listener = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[store.Listener](t, body)
	newETag := resp.Header.Get("ETag")
	if updated.Port != 18081 || newETag == etag {
		t.Fatalf("updated listener = %+v, etag %q -> %q", updated, etag, newETag)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer requests after patch = %d, want 2", env.deployer.requestCount())
	}

	// Failure: deployer rolls back and reports failed; API must return 409 and
	// leave both the stored listener and last active config unchanged.
	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  deployer.ErrorCodeReloadFailed,
			Error:      "nginx reload failed",
			Detail:     "injected reload failure",
			RolledBack: true,
		}, nil
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPatch,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		`{"port":18082}`,
		map[string]string{"If-Match": newETag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed PATCH listener = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "已自动恢复上一版本") {
		t.Fatalf("failure response missing rollback detail: %s", body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/listeners/"+listener.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET listener after failed patch = %d", resp.StatusCode)
	}
	afterFailure := decodeJSON[store.Listener](t, body)
	if afterFailure.Port != 18081 {
		t.Fatalf("listener port changed after failed apply: %+v", afterFailure)
	}
	latest, err := env.st.LatestApplyRecord(t.Context())
	if err != nil {
		t.Fatalf("LatestApplyRecord: %v", err)
	}
	if latest.ListenerID != listener.ID || latest.Generation != 2 {
		t.Fatalf("latest apply after failure = %+v", latest)
	}

	// Delete applies immediately as well.
	env.deployer.response = nil
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		"",
		map[string]string{"If-Match": newETag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE listener = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 4 {
		t.Fatalf("deployer requests after delete = %d, want 4", env.deployer.requestCount())
	}
	resp, _ = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/listeners", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET listeners = %d", resp.StatusCode)
	}
}

func TestListenerApplyFailureLeavesNoListenerAndDeleteInUseRejected(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:    string(deployer.StateFailed),
			ErrorCode: deployer.ErrorCodeNginxTestFailed,
			Detail:    "invalid listen directive",
		}, nil
	}
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		`{"bind_address":"127.0.0.1","port":18090,"protocol":"http"}`,
		nil,
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed listener create = %d, body = %s", resp.StatusCode, body)
	}
	listeners, err := env.st.ListListeners(t.Context())
	if err != nil || len(listeners) != 0 {
		t.Fatalf("listeners after failed create = %+v, %v", listeners, err)
	}

	env.deployer.response = nil
	listener, _ := createListenerAPI(t, env, 18091)
	_, siteETag := createSiteAPI(t, env, "inuse.example", listener.ID, "inuse.example")
	_ = siteETag
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/listeners/"+listener.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET listener = %d", resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/listeners/"+listener.ID,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("DELETE in-use listener = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "仍被生效站点引用") {
		t.Fatalf("in-use delete body = %s", body)
	}
	if _, err := env.st.GetListener(t.Context(), listener.ID); err != nil {
		t.Fatalf("listener was deleted despite 409: %v", err)
	}
}

func TestListenerWithEmptyBindAddressAppliesWildcardListen(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/listeners",
		`{"port":18080,"protocol":"http"}`,
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST wildcard listener = %d, body = %s", resp.StatusCode, body)
	}
	listener := decodeJSON[store.Listener](t, body)
	if listener.BindAddress != "" || listener.Port != 18080 {
		t.Fatalf("wildcard listener = %+v", listener)
	}
	if !strings.Contains(string(body), `"bind_address":""`) {
		t.Fatalf("wildcard listener response did not encode empty bind_address: %s", body)
	}
	config := readAppliedConfig(t, env)
	if !strings.Contains(config, "        listen 18080;\n") {
		t.Fatalf("wildcard listener config missing listen 18080;:\n%s", config)
	}
	if strings.Contains(config, "listen :18080") || strings.Contains(config, "listen 0.0.0.0:18080") {
		t.Fatalf("wildcard listener config rendered an explicit bind address:\n%s", config)
	}
}

func TestSiteWithoutListenersAppliesUnboundSite(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	const unboundConfig = `{
	  "schema_version": 1,
	  "listener_ids": [],
	  "host": "pending.example",
	  "upstream": {
	    "algorithm": "round_robin",
	    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
	  },
	  "policy": {
	    "mode": "observe",
	    "fail_mode": "open",
	    "waf": {"common": {"enabled": true, "block_level": "medium"}}
	  }
	}`
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "pending.example", unboundConfig),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST unbound site = %d, body = %s", resp.StatusCode, body)
	}
	site := decodeJSON[siteResponse](t, body)
	if site.ActiveRevision != 1 || site.Host != "pending.example" ||
		site.ListenerIDs == nil || len(site.ListenerIDs) != 0 {
		t.Fatalf("unbound site = %+v", site)
	}
	if !strings.Contains(string(body), `"listener_ids":[]`) {
		t.Fatalf("unbound site response did not encode empty listener_ids: %s", body)
	}
	config := readAppliedConfig(t, env)
	for _, want := range []string{"    waf_pack ", "waf_status;", "waf_metrics;"} {
		if !strings.Contains(config, want) {
			t.Fatalf("unbound site applied config missing %q:\n%s", want, config)
		}
	}
	if strings.Contains(config, "waf_site ") ||
		strings.Contains(config, "upstream ") ||
		strings.Contains(config, "server_name pending.example") {
		t.Fatalf("unbound site rendered as a business server:\n%s", config)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET unbound site = %d, body = %s", resp.StatusCode, body)
	}
	got := decodeJSON[siteResponse](t, body)
	if got.ListenerIDs == nil || len(got.ListenerIDs) != 0 {
		t.Fatalf("GET unbound site listener_ids = %#v, want empty slice", got.ListenerIDs)
	}
}

func TestSiteSaveAppliesAndFailureKeepsActiveRevision(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	site, etag := createSiteAPI(t, env, "shop.example", "listener_web", "shop.example")
	if site.ActiveRevision != 1 || site.Mode != "observe" || len(site.ListenerIDs) != 1 ||
		site.Host != "shop.example" || len(site.Upstream.Servers) != 1 {
		t.Fatalf("created site = %+v", site)
	}
	if env.deployer.requestCount() != 1 {
		t.Fatalf("deployer requests = %d, want 1", env.deployer.requestCount())
	}
	if got := readAppliedConfig(t, env); !strings.Contains(got, "waf_policy_revision 1;") ||
		!strings.Contains(got, "waf_site "+site.ID+";") ||
		!strings.Contains(got, "proxy_set_header Host $host;") {
		t.Fatalf("initial applied config:\n%s", got)
	}

	// Save: switch mode to enforce; active revision becomes 2 immediately.
	configJSON := testSiteConfigJSON("listener_web", "shop.example", "origin_shop.example")
	var raw map[string]any
	if err := json.Unmarshal([]byte(configJSON), &raw); err != nil {
		t.Fatalf("decode test config: %v", err)
	}
	raw["policy"].(map[string]any)["mode"] = "enforce"
	enforceJSON, _ := json.Marshal(raw)
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		string(enforceJSON),
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	updatedETag := resp.Header.Get("ETag")
	if updated.ActiveRevision != 2 || updated.Mode != "enforce" {
		t.Fatalf("updated site = %+v", updated)
	}
	if got := readAppliedConfig(t, env); !strings.Contains(got, "waf_mode enforce;") ||
		!strings.Contains(got, "waf_policy_revision 2;") {
		t.Fatalf("enforce config:\n%s", got)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer requests = %d, want 2", env.deployer.requestCount())
	}

	// Identical save is a no-op (no new revision, no reload).
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		string(enforceJSON),
		map[string]string{"If-Match": updatedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("identical PUT site = %d, body = %s", resp.StatusCode, body)
	}
	if decodeJSON[siteResponse](t, body).ActiveRevision != 2 || env.deployer.requestCount() != 2 {
		t.Fatalf("identical save was not a no-op: requests=%d", env.deployer.requestCount())
	}

	// Stale ETag returns 412 and does not apply.
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		configJSON,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale PUT site = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("stale save reached deployer: %d", env.deployer.requestCount())
	}

	// Apply failure: 409, active revision and saved config stay unchanged, no
	// new revision row is written, and the form's candidate is not persisted.
	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  deployer.ErrorCodeReloadFailed,
			Error:      "nginx reload failed",
			Detail:     "injected",
			RolledBack: true,
		}, nil
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		configJSON,
		map[string]string{"If-Match": updatedETag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed PUT site = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+site.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site after failure = %d", resp.StatusCode)
	}
	afterFailure := decodeJSON[siteResponse](t, body)
	if afterFailure.ActiveRevision != 2 || afterFailure.Mode != "enforce" {
		t.Fatalf("site changed after failed save: %+v", afterFailure)
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), site.ID)
	if err != nil || len(revisions) != 2 {
		t.Fatalf("revisions after failed save = %+v, %v", revisions, err)
	}
}

func TestSiteUpstreamHostOverrideAppliesAndClears(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	var withOverride map[string]any
	if err := json.Unmarshal(
		[]byte(testSiteConfigJSON("listener_web", "shop.example", "origin")),
		&withOverride,
	); err != nil {
		t.Fatalf("decode test config: %v", err)
	}
	withOverride["upstream_host"] = "Origin.EXAMPLE:8443"
	overrideJSON, err := json.Marshal(withOverride)
	if err != nil {
		t.Fatalf("encode with override: %v", err)
	}
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "shop.example", string(overrideJSON)),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site with upstream_host = %d, body = %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	site := decodeJSON[siteResponse](t, body)
	if site.UpstreamHost != "origin.example:8443" {
		t.Fatalf("upstream_host = %q, want origin.example:8443", site.UpstreamHost)
	}
	config := readAppliedConfig(t, env)
	if !strings.Contains(config, "proxy_set_header Host origin.example:8443;") {
		t.Fatalf("applied config missing upstream Host override:\n%s", config)
	}
	if strings.Contains(config, "proxy_set_header Host $host;") {
		t.Fatalf("applied config still contains default upstream Host:\n%s", config)
	}

	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+site.ID+"/revisions/1",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site revision = %d, body = %s", resp.StatusCode, body)
	}
	revision := decodeJSON[siteRevisionDetailResponse](t, body)
	if revision.Host != "shop.example" {
		t.Fatalf("revision host = %q, want shop.example", revision.Host)
	}
	if revision.UpstreamHost != "origin.example:8443" {
		t.Fatalf("revision upstream_host = %q, want origin.example:8443", revision.UpstreamHost)
	}

	// Omitting upstream_host on a new revision restores the server_name default.
	defaultJSON := testSiteConfigJSON("listener_web", "shop.example", "origin")
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		defaultJSON,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site clearing upstream_host = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	if updated.UpstreamHost != "" {
		t.Fatalf("updated upstream_host = %q, want empty", updated.UpstreamHost)
	}
	config = readAppliedConfig(t, env)
	if !strings.Contains(config, "proxy_set_header Host $host;") {
		t.Fatalf("applied config did not restore default upstream Host:\n%s", config)
	}

	var invalid map[string]any
	if err := json.Unmarshal(
		[]byte(testSiteConfigJSON("listener_web", "bad.example", "origin")),
		&invalid,
	); err != nil {
		t.Fatalf("decode invalid config: %v", err)
	}
	invalid["upstream_host"] = "bad host"
	invalidJSON, err := json.Marshal(invalid)
	if err != nil {
		t.Fatalf("encode invalid config: %v", err)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "bad.example", string(invalidJSON)),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(string(body), "upstream_host") {
		t.Fatalf("POST invalid upstream_host = %d, body = %s", resp.StatusCode, body)
	}
}

func TestSiteRollbackAndMultiSiteComposition(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	siteA, etagA := createSiteAPI(t, env, "site-a.example", "listener_web", "a.example")
	siteB, etagB := createSiteAPI(t, env, "site-b.example", "listener_web", "b.example")
	_ = etagB
	if got := readAppliedConfig(t, env); !strings.Contains(got, "waf_site "+siteA.ID+";") ||
		!strings.Contains(got, "waf_site "+siteB.ID+";") {
		t.Fatalf("global config missing sites:\n%s", got)
	}

	// Update site A to revision 2.
	var raw map[string]any
	if err := json.Unmarshal([]byte(testSiteConfigJSON("listener_web", "a.example", "origin_site-a.example")), &raw); err != nil {
		t.Fatalf("decode: %v", err)
	}
	raw["policy"].(map[string]any)["mode"] = "enforce"
	enforceJSON, _ := json.Marshal(raw)
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+siteA.ID,
		string(enforceJSON),
		map[string]string{"If-Match": etagA},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site A = %d, body = %s", resp.StatusCode, body)
	}
	updatedA := decodeJSON[siteResponse](t, body)
	if updatedA.ActiveRevision != 2 {
		t.Fatalf("site A active revision = %d, want 2", updatedA.ActiveRevision)
	}

	// Roll back site A to revision 1: creates revision 3, restores observe,
	// and keeps site B in the global config.
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+siteA.ID+"/revisions/1/activate",
		"",
		map[string]string{"If-Match": resp.Header.Get("ETag")},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("activate revision = %d, body = %s", resp.StatusCode, body)
	}
	rolledBack := decodeJSON[siteResponse](t, body)
	if rolledBack.ActiveRevision != 3 || rolledBack.Mode != "observe" ||
		rolledBack.RestoredFromRevision == nil || *rolledBack.RestoredFromRevision != 1 {
		t.Fatalf("rolled back site = %+v", rolledBack)
	}
	got := readAppliedConfig(t, env)
	if !strings.Contains(got, "waf_site "+siteA.ID+";") ||
		!strings.Contains(got, "waf_site "+siteB.ID+";") ||
		!strings.Contains(got, "waf_policy_revision 3;") {
		t.Fatalf("config after rollback:\n%s", got)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+siteB.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site B = %d", resp.StatusCode)
	}
	siteBAfter := decodeJSON[siteResponse](t, body)
	if siteBAfter.ActiveRevision != 1 {
		t.Fatalf("site B active revision changed to %d", siteBAfter.ActiveRevision)
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), siteA.ID)
	if err != nil || len(revisions) != 3 {
		t.Fatalf("site A revisions = %+v, %v", revisions, err)
	}
	if revisions[0].ConfigJSON != revisions[2].ConfigJSON ||
		revisions[0].ConfigJSON == revisions[1].ConfigJSON {
		t.Fatalf("rollback revision did not copy revision 1 config: %+v", revisions)
	}
}

func TestSiteValidationAndDeployerUnavailable(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)

	// No listener yet: site creation must validate and fail before apply.
	missingListener := testSiteConfigJSON("listener_missing", "missing.example", "origin")
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "missing.example", missingListener),
		nil,
	)
	if resp.StatusCode != http.StatusConflict && resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing listener create = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != 0 {
		t.Fatalf("deployer called for invalid site: %d", env.deployer.requestCount())
	}
	sites, err := env.st.ListSites(t.Context())
	if err != nil || len(sites) != 0 {
		t.Fatalf("sites after failed create = %+v, %v", sites, err)
	}

	seedTestListener(t, env.st, "listener_web", 18080)
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "bad.example", `{"schema_version":1,"policy":{},"upstream_groups":[],"routes":[]}`),
		nil,
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid config create = %d, body = %s", resp.StatusCode, body)
	}

	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{}, fmt.Errorf("%w: socket missing", deployer.ErrUnavailable)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "unavailable.example", testSiteConfigJSON("listener_web", "unavailable.example", "origin")),
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("deployer unavailable create = %d, body = %s", resp.StatusCode, body)
	}
	sites, err = env.st.ListSites(t.Context())
	if err != nil || len(sites) != 0 {
		t.Fatalf("sites after unavailable create = %+v, %v", sites, err)
	}
}

func readAppliedConfig(t *testing.T, env *testAPIEnv) string {
	t.Helper()
	req := env.deployer.lastRequest()
	if req.ConfigPath == "" {
		t.Fatal("deployer has no apply request")
	}
	var builder strings.Builder
	data, err := os.ReadFile(req.ConfigPath)
	if err != nil {
		t.Fatalf("read applied config %s: %v", req.ConfigPath, err)
	}
	builder.Write(data)
	builder.WriteByte('\n')
	for _, file := range req.ConfigFiles {
		siteData, err := os.ReadFile(file.Path)
		if err != nil {
			t.Fatalf("read applied site config %s: %v", file.Path, err)
		}
		builder.Write(siteData)
		builder.WriteByte('\n')
	}
	return builder.String()
}
