package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

func TestSiteRenameUpdatesNameAndGuardsConflicts(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	site, siteETag := createSiteAPI(t, env, "shop.example", "listener_web", "shop.example")
	other, otherETag := createSiteAPI(t, env, "other.example", "listener_web", "other.example")
	requestsBefore := env.deployer.requestCount()

	// Rename only: no new revision and no runtime reload because the name is
	// site identity metadata rather than runtime configuration.
	env.clock.Advance(time.Minute)
	shopConfig := testSiteConfigJSON("listener_web", "shop.example", "origin")
	resp, body := doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		siteCreateBody(t, "shop-renamed.example", shopConfig),
		map[string]string{"If-Match": siteETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename site = %d, body = %s", resp.StatusCode, body)
	}
	renamed := decodeJSON[siteResponse](t, body)
	if renamed.Name != "shop-renamed.example" ||
		renamed.ActiveRevision != site.ActiveRevision ||
		renamed.UpdatedAt == site.UpdatedAt {
		t.Fatalf("renamed site = %+v, original = %+v", renamed, site)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatalf("rename-only triggered deployer: %d -> %d", requestsBefore, env.deployer.requestCount())
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), site.ID)
	if err != nil || len(revisions) != 1 {
		t.Fatalf("revisions after rename = %+v, %v", revisions, err)
	}
	renamedETag := resp.Header.Get("ETag")

	// Invalid names fail validation before touching stored state.
	for _, invalid := range []string{"", "bad name", "a/b"} {
		resp, body = doJSONRequest(
			t,
			http.MethodPut,
			env.ts.URL+"/api/v1/sites/"+site.ID,
			siteCreateBody(t, invalid, shopConfig),
			map[string]string{"If-Match": renamedETag},
		)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid rename %q = %d, body = %s", invalid, resp.StatusCode, body)
		}
	}

	// Duplicate names conflict and leave both sites unchanged.
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+other.ID,
		siteCreateBody(
			t,
			"shop-renamed.example",
			testSiteConfigJSON("listener_web", "other.example", "origin"),
		),
		map[string]string{"If-Match": otherETag},
	)
	if resp.StatusCode != http.StatusConflict ||
		!strings.Contains(string(body), "站点名称已存在") {
		t.Fatalf("duplicate rename = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatalf("conflicting rename triggered deployer: %d", env.deployer.requestCount())
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+other.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET other site = %d, body = %s", resp.StatusCode, body)
	}
	if got := decodeJSON[siteResponse](t, body); got.Name != "other.example" {
		t.Fatalf("other site name changed on conflict: %+v", got)
	}

	// Stale ETag is rejected.
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		siteCreateBody(t, "stale.example", shopConfig),
		map[string]string{"If-Match": siteETag},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale rename = %d, body = %s", resp.StatusCode, body)
	}

	// The previous name is released for reuse.
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(
			t,
			"shop.example",
			testSiteConfigJSON("listener_web", "reused.example", "origin"),
		),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("reuse old site name = %d, body = %s", resp.StatusCode, body)
	}

	// Rename together with a config change creates one revision and applies
	// both atomically.
	var config map[string]any
	if err := json.Unmarshal([]byte(shopConfig), &config); err != nil {
		t.Fatalf("decode shop config: %v", err)
	}
	config["policy"].(map[string]any)["mode"] = "enforce"
	enforceJSON, err := json.Marshal(config)
	if err != nil {
		t.Fatalf("encode enforce config: %v", err)
	}
	beforeCombined := env.deployer.requestCount()
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		siteCreateBody(t, "shop-final.example", string(enforceJSON)),
		map[string]string{"If-Match": renamedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rename with config change = %d, body = %s", resp.StatusCode, body)
	}
	combined := decodeJSON[siteResponse](t, body)
	if combined.Name != "shop-final.example" ||
		combined.ActiveRevision != renamed.ActiveRevision+1 ||
		combined.Mode != "enforce" {
		t.Fatalf("combined update = %+v", combined)
	}
	if env.deployer.requestCount() != beforeCombined+1 {
		t.Fatalf("combined update deployer requests = %d, want %d",
			env.deployer.requestCount(), beforeCombined+1)
	}
	combinedETag := resp.Header.Get("ETag")

	// A failed apply must not commit the rename.
	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  deployer.ErrorCodeReloadFailed,
			Error:      "nginx reload failed",
			RolledBack: true,
		}, nil
	}
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		siteCreateBody(t, "failed-rename.example", shopConfig),
		map[string]string{"If-Match": combinedETag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed combined update = %d, body = %s", resp.StatusCode, body)
	}
	env.deployer.response = nil
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+site.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site after failed update = %d, body = %s", resp.StatusCode, body)
	}
	afterFailure := decodeJSON[siteResponse](t, body)
	if afterFailure.Name != "shop-final.example" ||
		afterFailure.ActiveRevision != combined.ActiveRevision {
		t.Fatalf("site changed after failed rename: %+v", afterFailure)
	}

	// Rolling back config history keeps the current site name.
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+site.ID+"/revisions/1/activate",
		"",
		map[string]string{"If-Match": resp.Header.Get("ETag")},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback site = %d, body = %s", resp.StatusCode, body)
	}
	rolledBack := decodeJSON[siteResponse](t, body)
	if rolledBack.Name != "shop-final.example" || rolledBack.Mode != "observe" {
		t.Fatalf("rolled back site = %+v", rolledBack)
	}
}

func TestSiteDeleteRemovesConfigAppliesAndReleasesResources(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	siteA, etagA := createSiteAPI(t, env, "site-a.example", "listener_web", "a.example")
	siteB, etagB := createSiteAPI(t, env, "site-b.example", "listener_web", "b.example")
	requestsBefore := env.deployer.requestCount()

	// Stale ETag does not delete or apply.
	resp, body := doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/"+siteA.ID,
		"",
		map[string]string{"If-Match": `"stale-etag"`},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale DELETE site = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatalf("stale delete triggered deployer: %d", env.deployer.requestCount())
	}

	// Missing site returns 404.
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/site_missing",
		"",
		map[string]string{"If-Match": etagA},
	)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE missing site = %d, body = %s", resp.StatusCode, body)
	}

	// Successful delete applies immediately and removes both site rows and
	// all config revisions.
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/"+siteA.ID,
		"",
		map[string]string{"If-Match": etagA},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE site = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != requestsBefore+1 {
		t.Fatalf("delete deployer requests = %d, want %d",
			env.deployer.requestCount(), requestsBefore+1)
	}
	applied := readAppliedConfig(t, env)
	if strings.Contains(applied, "waf_site "+siteA.ID+";") ||
		strings.Contains(applied, "server_name a.example;") {
		t.Fatalf("deleted site still present in applied config:\n%s", applied)
	}
	if !strings.Contains(applied, "waf_site "+siteB.ID+";") ||
		!strings.Contains(applied, "server_name b.example;") {
		t.Fatalf("remaining site missing from applied config:\n%s", applied)
	}

	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+siteA.ID, "", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET deleted site = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/sites/"+siteA.ID+"/revisions",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET deleted site revisions = %d, body = %s", resp.StatusCode, body)
	}
	if _, err := env.st.GetSite(t.Context(), siteA.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted site still stored: %v", err)
	}
	if _, err := env.st.ListSiteRevisions(t.Context(), siteA.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted site revisions still stored: %v", err)
	}

	// Deletion is audited with the previous config hash and no after hash.
	auditPage, err := env.st.QueryAuditLogs(t.Context(), store.AuditQuery{Action: "site.delete"})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	var deleteEntry *store.AuditEntry
	for index := range auditPage.AuditLogs {
		entry := &auditPage.AuditLogs[index]
		if entry.ResourceID == siteA.ID && entry.Result == store.AuditResultSuccess {
			deleteEntry = entry
			break
		}
	}
	if deleteEntry == nil ||
		deleteEntry.BeforeHash != siteA.ConfigSHA256 ||
		deleteEntry.AfterHash != "" ||
		!strings.Contains(string(deleteEntry.Detail), `"name":"site-a.example"`) {
		t.Fatalf("site delete audit entry = %+v", deleteEntry)
	}

	// The deleted site's name and host can be reused.
	resp, body = doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "site-a.example", testSiteConfigJSON("listener_web", "a.example", "origin")),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("recreate deleted site = %d, body = %s", resp.StatusCode, body)
	}
	recreated := decodeJSON[siteResponse](t, body)
	recreatedETag := resp.Header.Get("ETag")

	// Deleting every remaining site finally releases the listener.
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/"+siteB.ID,
		"",
		map[string]string{"If-Match": etagB},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE site B = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/"+recreated.ID,
		"",
		map[string]string{"If-Match": recreatedETag},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE recreated site = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodGet,
		env.ts.URL+"/api/v1/listeners/listener_web",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET listener = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/listeners/listener_web",
		"",
		map[string]string{"If-Match": resp.Header.Get("ETag")},
	)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE released listener = %d, body = %s", resp.StatusCode, body)
	}
}

func TestSiteDeleteApplyFailureKeepsSiteAndRevisions(t *testing.T) {
	t.Parallel()
	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)

	site, etag := createSiteAPI(t, env, "site-fail.example", "listener_web", "fail.example")
	latestBefore, err := env.st.LatestApplyRecord(t.Context())
	if err != nil {
		t.Fatalf("LatestApplyRecord before delete: %v", err)
	}
	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateFailed),
			ErrorCode:  deployer.ErrorCodeReloadFailed,
			Error:      "nginx reload failed",
			Detail:     "injected delete failure",
			RolledBack: true,
		}, nil
	}

	resp, body := doJSONRequest(
		t,
		http.MethodDelete,
		env.ts.URL+"/api/v1/sites/"+site.ID,
		"",
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("failed DELETE site = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "已自动恢复上一版本") {
		t.Fatalf("failed delete response missing rollback detail: %s", body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+site.ID, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site after failed delete = %d, body = %s", resp.StatusCode, body)
	}
	afterFailure := decodeJSON[siteResponse](t, body)
	if afterFailure.Name != site.Name || afterFailure.ActiveRevision != site.ActiveRevision {
		t.Fatalf("site changed after failed delete: %+v", afterFailure)
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), site.ID)
	if err != nil || len(revisions) != 1 {
		t.Fatalf("revisions after failed delete = %+v, %v", revisions, err)
	}
	latestAfter, err := env.st.LatestApplyRecord(t.Context())
	if err != nil || latestAfter.Generation != latestBefore.Generation {
		t.Fatalf("failed delete committed apply record: before=%+v after=%+v err=%v",
			latestBefore, latestAfter, err)
	}
}
