package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/0waf/0waf/internal/blockpage"
	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/store"
)

func blockPageConfigBody(t *testing.T, baseConfigJSON string, blockPage any) string {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal([]byte(baseConfigJSON), &raw); err != nil {
		t.Fatalf("decode site config: %v", err)
	}
	raw["block_page"] = blockPage
	data, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("encode site config: %v", err)
	}
	return string(data)
}

func extractBlockPageDirective(t *testing.T, config, scene string) string {
	t.Helper()
	prefix := "waf_block_page " + scene + " "
	for _, line := range strings.Split(config, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			return strings.TrimSuffix(strings.TrimPrefix(trimmed, prefix), ";")
		}
	}
	return ""
}

func TestBlockPageConfigAPIAndSiteOverrides(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	listener, _ := createListenerAPI(t, env, 18080)
	createdSite, siteETag := createSiteAPI(t, env, "bp-site", listener.ID, "bp.example")
	requestsBefore := env.deployer.requestCount()

	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/block-page", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET block-page = %d, body = %s", resp.StatusCode, body)
	}
	initial := decodeJSON[blockpage.Document](t, body)
	if initial.Enabled || len(initial.Pages) != 3 {
		t.Fatalf("initial block page = %+v", initial)
	}
	for scene, want := range map[string]string{
		blockpage.SceneDefault: "请求已被拦截",
		blockpage.SceneBan:     "访问已被暂时限制",
		blockpage.SceneCC:      "访问过于频繁",
	} {
		if !strings.Contains(initial.Pages[scene].HTML, want) {
			t.Fatalf("initial %s page missing %q: %q", scene, want, initial.Pages[scene].HTML)
		}
	}
	initialETag := resp.Header.Get("ETag")
	if !strings.HasPrefix(initialETag, `"`) || !strings.HasSuffix(initialETag, `"`) {
		t.Fatalf("initial ETag = %q", initialETag)
	}

	validBody := `{"schema_version":1,"enabled":true,"pages":{
	  "default":{"html":"<h1>blocked</h1>"},
	  "ban":{"html":"<h1>banned</h1>"}
	}}`

	// Missing If-Match is rejected with 428.
	resp, body = doJSONRequest(t, http.MethodPut, env.ts.URL+"/api/v1/block-page", validBody, nil)
	if resp.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("PUT without If-Match = %d, body = %s", resp.StatusCode, body)
	}
	// Malformed If-Match is rejected with 400.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", validBody,
		map[string]string{"If-Match": "not-a-quote"},
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT malformed If-Match = %d, body = %s", resp.StatusCode, body)
	}
	// Invalid document is rejected and never reaches the deployer.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page",
		`{"schema_version":1,"enabled":true,"pages":{}}`,
		map[string]string{"If-Match": initialETag},
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT invalid block-page = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatal("invalid block-page triggered a deployer request")
	}

	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", validBody,
		map[string]string{"If-Match": initialETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT block-page = %d, body = %s", resp.StatusCode, body)
	}
	saved := decodeJSON[blockpage.Document](t, body)
	if !saved.Enabled ||
		saved.Pages["default"].HTML != "<h1>blocked</h1>" ||
		saved.Pages["ban"].HTML != "<h1>banned</h1>" {
		t.Fatalf("saved block page = %+v", saved)
	}
	savedETag := resp.Header.Get("ETag")
	if savedETag == initialETag || savedETag == "" {
		t.Fatalf("saved ETag = %q, initial = %q", savedETag, initialETag)
	}
	if env.deployer.requestCount() != requestsBefore+1 {
		t.Fatalf("deployer requests = %d, want %d", env.deployer.requestCount(), requestsBefore+1)
	}
	record, err := env.st.GetBlockPageConfig(t.Context())
	if err != nil {
		t.Fatalf("GetBlockPageConfig: %v", err)
	}
	if record.ConfigJSON == "" || record.SHA256 == "" {
		t.Fatalf("stored block page config = %+v", record)
	}
	latest, err := env.st.LatestApplyRecord(t.Context())
	if err != nil || latest.TriggerKind != store.TriggerKindBlockPage {
		t.Fatalf("latest apply = %+v, %v", latest, err)
	}

	applied := readAppliedConfig(t, env)
	defaultPath := extractBlockPageDirective(t, applied, "default")
	banPath := extractBlockPageDirective(t, applied, "ban")
	ccPath := extractBlockPageDirective(t, applied, "cc")
	if defaultPath == "" || banPath == "" || ccPath != defaultPath || defaultPath == banPath {
		t.Fatalf("applied block page directives default=%q ban=%q cc=%q\n%s",
			defaultPath, banPath, ccPath, applied)
	}
	if !strings.HasPrefix(defaultPath, env.artifactsRoot+"/pages/sha256-") {
		t.Fatalf("default page path = %q, want under %s/pages", defaultPath, env.artifactsRoot)
	}
	if data, err := os.ReadFile(defaultPath); err != nil || string(data) != "<h1>blocked</h1>" {
		t.Fatalf("page artifact %s = %q, %v", defaultPath, data, err)
	}
	if data, err := os.ReadFile(banPath); err != nil || string(data) != "<h1>banned</h1>" {
		t.Fatalf("ban artifact %s = %q, %v", banPath, data, err)
	}

	// Stale ETag returns 412.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", validBody,
		map[string]string{"If-Match": initialETag},
	)
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("PUT stale If-Match = %d, body = %s", resp.StatusCode, body)
	}

	// Disabling keeps the pages but stops emitting directives for inheriting sites.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page",
		`{"schema_version":1,"enabled":false,"pages":{"default":{"html":"<h1>kept</h1>"}}}`,
		map[string]string{"If-Match": savedETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT disabled block-page = %d, body = %s", resp.StatusCode, body)
	}
	disabledETag := resp.Header.Get("ETag")
	disabled := decodeJSON[blockpage.Document](t, body)
	if disabled.Enabled || disabled.Pages["default"].HTML != "<h1>kept</h1>" {
		t.Fatalf("disabled saved doc = %+v", disabled)
	}
	applied = readAppliedConfig(t, env)
	if strings.Contains(applied, "waf_block_page") {
		t.Fatalf("disabled global page still rendered:\n%s", applied)
	}

	// Re-enable and verify site-level override uses the site page.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", validBody,
		map[string]string{"If-Match": disabledETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT re-enabled block-page = %d, body = %s", resp.StatusCode, body)
	}
	baseConfig := testSiteConfigJSON(listener.ID, "bp.example", "127.0.0.1:9000")
	overrideBody := blockPageConfigBody(t, baseConfig, map[string]any{
		"mode": "custom",
		"pages": map[string]any{
			"default": map[string]any{"html": "<h1>site override</h1>"},
		},
	})
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/sites/"+createdSite.ID, overrideBody,
		map[string]string{"If-Match": siteETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site override = %d, body = %s", resp.StatusCode, body)
	}
	updatedSite := decodeJSON[siteResponse](t, body)
	updatedSiteETag := resp.Header.Get("ETag")
	if updatedSite.BlockPage == nil ||
		updatedSite.BlockPage.Mode != blockpage.ModeCustom ||
		updatedSite.BlockPage.Pages["default"].HTML != "<h1>site override</h1>" {
		t.Fatalf("updated site block_page = %+v", updatedSite.BlockPage)
	}
	applied = readAppliedConfig(t, env)
	siteDefault := extractBlockPageDirective(t, applied, "default")
	siteBan := extractBlockPageDirective(t, applied, "ban")
	if siteDefault == "" || siteDefault != siteBan {
		t.Fatalf("site override directives default=%q ban=%q\n%s", siteDefault, siteBan, applied)
	}
	if data, err := os.ReadFile(siteDefault); err != nil || string(data) != "<h1>site override</h1>" {
		t.Fatalf("site override artifact = %q, %v", data, err)
	}

	// Revision detail and nginx-config preview expose the override.
	resp, body = doJSONRequest(
		t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+createdSite.ID+"/revisions/2", "", nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET revision detail = %d, body = %s", resp.StatusCode, body)
	}
	revisionDetail := decodeJSON[siteRevisionDetailResponse](t, body)
	if revisionDetail.BlockPage == nil || revisionDetail.BlockPage.Mode != blockpage.ModeCustom {
		t.Fatalf("revision detail block_page = %+v", revisionDetail.BlockPage)
	}
	resp, body = doJSONRequest(
		t, http.MethodGet, env.ts.URL+"/api/v1/sites/"+createdSite.ID+"/nginx-config", "", nil,
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET site nginx config = %d, body = %s", resp.StatusCode, body)
	}
	preview := decodeJSON[siteNginxConfigResponse](t, body)
	if !strings.Contains(preview.Content, "waf_block_page default "+siteDefault+";") {
		t.Fatalf("site nginx config preview missing block page:\n%s", preview.Content)
	}

	// Switching back to inherit restores the global page.
	inheritBody := blockPageConfigBody(t, baseConfig, map[string]any{
		"mode": "inherit", "pages": map[string]any{},
	})
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/sites/"+createdSite.ID, inheritBody,
		map[string]string{"If-Match": updatedSiteETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site inherit = %d, body = %s", resp.StatusCode, body)
	}
	inheritETag := resp.Header.Get("ETag")
	inherited := decodeJSON[siteResponse](t, body)
	if inherited.BlockPage != nil {
		t.Fatalf("inherit block_page should be omitted, got %+v", inherited.BlockPage)
	}
	applied = readAppliedConfig(t, env)
	if got := extractBlockPageDirective(t, applied, "default"); got == siteDefault || got == "" {
		t.Fatalf("site after inherit default page = %q, want global page", got)
	}

	// Rolling back to the override revision restores block_page.
	resp, body = doJSONRequest(
		t, http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+createdSite.ID+"/revisions/2/activate",
		"",
		map[string]string{"If-Match": inheritETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback site block_page = %d, body = %s", resp.StatusCode, body)
	}
	rolledBack := decodeJSON[siteResponse](t, body)
	if rolledBack.BlockPage == nil ||
		rolledBack.BlockPage.Mode != blockpage.ModeCustom ||
		rolledBack.BlockPage.Pages[blockpage.SceneDefault].HTML != "<h1>site override</h1>" {
		t.Fatalf("rolled back site block_page = %+v", rolledBack.BlockPage)
	}
	applied = readAppliedConfig(t, env)
	if got := extractBlockPageDirective(t, applied, "default"); got != siteDefault {
		t.Fatalf("site rollback default page = %q, want %q", got, siteDefault)
	}
}

func TestBlockPageRequestLimitAndEscapeExpansion(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/block-page", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET block-page = %d, body = %s", resp.StatusCode, body)
	}
	initialETag := resp.Header.Get("ETag")

	// Three 32 KiB pages sent with worst-case \uXXXX escapes fit in 640 KiB.
	escaped := strings.Repeat(`\u0061`, blockpage.MaxPageBytes)
	escapedDoc := `{"schema_version":1,"enabled":true,"pages":{` +
		`"default":{"html":"` + escaped + `"},` +
		`"ban":{"html":"` + escaped + `"},` +
		`"cc":{"html":"` + escaped + `"}}}`
	if len(escapedDoc) >= blockpage.MaxRequestBytes {
		t.Fatalf("escaped fixture is %d bytes, want below %d", len(escapedDoc), blockpage.MaxRequestBytes)
	}
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", escapedDoc,
		map[string]string{"If-Match": initialETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT escaped max pages = %d, body = %s", resp.StatusCode, body)
	}
	saved := decodeJSON[blockpage.Document](t, body)
	for _, scene := range []string{"default", "ban", "cc"} {
		if got := len(saved.Pages[scene].HTML); got != blockpage.MaxPageBytes {
			t.Fatalf("saved %s page = %d bytes, want %d", scene, got, blockpage.MaxPageBytes)
		}
	}
	etag := resp.Header.Get("ETag")
	requestsBefore := env.deployer.requestCount()

	// Weak ETags are rejected with 400.
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page",
		`{"schema_version":1,"enabled":false,"pages":{}}`,
		map[string]string{"If-Match": "W/" + etag},
	)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT weak If-Match = %d, body = %s", resp.StatusCode, body)
	}

	// Bodies above 640 KiB are rejected before decoding or deployment.
	oversized := strings.Repeat(" ", blockpage.MaxRequestBytes+1)
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", oversized,
		map[string]string{"If-Match": etag},
	)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("PUT oversized body = %d, body = %s", resp.StatusCode, body)
	}
	if env.deployer.requestCount() != requestsBefore {
		t.Fatalf("rejected requests reached deployer: %d -> %d",
			requestsBefore, env.deployer.requestCount())
	}
}

func TestBlockPageDeployerFailureKeepsStoredConfig(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/block-page", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET block-page = %d, body = %s", resp.StatusCode, body)
	}
	initialETag := resp.Header.Get("ETag")
	firstDoc := `{"schema_version":1,"enabled":true,"pages":{"default":{"html":"<h1>first</h1>"}}}`
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", firstDoc,
		map[string]string{"If-Match": initialETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT first block-page = %d, body = %s", resp.StatusCode, body)
	}
	firstETag := resp.Header.Get("ETag")

	env.deployer.response = func(deployer.Request) (deployer.Response, error) {
		return deployer.Response{
			Status:     string(deployer.StateRejected),
			ErrorCode:  "nginx_test_failed",
			Error:      "nginx -t failed",
			RolledBack: true,
		}, nil
	}
	secondDoc := `{"schema_version":1,"enabled":true,"pages":{"default":{"html":"<h1>second</h1>"}}}`
	resp, body = doJSONRequest(
		t, http.MethodPut, env.ts.URL+"/api/v1/block-page", secondDoc,
		map[string]string{"If-Match": firstETag},
	)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("PUT failed deployer = %d, body = %s", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/block-page", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET after failed apply = %d, body = %s", resp.StatusCode, body)
	}
	current := decodeJSON[blockpage.Document](t, body)
	if current.Pages["default"].HTML != "<h1>first</h1>" || resp.Header.Get("ETag") != firstETag {
		t.Fatalf("stored config changed after failed apply: %+v etag=%q",
			current, resp.Header.Get("ETag"))
	}
}

func TestBlockPageConcurrentPutSerializesWithIfMatch(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	resp, body := doJSONRequest(t, http.MethodGet, env.ts.URL+"/api/v1/block-page", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET block-page = %d, body = %s", resp.StatusCode, body)
	}
	initialETag := resp.Header.Get("ETag")

	docs := []string{
		`{"schema_version":1,"enabled":true,"pages":{"default":{"html":"<h1>one</h1>"}}}`,
		`{"schema_version":1,"enabled":true,"pages":{"default":{"html":"<h1>two</h1>"}}}`,
	}
	statuses := make([]int, len(docs))
	var wg sync.WaitGroup
	for index, doc := range docs {
		wg.Add(1)
		go func(index int, doc string) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(
				t.Context(), http.MethodPut, env.ts.URL+"/api/v1/block-page",
				bytes.NewBufferString(doc),
			)
			if err != nil {
				statuses[index] = -1
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("If-Match", initialETag)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				statuses[index] = -1
				return
			}
			_ = res.Body.Close()
			statuses[index] = res.StatusCode
		}(index, doc)
	}
	wg.Wait()
	successes := 0
	conflicts := 0
	for _, status := range statuses {
		switch status {
		case http.StatusOK:
			successes++
		case http.StatusPreconditionFailed:
			conflicts++
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent PUT statuses = %v, want one 200 and one 412", statuses)
	}
}
