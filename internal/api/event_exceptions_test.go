package api

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/0waf/0waf/internal/store"
)

func TestEventExceptionAppliesImmediately(t *testing.T) {
	t.Parallel()
	eventsDB := filepath.Join(t.TempDir(), "events.db")
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
	})
	seedTestListener(t, env.st, "listener_events", 18080)
	site, _ := createSiteAPI(t, env, "events.example", "listener_events", "events.example")
	seedAPIEventStoreAt(
		t,
		eventsDB,
		apiTestEvent("evt_exc_01", site.ID, env.clock.Now(), "block", "sqli.union", "attack"),
	)

	path := env.ts.URL + "/api/v1/sites/" + site.ID + "/events/evt_exc_01/exception"
	resp, body := doJSONRequest(t, http.MethodPost, path, "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST exception = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	if updated.ActiveRevision != 2 {
		t.Fatalf("active revision = %d, want 2", updated.ActiveRevision)
	}
	if !updated.Policy.Exceptions.Enabled || len(updated.Policy.Exceptions.Rules) != 1 {
		t.Fatalf("exceptions = %+v", updated.Policy.Exceptions)
	}
	rule := updated.Policy.Exceptions.Rules[0]
	if rule.ID != "exc_evt_evt_exc_01" ||
		rule.Target.Kind != "rule_id" ||
		rule.Target.Value != "sqli.union" {
		t.Fatalf("exception rule = %+v", rule)
	}
	if env.deployer.requestCount() != 2 {
		t.Fatalf("deployer requests = %d, want 2", env.deployer.requestCount())
	}
	latest, err := env.st.LatestApplyRecord(t.Context())
	if err != nil {
		t.Fatalf("LatestApplyRecord: %v", err)
	}
	if latest.TriggerKind != store.TriggerKindException ||
		latest.SiteID != site.ID ||
		latest.SiteRevision != 2 {
		t.Fatalf("latest apply = %+v", latest)
	}

	// Applying the same event again is a conflict and does not add a revision.
	resp, body = doJSONRequest(t, http.MethodPost, path, "", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate POST exception = %d, body = %s", resp.StatusCode, body)
	}
	revisions, err := env.st.ListSiteRevisions(t.Context(), site.ID)
	if err != nil || len(revisions) != 2 {
		t.Fatalf("revisions = %+v, %v", revisions, err)
	}
}

func TestEventExceptionRequiresEventDatabase(t *testing.T) {
	t.Parallel()
	eventsDB := filepath.Join(t.TempDir(), "missing-events.db")
	env := newTestAPIEnv(t, func(options *Options) {
		options.Events.Database = eventsDB
	})
	seedTestListener(t, env.st, "listener_events", 18080)
	site, _ := createSiteAPI(t, env, "events-missing.example", "listener_events", "events-missing.example")
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites/"+site.ID+"/events/evt_missing/exception",
		"",
		nil,
	)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST exception without event DB = %d, body = %s", resp.StatusCode, body)
	}
}
