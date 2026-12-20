package store

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/0waf/0waf/pkg/ban"
)

func testManualBan(id string, scope ban.Scope, siteID, cidr string) ban.Rule {
	return ban.Rule{
		ID:      id,
		Scope:   scope,
		SiteID:  siteID,
		CIDR:    cidr,
		Note:    "test",
		Enabled: true,
	}
}

func TestBanRuleCRUDAndConflicts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	seedTestSite(t, st, "site_a", "a.example")
	seedTestSite(t, st, "site_b", "b.example")

	global, err := st.CreateBanRule(ctx, testManualBan("ban_global", ban.ScopeGlobal, "", "192.0.2.0/24"))
	if err != nil {
		t.Fatalf("CreateBanRule(global): %v", err)
	}
	if global.CreatedAt == "" || global.UpdatedAt == "" {
		t.Fatalf("created rule missing timestamps: %+v", global)
	}
	siteA, err := st.CreateBanRule(ctx, testManualBan("ban_site_a", ban.ScopeSite, "site_a", "192.0.2.0/24"))
	if err != nil {
		t.Fatalf("CreateBanRule(site_a): %v", err)
	}
	siteA2, err := st.CreateBanRule(ctx, testManualBan("ban_site_a2", ban.ScopeSite, "site_a", "198.51.100.0/24"))
	if err != nil {
		t.Fatalf("CreateBanRule(site_a2): %v", err)
	}
	if siteA.SiteID != "site_a" || siteA.Scope != ban.ScopeSite {
		t.Fatalf("created site rule = %+v", siteA)
	}
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_site_b", ban.ScopeSite, "site_b", "192.0.2.0/24")); err != nil {
		t.Fatalf("CreateBanRule(site_b same CIDR): %v", err)
	}

	// Same CIDR is unique per scope/site.
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_dup_global", ban.ScopeGlobal, "", "192.0.2.0/24")); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate global error = %v, want ErrConflict", err)
	}
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_dup_site", ban.ScopeSite, "site_a", "192.0.2.0/24")); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate site error = %v, want ErrConflict", err)
	}
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_missing_site", ban.ScopeSite, "site_missing", "198.51.100.0/24")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing site error = %v, want ErrNotFound", err)
	}
	if _, err := st.CreateBanRule(ctx, ban.Rule{
		ID: "ban_bad", Scope: ban.ScopeGlobal, CIDR: "192.0.2.1/24", Enabled: true,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid CIDR error = %v, want ErrInvalidInput", err)
	}

	rules, err := st.ListBanRules(ctx)
	if err != nil || len(rules) != 4 {
		t.Fatalf("ListBanRules = %+v, %v", rules, err)
	}

	current, err := st.GetBanRule(ctx, "ban_global")
	if err != nil {
		t.Fatalf("GetBanRule: %v", err)
	}
	expiry := "2026-12-20T00:00:00Z"
	update := current
	update.CIDR = "2001:db8::/32"
	update.Note = "updated"
	update.ExpiresAt = &expiry
	if _, err := st.UpdateBanRule(ctx, update, "2006-01-01T00:00:00Z"); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale update error = %v, want ErrPreconditionFailed", err)
	}
	updated, err := st.UpdateBanRule(ctx, update, current.UpdatedAt)
	if err != nil {
		t.Fatalf("UpdateBanRule: %v", err)
	}
	if updated.CreatedAt != current.CreatedAt {
		t.Fatalf("created_at changed: %q -> %q", current.CreatedAt, updated.CreatedAt)
	}
	if updated.CIDR != "2001:db8::/32" || updated.Note != "updated" {
		t.Fatalf("updated rule = %+v", updated)
	}
	if updated.UpdatedAt == current.UpdatedAt {
		t.Fatalf("updated_at did not advance: %q", updated.UpdatedAt)
	}
	if updated.ExpiresAt == nil || *updated.ExpiresAt != expiry {
		t.Fatalf("updated expires_at = %v", updated.ExpiresAt)
	}

	// Updating to a duplicate CIDR in the same scope is a conflict.
	siteUpdate := siteA
	siteUpdate.CIDR = "2001:db8::/32"
	if _, err := st.UpdateBanRule(ctx, siteUpdate, siteA.UpdatedAt); err != nil {
		t.Fatalf("UpdateBanRule(site_a): %v", err)
	}
	dupUpdate := siteA2
	dupUpdate.CIDR = "2001:db8::/32"
	if _, err := st.UpdateBanRule(ctx, dupUpdate, siteA2.UpdatedAt); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate site update error = %v, want ErrConflict", err)
	}

	if err := st.DeleteBanRule(ctx, "ban_global", "2006-01-01T00:00:00Z"); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale delete error = %v, want ErrPreconditionFailed", err)
	}
	if err := st.DeleteBanRule(ctx, "ban_global", updated.UpdatedAt); err != nil {
		t.Fatalf("DeleteBanRule: %v", err)
	}
	if _, err := st.GetBanRule(ctx, "ban_global"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetBanRule after delete error = %v, want ErrNotFound", err)
	}
}

func TestBanPolicyDefaultsAndUpdates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)

	policy, err := st.GetBanPolicy(ctx)
	if err != nil {
		t.Fatalf("GetBanPolicy: %v", err)
	}
	if policy.Enabled || policy.BanScope != ban.ScopeSite || policy.UpdatedAt == "" {
		t.Fatalf("default policy = %+v", policy)
	}
	if !reflect.DeepEqual(policy.TiersSeconds, []int{300, 3600, 14400}) {
		t.Fatalf("default tiers = %v", policy.TiersSeconds)
	}

	next := policy
	next.Enabled = true
	next.Threshold = 3
	next.WindowSeconds = 30
	next.TiersSeconds = []int{60, 120}
	next.BanScope = ban.ScopeGlobal
	if _, err := st.UpdateBanPolicy(ctx, next, "2006-01-01T00:00:00Z"); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("stale policy update error = %v, want ErrPreconditionFailed", err)
	}
	saved, err := st.UpdateBanPolicy(ctx, next, policy.UpdatedAt)
	if err != nil {
		t.Fatalf("UpdateBanPolicy: %v", err)
	}
	if !saved.Enabled || saved.Threshold != 3 || saved.WindowSeconds != 30 ||
		saved.BanScope != ban.ScopeGlobal || !reflect.DeepEqual(saved.TiersSeconds, []int{60, 120}) {
		t.Fatalf("saved policy = %+v", saved)
	}
	if saved.UpdatedAt == policy.UpdatedAt {
		t.Fatalf("policy updated_at did not advance")
	}

	invalid := saved
	invalid.BanScope = "invalid"
	if _, err := st.UpdateBanPolicy(ctx, invalid, saved.UpdatedAt); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid policy error = %v, want ErrInvalidInput", err)
	}
	reloaded, err := st.GetBanPolicy(ctx)
	if err != nil || reloaded.BanScope != ban.ScopeGlobal || reloaded.Threshold != 3 {
		t.Fatalf("GetBanPolicy after failed update = %+v, %v", reloaded, err)
	}
}

func TestBanRuntimeStateLifecycleAndSiteCascade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	seedTestSite(t, st, "site_a", "a.example")
	seedTestSite(t, st, "site_b", "b.example")

	if _, err := st.CreateBanRule(ctx, testManualBan("ban_site_a", ban.ScopeSite, "site_a", "192.0.2.1")); err != nil {
		t.Fatalf("create site rule: %v", err)
	}
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_global", ban.ScopeGlobal, "", "192.0.2.2")); err != nil {
		t.Fatalf("create global rule: %v", err)
	}

	states := []ban.RuntimeState{
		{
			Scope: ban.ScopeSite, SiteID: "site_a", IP: "192.0.2.1", Family: 4,
			DayKey: "2026-12-19", DailyBanCount: 2, TierIndex: 1,
			BanUntilSec: 100, OffenseWindowStartSec: 10, OffenseCount: 1, LastTriggerSec: 20,
		},
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::1", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0,
			BanUntilSec: 200, OffenseWindowStartSec: 30, OffenseCount: 2, LastTriggerSec: 40,
		},
	}
	if err := st.ReplaceBanRuntimeStates(ctx, states); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates: %v", err)
	}
	got, err := st.ListBanRuntimeStates(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("ListBanRuntimeStates = %+v, %v", got, err)
	}
	if got[0].Scope != ban.ScopeGlobal && got[0].Scope != ban.ScopeSite {
		t.Fatalf("unexpected states: %+v", got)
	}

	invalid := []ban.RuntimeState{
		{Scope: "bad", IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeGlobal, SiteID: "site_a", IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeSite, IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeSite, SiteID: "site_a", IP: "::ffff:192.0.2.1", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeSite, SiteID: "site_a", IP: "192.0.2.1", Family: 6, DayKey: "2026-12-19"},
		{Scope: ban.ScopeSite, SiteID: "site_a", IP: "192.0.2.1", Family: 4, DayKey: "bad"},
		{Scope: ban.ScopeSite, SiteID: "site_a", IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19", DailyBanCount: -1},
	}
	for i, state := range invalid {
		if err := st.ReplaceBanRuntimeStates(ctx, []ban.RuntimeState{state}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid state %d error = %v, want ErrInvalidInput", i, err)
		}
	}
	duplicate := []ban.RuntimeState{states[0], states[0]}
	if err := st.ReplaceBanRuntimeStates(ctx, duplicate); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate state error = %v, want ErrConflict", err)
	}

	// A failed replace leaves the previous snapshot intact.
	got, err = st.ListBanRuntimeStates(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("states after failed replace = %+v, %v", got, err)
	}

	if err := st.DeleteBanRuntimeState(ctx, ban.ScopeSite, "site_a", "192.0.2.1", 4); err != nil {
		t.Fatalf("DeleteBanRuntimeState: %v", err)
	}
	got, err = st.ListBanRuntimeStates(ctx)
	if err != nil || len(got) != 1 || got[0].Scope != ban.ScopeGlobal {
		t.Fatalf("states after delete = %+v, %v", got, err)
	}

	// Site deletion cascades manual site rules and removes site runtime state,
	// while leaving global rules and global runtime state untouched.
	statesWithSiteB := append(append([]ban.RuntimeState(nil), states...), ban.RuntimeState{
		Scope: ban.ScopeSite, SiteID: "site_b", IP: "192.0.2.2", Family: 4,
		DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0,
		BanUntilSec: 300, LastTriggerSec: 100,
	})
	if err := st.ReplaceBanRuntimeStates(ctx, statesWithSiteB); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates before cascade: %v", err)
	}
	if err := st.DeleteSite(ctx, "site_a", 1); err != nil {
		t.Fatalf("DeleteSite(site_a): %v", err)
	}
	rules, err := st.ListBanRules(ctx)
	if err != nil || len(rules) != 1 || rules[0].ID != "ban_global" {
		t.Fatalf("rules after site delete = %+v, %v", rules, err)
	}
	got, err = st.ListBanRuntimeStates(ctx)
	if err != nil {
		t.Fatalf("ListBanRuntimeStates after site delete: %v", err)
	}
	foundSiteB := false
	foundGlobal := false
	for _, state := range got {
		if state.Scope == ban.ScopeSite && state.SiteID == "site_a" {
			t.Fatalf("site_a runtime state survived site delete: %+v", state)
		}
		if state.Scope == ban.ScopeSite && state.SiteID == "site_b" {
			foundSiteB = true
		}
		if state.Scope == ban.ScopeGlobal {
			foundGlobal = true
		}
	}
	if !foundSiteB || !foundGlobal {
		t.Fatalf("site delete removed unrelated runtime states: %+v", got)
	}

	if err := st.ClearBanRuntimeStates(ctx); err != nil {
		t.Fatalf("ClearBanRuntimeStates: %v", err)
	}
	got, err = st.ListBanRuntimeStates(ctx)
	if err != nil || len(got) != 0 {
		t.Fatalf("states after clear = %+v, %v", got, err)
	}

	if err := st.ReplaceBanRuntimeStates(ctx, []ban.RuntimeState{
		{
			Scope: ban.ScopeGlobal, IP: "192.0.2.1", Family: 4, DayKey: "2026-01-01",
			BanUntilSec: 1, LastTriggerSec: 1,
		},
		{
			Scope: ban.ScopeGlobal, IP: "192.0.2.2", Family: 4, DayKey: "2026-12-19",
			BanUntilSec: 1, LastTriggerSec: 1,
		},
	}); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates for purge: %v", err)
	}
	affected, err := st.PurgeBanRuntimeStatesBefore(ctx, "2026-12-01")
	if err != nil || affected != 1 {
		t.Fatalf("PurgeBanRuntimeStatesBefore = %d, %v; want 1", affected, err)
	}
	got, err = st.ListBanRuntimeStates(ctx)
	if err != nil || len(got) != 1 || got[0].IP != "192.0.2.2" {
		t.Fatalf("states after purge = %+v, %v", got, err)
	}
}

func TestBanSiteRuleRequiresExistingSiteOnDeleteCascade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := openTestStore(t)
	seedTestSite(t, st, "site_a", "a.example")
	if _, err := st.CreateBanRule(ctx, testManualBan("ban_site_a", ban.ScopeSite, "site_a", "198.51.100.0/24")); err != nil {
		t.Fatalf("CreateBanRule: %v", err)
	}
	if err := st.DeleteSite(ctx, "site_a", 1); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	rules, err := st.ListBanRules(ctx)
	if err != nil || len(rules) != 0 {
		t.Fatalf("site rules after delete = %+v, %v", rules, err)
	}
}
