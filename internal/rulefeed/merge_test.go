package rulefeed

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

func testVerifiedFeed(
	t *testing.T,
	signer *testFeedSigner,
	sequence int64,
	rules []testFeedPayloadRule,
) VerifiedFeed {
	t.Helper()
	verified, err := VerifyEnvelope(signer.envelope(t, sequence, rules), signer.keys())
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	return verified
}

func testLocalState(
	t *testing.T,
	localRules []testFeedPayloadRule,
	origins map[string]string,
) (ruledata.Catalog, []store.RuleFeedRuleMeta) {
	t.Helper()
	catalog, err := catalogFromFeedRules(feedRulesFromTest(localRules))
	if err != nil {
		t.Fatalf("catalogFromFeedRules: %v", err)
	}
	metadata := make([]store.RuleFeedRuleMeta, 0, len(localRules))
	for _, rule := range localRules {
		meta := feedRuleMeta(feedRuleFromTest(rule))
		if origin, ok := origins[rule.ID]; ok {
			meta.Origin = origin
		}
		metadata = append(metadata, meta)
	}
	return catalog, metadata
}

func catalogRuleByID(t *testing.T, catalog ruledata.Catalog, id string) ruledata.Rule {
	t.Helper()
	for _, rule := range catalog.Rules {
		if rule.ID == id {
			return rule
		}
	}
	t.Fatalf("catalog does not contain rule %q", id)
	return ruledata.Rule{}
}

func metaByID(t *testing.T, metadata []store.RuleFeedRuleMeta, id string) store.RuleFeedRuleMeta {
	t.Helper()
	for _, meta := range metadata {
		if meta.RuleID == id {
			return meta
		}
	}
	t.Fatalf("metadata does not contain rule %q", id)
	return store.RuleFeedRuleMeta{}
}

func TestBuildCandidateFreeMergePreservesPaidAndDoesNotDowngrade(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	paidRule := testRule("paid.rule", 2, false, "2027-01-19T10:00:00Z")
	freeRuleLocal := testRule("free.rule", 1, true, "2026-12-01T10:00:00Z")
	localHigher := testRule("local.higher", 4, true, "2026-12-01T10:00:00Z")
	expiredRule := testRule("expired.rule", 1, false, "2026-12-01T10:00:00Z")
	offlineRule := testRule("offline.rule", 1, true, "")
	offlineRule.Patterns = []string{"offline-pattern"}
	unmanagedRule := testRule("unmanaged.rule", 1, true, "")

	localRules := []testFeedPayloadRule{
		paidRule,
		freeRuleLocal,
		localHigher,
		expiredRule,
		offlineRule,
		unmanagedRule,
	}
	origins := map[string]string{
		"offline.rule": store.RuleFeedOriginOffline,
	}
	localCatalog, localMetadata := testLocalState(t, localRules, origins)
	// Simulate an older catalog row without metadata for unmanaged.rule.
	filtered := localMetadata[:0]
	for _, meta := range localMetadata {
		if meta.RuleID != "unmanaged.rule" {
			filtered = append(filtered, meta)
		}
	}
	localMetadata = filtered

	freeRuleIncoming := testRule("free.rule", 2, true, "2026-12-01T10:00:00Z")
	freeRuleIncoming.Patterns = []string{"union select updated"}
	newRule := testRule("new.rule", 1, true, "2026-12-20T10:00:00Z")
	paidOldFree := testRule("paid.rule", 1, true, "2026-12-01T10:00:00Z")
	localHigherIncoming := testRule("local.higher", 3, true, "2026-12-01T10:00:00Z")
	verified := testVerifiedFeed(t, signer, 10, []testFeedPayloadRule{
		freeRuleIncoming,
		newRule,
		paidOldFree,
		localHigherIncoming,
	})

	candidate, err := BuildCandidate(localCatalog, localMetadata, verified, false, now)
	if err != nil {
		t.Fatalf("BuildCandidate: %v", err)
	}
	if candidate.Channel != store.RuleFeedChannelFree {
		t.Fatalf("channel = %q, want free", candidate.Channel)
	}
	for _, want := range []string{"paid.rule", "free.rule", "local.higher", "new.rule", "offline.rule", "unmanaged.rule"} {
		catalogRuleByID(t, candidate.Catalog, want)
	}
	if containsRuleID(candidate.Catalog.Rules, "expired.rule") {
		t.Fatal("expired rule absent from free snapshot was not removed")
	}
	if got := catalogRuleByID(t, candidate.Catalog, "free.rule").Patterns; len(got) != 1 || got[0] != "union select updated" {
		t.Fatalf("free.rule patterns = %v, want upgraded content", got)
	}
	if got := catalogRuleByID(t, candidate.Catalog, "local.higher").DefaultEnabled; !got {
		t.Fatal("local.higher rule unexpectedly changed")
	}
	if got := catalogRuleByID(t, candidate.Catalog, "paid.rule").Patterns; len(got) != 1 || got[0] != "union select" {
		t.Fatalf("paid.rule content downgraded: %v", got)
	}

	paidMeta := metaByID(t, candidate.Metadata, "paid.rule")
	paidFreeAt, err := time.Parse(time.RFC3339Nano, paidMeta.FreeAt)
	if err != nil {
		t.Fatalf("parse paid free_at: %v", err)
	}
	if paidMeta.Version != 2 || paidMeta.Origin != store.RuleFeedOriginFeed ||
		!paidFreeAt.After(now) {
		t.Fatalf("paid metadata = %+v", paidMeta)
	}
	freeMeta := metaByID(t, candidate.Metadata, "free.rule")
	if freeMeta.Version != 2 || freeMeta.Origin != store.RuleFeedOriginFeed {
		t.Fatalf("free metadata = %+v", freeMeta)
	}
	higherMeta := metaByID(t, candidate.Metadata, "local.higher")
	if higherMeta.Version != 4 {
		t.Fatalf("local.higher metadata version = %d, want 4", higherMeta.Version)
	}
	if got := metaByID(t, candidate.Metadata, "offline.rule").Origin; got != store.RuleFeedOriginOffline {
		t.Fatalf("offline.rule origin = %q", got)
	}
	if got := metaByID(t, candidate.Metadata, "unmanaged.rule").Origin; got != store.RuleFeedOriginOffline {
		t.Fatalf("unmanaged.rule origin = %q", got)
	}
	if !strings.Contains(candidate.SubscriptionHint, "未到期订阅规则") ||
		!strings.Contains(candidate.SubscriptionHint, "离线导入规则") {
		t.Fatalf("subscription hint = %q", candidate.SubscriptionHint)
	}
	if len(candidate.PackageSHA256) != 64 || candidate.PackageJSON == "" {
		t.Fatalf("candidate package metadata missing: sha=%q", candidate.PackageSHA256)
	}
	reparsed, err := ruledata.ParseRulePackageJSON([]byte(candidate.PackageJSON))
	if err != nil {
		t.Fatalf("parse candidate package: %v", err)
	}
	if reparsed.RuleCount != candidate.Catalog.RuleCount ||
		reparsed.RulesetVersion != candidate.Catalog.RulesetVersion {
		t.Fatalf("candidate package/catalog mismatch: %+v vs %+v", reparsed, candidate.Catalog)
	}
}

func TestBuildCandidateFreeMergeReplacesSameVersionContent(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	localRule := testRule("same.version", 2, true, "2026-12-01T10:00:00Z")
	localRule.Patterns = []string{"old-pattern"}
	localCatalog, localMetadata := testLocalState(t, []testFeedPayloadRule{localRule}, nil)
	incoming := testRule("same.version", 2, true, "2026-12-01T10:00:00Z")
	incoming.Patterns = []string{"new-pattern"}
	verified := testVerifiedFeed(t, signer, 3, []testFeedPayloadRule{incoming})
	candidate, err := BuildCandidate(localCatalog, localMetadata, verified, false, now)
	if err != nil {
		t.Fatalf("BuildCandidate: %v", err)
	}
	got := catalogRuleByID(t, candidate.Catalog, "same.version")
	if len(got.Patterns) != 1 || got.Patterns[0] != "new-pattern" {
		t.Fatalf("same-version content was not refreshed: %+v", got)
	}
}

func TestBuildCandidateTokenSentDetectsFreeSnapshotAndKeepsPaidRule(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	paid := testRule("paid.rule", 3, false, "2027-01-19T10:00:00Z")
	free := testRule("free.rule", 1, true, "2026-12-01T10:00:00Z")
	localCatalog, localMetadata := testLocalState(t, []testFeedPayloadRule{paid, free}, nil)
	// A free snapshot omits the unexpired paid rule. The service treats this as
	// a free snapshot even though a token was attached (expired/invalid token).
	incomingFree := testRule("free.rule", 2, true, "2026-12-01T10:00:00Z")
	verified := testVerifiedFeed(t, signer, 5, []testFeedPayloadRule{incomingFree})
	candidate, err := BuildCandidate(localCatalog, localMetadata, verified, true, now)
	if err != nil {
		t.Fatalf("BuildCandidate: %v", err)
	}
	if candidate.Channel != store.RuleFeedChannelFree {
		t.Fatalf("channel = %q, want free fallback", candidate.Channel)
	}
	catalogRuleByID(t, candidate.Catalog, "paid.rule")
	if got := metaByID(t, candidate.Metadata, "paid.rule").Version; got != 3 {
		t.Fatalf("paid.rule version = %d, want 3", got)
	}
	if !strings.Contains(candidate.SubscriptionHint, "订阅 token 可能无效或已过期") {
		t.Fatalf("hint = %q", candidate.SubscriptionHint)
	}
}

func TestBuildCandidateSubscriptionFullReplaceAndDowngradeRejection(t *testing.T) {
	t.Parallel()
	signer := newTestFeedSigner(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	localFree := testRule("free.rule", 1, true, "2026-12-01T10:00:00Z")
	offlineRule := testRule("offline.rule", 1, true, "")
	localCatalog, localMetadata := testLocalState(
		t,
		[]testFeedPayloadRule{localFree, offlineRule},
		map[string]string{"offline.rule": store.RuleFeedOriginOffline},
	)
	subRule := testRule("sub.rule", 5, false, "2027-01-19T10:00:00Z")
	freeRule := testRule("free.rule", 2, true, "2026-12-01T10:00:00Z")
	verified := testVerifiedFeed(t, signer, 8, []testFeedPayloadRule{subRule, freeRule})

	candidate, err := BuildCandidate(localCatalog, localMetadata, verified, true, now)
	if err != nil {
		t.Fatalf("BuildCandidate: %v", err)
	}
	if candidate.Channel != store.RuleFeedChannelSubscription || candidate.SubscriptionHint != "" {
		t.Fatalf("channel/hint = %q/%q", candidate.Channel, candidate.SubscriptionHint)
	}
	if len(candidate.Catalog.Rules) != 2 ||
		!containsRuleID(candidate.Catalog.Rules, "sub.rule") ||
		!containsRuleID(candidate.Catalog.Rules, "free.rule") ||
		containsRuleID(candidate.Catalog.Rules, "offline.rule") {
		t.Fatalf("full snapshot catalog = %+v", candidate.Catalog.Rules)
	}

	// Same sequence/higher rule version local state, lower incoming version:
	// a subscription snapshot must reject downgrades.
	downgradeLocal, downgradeMeta := testLocalState(t, []testFeedPayloadRule{
		testRule("sub.rule", 6, true, "2026-12-01T10:00:00Z"),
	}, nil)
	downgradeFeed := testVerifiedFeed(t, signer, 9, []testFeedPayloadRule{
		testRule("sub.rule", 5, true, "2026-12-01T10:00:00Z"),
	})
	_, err = BuildCandidate(downgradeLocal, downgradeMeta, downgradeFeed, true, now)
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("BuildCandidate downgrade error = %v, want ErrDowngrade", err)
	}
}

func TestAssembleCandidateRejectsMismatchedMetadata(t *testing.T) {
	t.Parallel()
	rules := []ruledata.Rule{{
		ID:             "a.rule",
		Family:         ruledata.FamilySQLi,
		Confidence:     ruledata.ConfidenceHigh,
		Matcher:        ruledata.MatcherLiteral,
		Patterns:       []string{"x"},
		Keys:           []string{},
		Fields:         []ruledata.Field{ruledata.FieldQuery},
		DefaultEnabled: true,
	}}
	if _, err := assembleCandidate(rules, nil, store.RuleFeedChannelFree, ""); !errors.Is(err, ErrInvalidFeed) {
		t.Fatalf("assembleCandidate error = %v, want ErrInvalidFeed", err)
	}
}
