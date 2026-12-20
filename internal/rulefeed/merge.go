package rulefeed

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

// Candidate is the validated catalog selected for one feed snapshot together
// with its canonical minimal rule package and per-rule metadata.
type Candidate struct {
	Catalog          ruledata.Catalog
	PackageJSON      string
	PackageSHA256    string
	Metadata         []store.RuleFeedRuleMeta
	Channel          string
	SubscriptionHint string
}

// BuildCandidate applies the free/subscription channel semantics:
//
//   - A subscription full snapshot replaces the entire runtime catalog, but is
//     rejected when it would downgrade an installed rule version.
//   - A free snapshot (no usable token, or a token response that omits/older-
//     versions an unexpired paid rule) merges by rule ID/version: new and
//     upgraded free rules are applied, local higher versions are kept, local
//     unexpired paid subscription rules are retained, and offline-imported
//     rules are retained.
func BuildCandidate(
	localCatalog ruledata.Catalog,
	localMetadata []store.RuleFeedRuleMeta,
	verified VerifiedFeed,
	tokenSent bool,
	now time.Time,
) (Candidate, error) {
	localMetaByID := make(map[string]store.RuleFeedRuleMeta, len(localMetadata))
	for _, meta := range localMetadata {
		if meta.Origin == "" {
			meta.Origin = store.RuleFeedOriginOffline
		}
		localMetaByID[meta.RuleID] = meta
	}
	incomingByID := make(map[string]FeedRule, len(verified.Rules))
	for _, rule := range verified.Rules {
		incomingByID[rule.ID] = rule
	}

	fullSnapshot := tokenSent && !hasUnexpiredPaidConflict(localMetadata, incomingByID, now)
	if fullSnapshot {
		for _, rule := range verified.Rules {
			if localMeta, ok := localMetaByID[rule.ID]; ok &&
				localMeta.Origin == store.RuleFeedOriginFeed &&
				localMeta.Version > rule.Version {
				return Candidate{}, fmt.Errorf(
					"%w: 订阅快照将规则 %q 从 version %d 降级为 %d",
					ErrDowngrade,
					rule.ID,
					localMeta.Version,
					rule.Version,
				)
			}
		}
		rules := make([]ruledata.Rule, 0, len(verified.Rules))
		metadata := make([]store.RuleFeedRuleMeta, 0, len(verified.Rules))
		for _, rule := range verified.Rules {
			rules = append(rules, catalogRuleFromFeed(rule))
			metadata = append(metadata, feedRuleMeta(rule))
		}
		candidate, err := assembleCandidate(
			rules,
			metadata,
			store.RuleFeedChannelSubscription,
			"",
		)
		if err != nil {
			return Candidate{}, err
		}
		return candidate, nil
	}

	rulesByID := make(map[string]ruledata.Rule, len(localCatalog.Rules)+len(verified.Rules))
	metaByID := make(map[string]store.RuleFeedRuleMeta, len(localCatalog.Rules)+len(verified.Rules))
	for _, rule := range localCatalog.Rules {
		rulesByID[rule.ID] = rule
		meta, ok := localMetaByID[rule.ID]
		if !ok {
			meta = store.RuleFeedRuleMeta{
				RuleID: rule.ID,
				Origin: store.RuleFeedOriginOffline,
			}
		}
		metaByID[rule.ID] = meta
	}

	for _, rule := range verified.Rules {
		if _, exists := rulesByID[rule.ID]; exists {
			localMeta := metaByID[rule.ID]
			if localMeta.Version > rule.Version {
				// Never downgrade an installed rule version from an anonymous
				// or fallback free snapshot.
				continue
			}
		}
		rulesByID[rule.ID] = catalogRuleFromFeed(rule)
		metaByID[rule.ID] = feedRuleMeta(rule)
	}

	for _, localRule := range localCatalog.Rules {
		if _, present := incomingByID[localRule.ID]; present {
			continue
		}
		meta := metaByID[localRule.ID]
		switch {
		case meta.Origin == store.RuleFeedOriginOffline:
			// Offline administrator imports are not silently removed by an
			// anonymous free feed merge.
		case meta.Origin == store.RuleFeedOriginFeed && isPaidActive(meta, now):
			// Subscription lapses must not delete still-paid installed rules.
		default:
			delete(rulesByID, localRule.ID)
			delete(metaByID, localRule.ID)
		}
	}

	rules := make([]ruledata.Rule, 0, len(rulesByID))
	metadata := make([]store.RuleFeedRuleMeta, 0, len(metaByID))
	retainedPaid := false
	retainedOffline := false
	for _, meta := range metaByID {
		rule, ok := rulesByID[meta.RuleID]
		if !ok {
			continue
		}
		rules = append(rules, rule)
		metadata = append(metadata, meta)
		if meta.Origin == store.RuleFeedOriginOffline {
			retainedOffline = true
		}
		if meta.Origin == store.RuleFeedOriginFeed && isPaidActive(meta, now) {
			retainedPaid = true
		}
	}

	hint := freeChannelHint(tokenSent, retainedPaid, retainedOffline)
	return assembleCandidate(rules, metadata, store.RuleFeedChannelFree, hint)
}

func hasUnexpiredPaidConflict(
	localMetadata []store.RuleFeedRuleMeta,
	incoming map[string]FeedRule,
	now time.Time,
) bool {
	for _, meta := range localMetadata {
		if meta.Origin != store.RuleFeedOriginFeed || !isPaidActive(meta, now) {
			continue
		}
		rule, ok := incoming[meta.RuleID]
		if !ok || rule.Version < meta.Version {
			return true
		}
	}
	return false
}

func isPaidActive(meta store.RuleFeedRuleMeta, now time.Time) bool {
	if meta.BaselineFree || meta.FreeAt == "" {
		return false
	}
	freeAt, err := time.Parse(time.RFC3339Nano, meta.FreeAt)
	if err != nil {
		return false
	}
	return freeAt.After(now)
}

func freeChannelHint(tokenSent, retainedPaid, retainedOffline bool) string {
	if tokenSent {
		return "收到免费规则快照；订阅 token 可能无效或已过期，已按规则 ID/version 合并并保留未到期订阅规则"
	}
	parts := make([]string, 0, 2)
	if retainedPaid {
		parts = append(parts, "已按免费规则快照合并并保留未到期订阅规则")
	}
	if retainedOffline {
		parts = append(parts, "已保留离线导入规则")
	}
	if len(parts) == 0 {
		return ""
	}
	return "未使用订阅 token；" + strings.Join(parts, "；")
}

func feedRuleMeta(rule FeedRule) store.RuleFeedRuleMeta {
	return store.RuleFeedRuleMeta{
		RuleID:       rule.ID,
		Version:      rule.Version,
		PublishedAt:  rule.PublishedAt,
		FreeAt:       rule.FreeAt,
		BaselineFree: rule.BaselineFree,
		Deprecated:   rule.Deprecated,
		Origin:       store.RuleFeedOriginFeed,
	}
}

func assembleCandidate(
	rules []ruledata.Rule,
	metadata []store.RuleFeedRuleMeta,
	channel string,
	hint string,
) (Candidate, error) {
	slices.SortFunc(rules, func(a, b ruledata.Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	slices.SortFunc(metadata, func(a, b store.RuleFeedRuleMeta) int {
		return strings.Compare(a.RuleID, b.RuleID)
	})
	if len(rules) != len(metadata) {
		return Candidate{}, fmt.Errorf(
			"%w: rule metadata count %d does not match %d rules",
			ErrInvalidFeed,
			len(metadata),
			len(rules),
		)
	}
	for index := range rules {
		if rules[index].ID != metadata[index].RuleID {
			return Candidate{}, fmt.Errorf(
				"%w: rule metadata does not match rule %q",
				ErrInvalidFeed,
				rules[index].ID,
			)
		}
	}
	catalog, err := ruledata.BuildCustomCatalog(rules)
	if err != nil {
		return Candidate{}, fmt.Errorf("%w: %v", ErrInvalidFeed, err)
	}
	packageJSON, err := ruledata.MarshalRulePackage(catalog)
	if err != nil {
		return Candidate{}, fmt.Errorf("%w: encode rule package: %v", ErrInvalidFeed, err)
	}
	if len(packageJSON) > ruledata.MaxCatalogBytes {
		return Candidate{}, fmt.Errorf(
			"%w: encoded rule package exceeds %d bytes",
			ErrInvalidFeed,
			ruledata.MaxCatalogBytes,
		)
	}
	sum := sha256.Sum256(packageJSON)
	return Candidate{
		Catalog:          catalog,
		PackageJSON:      string(packageJSON),
		PackageSHA256:    hex.EncodeToString(sum[:]),
		Metadata:         metadata,
		Channel:          channel,
		SubscriptionHint: hint,
	}, nil
}

func marshalRuleMetadata(metadata []store.RuleFeedRuleMeta) (string, error) {
	if metadata == nil {
		metadata = []store.RuleFeedRuleMeta{}
	}
	sorted := append([]store.RuleFeedRuleMeta(nil), metadata...)
	slices.SortFunc(sorted, func(a, b store.RuleFeedRuleMeta) int {
		return strings.Compare(a.RuleID, b.RuleID)
	})
	data, err := json.Marshal(sorted)
	if err != nil {
		return "", fmt.Errorf("encode rule feed metadata: %w", err)
	}
	return string(data), nil
}

func metadataEqual(a, b []store.RuleFeedRuleMeta) bool {
	if len(a) != len(b) {
		return false
	}
	sortedA := append([]store.RuleFeedRuleMeta(nil), a...)
	sortedB := append([]store.RuleFeedRuleMeta(nil), b...)
	slices.SortFunc(sortedA, func(x, y store.RuleFeedRuleMeta) int {
		return strings.Compare(x.RuleID, y.RuleID)
	})
	slices.SortFunc(sortedB, func(x, y store.RuleFeedRuleMeta) int {
		return strings.Compare(x.RuleID, y.RuleID)
	})
	for index := range sortedA {
		left, right := sortedA[index], sortedB[index]
		if left.Origin == "" {
			left.Origin = store.RuleFeedOriginOffline
		}
		if right.Origin == "" {
			right.Origin = store.RuleFeedOriginOffline
		}
		if left != right {
			return false
		}
	}
	return true
}

func catalogRulesEqual(a, b ruledata.Rule) bool {
	if a.ID != b.ID ||
		a.Name != b.Name ||
		a.Family != b.Family ||
		a.Confidence != b.Confidence ||
		a.Matcher != b.Matcher ||
		a.DefaultEnabled != b.DefaultEnabled ||
		!slices.Equal(a.Patterns, b.Patterns) ||
		!slices.Equal(a.Keys, b.Keys) ||
		!slices.Equal(a.Fields, b.Fields) {
		return false
	}
	if (a.Requires == nil) != (b.Requires == nil) {
		return false
	}
	if a.Requires != nil && *a.Requires != *b.Requires {
		return false
	}
	return true
}
