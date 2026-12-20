package ban

import (
	"errors"
	"fmt"
)

const (
	MinThreshold     = 1
	MaxThreshold     = 100000
	MinWindowSeconds = 1
	MaxWindowSeconds = 86400
	MaxTiers         = 8
	MinTierSeconds   = 1
	MaxTierSeconds   = 604800

	DefaultThreshold     = 10
	DefaultWindowSeconds = 120
)

var defaultTiers = []int{300, 3600, 14400}

// DefaultPolicy returns a fresh copy of the default disabled global policy:
// only interception, no automatic bans, site-scoped bans when enabled.
func DefaultPolicy() Policy {
	return Policy{
		Enabled:       false,
		Threshold:     DefaultThreshold,
		WindowSeconds: DefaultWindowSeconds,
		TiersSeconds:  append([]int(nil), defaultTiers...),
		BanScope:      ScopeSite,
	}
}

// ValidatePolicy checks the policy ranges and required enum fields.
func ValidatePolicy(policy Policy) error {
	if policy.Threshold < MinThreshold || policy.Threshold > MaxThreshold {
		return fmt.Errorf(
			"threshold must be between %d and %d",
			MinThreshold,
			MaxThreshold,
		)
	}
	if policy.WindowSeconds < MinWindowSeconds || policy.WindowSeconds > MaxWindowSeconds {
		return fmt.Errorf(
			"window_seconds must be between %d and %d",
			MinWindowSeconds,
			MaxWindowSeconds,
		)
	}
	if len(policy.TiersSeconds) < 1 || len(policy.TiersSeconds) > MaxTiers {
		return fmt.Errorf("tiers_seconds must contain between 1 and %d entries", MaxTiers)
	}
	for i, seconds := range policy.TiersSeconds {
		if seconds < MinTierSeconds || seconds > MaxTierSeconds {
			return fmt.Errorf(
				"tiers_seconds[%d] must be between %d and %d seconds",
				i,
				MinTierSeconds,
				MaxTierSeconds,
			)
		}
	}
	switch policy.BanScope {
	case ScopeSite, ScopeGlobal:
	default:
		return errors.New("ban_scope must be site or global")
	}
	return nil
}

// NormalizePolicy returns a defensively copied policy.
func NormalizePolicy(policy Policy) Policy {
	out := policy
	out.TiersSeconds = append([]int(nil), policy.TiersSeconds...)
	return out
}

// TierDuration returns the configured duration for the current daily ban
// count (1-based). Counts beyond the highest tier remain on the highest tier.
func TierDuration(tiers []int, dailyBanCount int) int {
	if len(tiers) == 0 {
		return 0
	}
	if dailyBanCount < 1 {
		dailyBanCount = 1
	}
	index := dailyBanCount - 1
	if index >= len(tiers) {
		index = len(tiers) - 1
	}
	return tiers[index]
}
