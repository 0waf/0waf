package policy

import (
	"fmt"
	"time"
)

const (
	// Allowlist bypass mask bits.
	BypassGeo    uint8 = 1 << 0
	BypassCC     uint8 = 1 << 1
	BypassHTTP   uint8 = 1 << 2
	BypassCommon uint8 = 1 << 3
	BypassVuln   uint8 = 1 << 4
	BypassBan    uint8 = 1 << 5

	// MaxBypassMask bounds the allowlist bypass bit set.
	MaxBypassMask = BypassGeo | BypassCC | BypassHTTP | BypassCommon | BypassVuln | BypassBan

	// MaxAllowlistRules bounds the number of allowlist rules in a document.
	MaxAllowlistRules = 4096
)

// Allowlist configures client CIDR/path/method allow rules.
type Allowlist struct {
	Enabled bool            `json:"enabled"`
	Rules   []AllowlistRule `json:"rules"`
}

// AllowlistRule is one allowlist entry. Path.Type is any, exact, or prefix.
// ExpiresAt is RFC3339 text or null. Expired is a computed response marker and
// is never part of the canonical policy hash.
type AllowlistRule struct {
	ID         string       `json:"id"`
	CIDR       string       `json:"cidr"`
	Path       PathSelector `json:"path"`
	Methods    []string     `json:"methods"`
	ExpiresAt  *string      `json:"expires_at"`
	BypassMask uint8        `json:"bypass_mask"`
	Enabled    bool         `json:"enabled"`
	Expired    bool         `json:"expired,omitempty"`
}

// DefaultAllowlist returns the disabled empty allowlist defaults.
func DefaultAllowlist() Allowlist {
	return Allowlist{
		Enabled: false,
		Rules:   []AllowlistRule{},
	}
}

type allowlistInput struct {
	Enabled *bool                `json:"enabled"`
	Rules   []allowlistRuleInput `json:"rules"`
}

// allowlistRuleInput is the canonical wire form: a nested path selector and a
// numeric bypass mask. jsonstrict rejects unknown fields (including the old
// path_type/path_kind/path_value/bypass aliases).
type allowlistRuleInput struct {
	ID         string       `json:"id"`
	CIDR       string       `json:"cidr"`
	Path       PathSelector `json:"path"`
	Methods    []string     `json:"methods"`
	ExpiresAt  *string      `json:"expires_at"`
	BypassMask uint8        `json:"bypass_mask"`
	Enabled    *bool        `json:"enabled"`
}

func normalizeAllowlist(allowlist Allowlist) (Allowlist, error) {
	if len(allowlist.Rules) > MaxAllowlistRules {
		return Allowlist{}, fmt.Errorf("allowlist.rules has more than %d entries", MaxAllowlistRules)
	}

	rules := make([]AllowlistRule, len(allowlist.Rules))
	for i, rule := range allowlist.Rules {
		normalized, err := normalizeAllowlistRule(fmt.Sprintf("allowlist.rules[%d]", i), rule)
		if err != nil {
			return Allowlist{}, err
		}
		rules[i] = normalized
	}
	if err := sortRulesByID(rules, func(rule AllowlistRule) string { return rule.ID }, "allowlist.rules"); err != nil {
		return Allowlist{}, err
	}
	if rules == nil {
		rules = []AllowlistRule{}
	}
	allowlist.Rules = rules
	return allowlist, nil
}

func normalizeAllowlistRule(prefix string, rule AllowlistRule) (AllowlistRule, error) {
	if err := validateIDField(prefix+".id", rule.ID); err != nil {
		return AllowlistRule{}, err
	}
	cidr, err := normalizeCIDR(rule.CIDR)
	if err != nil {
		return AllowlistRule{}, fmt.Errorf("%s.cidr: %w", prefix, err)
	}
	path, err := normalizePathSelector(rule.Path)
	if err != nil {
		return AllowlistRule{}, fmt.Errorf("%s.path: %w", prefix, err)
	}
	methods, err := normalizeMethods(rule.Methods)
	if err != nil {
		return AllowlistRule{}, fmt.Errorf("%s.methods: %w", prefix, err)
	}
	expiry, err := normalizeExpiry(rule.ExpiresAt)
	if err != nil {
		return AllowlistRule{}, fmt.Errorf("%s.expires_at: %w", prefix, err)
	}
	if rule.BypassMask&^MaxBypassMask != 0 {
		return AllowlistRule{}, fmt.Errorf(
			"%s.bypass_mask 0x%02x has unsupported bits (max 0x%02x)",
			prefix,
			rule.BypassMask,
			MaxBypassMask,
		)
	}
	return AllowlistRule{
		ID:         rule.ID,
		CIDR:       cidr,
		Path:       path,
		Methods:    methods,
		ExpiresAt:  expiry,
		BypassMask: rule.BypassMask,
		Enabled:    rule.Enabled,
	}, nil
}

// IsExpired reports whether the rule expiry is at or before now. Rules without
// an expiry never expire.
func (r AllowlistRule) IsExpired(now time.Time) bool {
	return expiryIsPast(r.ExpiresAt, now)
}
