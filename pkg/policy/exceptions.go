package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ExceptionTargetRuleID suppresses one detected rule by ID.
	ExceptionTargetRuleID = "rule_id"
	// ExceptionTargetFamily suppresses every rule in a detection family.
	ExceptionTargetFamily = "family"

	// MaxExceptionRules bounds the number of exception rules in one site.
	MaxExceptionRules = 4096
	// MaxExceptionCIDRs bounds the CIDR list of one exception rule.
	MaxExceptionCIDRs = 64
	// MaxExceptionTargetBytes bounds one rule ID or family name.
	MaxExceptionTargetBytes = 512
)

// Exceptions configures rule/family suppression scoped by path, method,
// client CIDR, and expiry.
type Exceptions struct {
	Enabled bool            `json:"enabled"`
	Rules   []ExceptionRule `json:"rules"`
}

// ExceptionRule is one exception entry. Expired is a computed response marker
// and is never part of the canonical policy hash or the compiled pack.
type ExceptionRule struct {
	ID        string          `json:"id"`
	Target    ExceptionTarget `json:"target"`
	Path      PathSelector    `json:"path"`
	Methods   []string        `json:"methods"`
	CIDRs     []string        `json:"cidrs"`
	ExpiresAt *string         `json:"expires_at"`
	Enabled   bool            `json:"enabled"`
	Expired   bool            `json:"expired,omitempty"`
}

// ExceptionTarget selects a rule ID or a detection family.
type ExceptionTarget struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// DefaultExceptions returns the disabled empty exception defaults.
func DefaultExceptions() Exceptions {
	return Exceptions{
		Enabled: false,
		Rules:   []ExceptionRule{},
	}
}

type exceptionsInput struct {
	Enabled *bool                `json:"enabled"`
	Rules   []exceptionRuleInput `json:"rules"`
}

type exceptionRuleInput struct {
	ID        string                `json:"id"`
	Target    *exceptionTargetInput `json:"target"`
	Path      *exceptionPathInput   `json:"path"`
	Methods   []string              `json:"methods"`
	CIDRs     []string              `json:"cidrs"`
	ExpiresAt *string               `json:"expires_at"`
	Enabled   *bool                 `json:"enabled"`
}

type exceptionTargetInput struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type exceptionPathInput struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

func normalizeExceptions(exceptions Exceptions) (Exceptions, error) {
	if len(exceptions.Rules) > MaxExceptionRules {
		return Exceptions{}, fmt.Errorf(
			"exceptions.rules has more than %d entries",
			MaxExceptionRules,
		)
	}

	rules := make([]ExceptionRule, len(exceptions.Rules))
	for i, rule := range exceptions.Rules {
		normalized, err := normalizeExceptionRule(fmt.Sprintf("exceptions.rules[%d]", i), rule)
		if err != nil {
			return Exceptions{}, err
		}
		rules[i] = normalized
	}

	if err := sortRulesByID(rules, func(rule ExceptionRule) string { return rule.ID }, "exceptions.rules"); err != nil {
		return Exceptions{}, err
	}
	if rules == nil {
		rules = []ExceptionRule{}
	}
	exceptions.Rules = rules
	return exceptions, nil
}

func normalizeExceptionRule(prefix string, rule ExceptionRule) (ExceptionRule, error) {
	if err := validateIDField(prefix+".id", rule.ID); err != nil {
		return ExceptionRule{}, err
	}
	target, err := normalizeExceptionTarget(rule.Target)
	if err != nil {
		return ExceptionRule{}, fmt.Errorf("%s.target: %w", prefix, err)
	}
	path, err := normalizePathSelector(rule.Path)
	if err != nil {
		return ExceptionRule{}, fmt.Errorf("%s.path: %w", prefix, err)
	}
	methods, err := normalizeMethods(rule.Methods)
	if err != nil {
		return ExceptionRule{}, fmt.Errorf("%s.methods: %w", prefix, err)
	}
	cidrs, err := normalizeExceptionCIDRs(rule.CIDRs)
	if err != nil {
		return ExceptionRule{}, fmt.Errorf("%s.cidrs: %w", prefix, err)
	}
	expiry, err := normalizeExpiry(rule.ExpiresAt)
	if err != nil {
		return ExceptionRule{}, fmt.Errorf("%s.expires_at: %w", prefix, err)
	}
	return ExceptionRule{
		ID:        rule.ID,
		Target:    target,
		Path:      path,
		Methods:   methods,
		CIDRs:     cidrs,
		ExpiresAt: expiry,
		Enabled:   rule.Enabled,
	}, nil
}

func normalizeExceptionTarget(target ExceptionTarget) (ExceptionTarget, error) {
	switch target.Kind {
	case ExceptionTargetRuleID, ExceptionTargetFamily:
	default:
		return ExceptionTarget{}, fmt.Errorf(
			"kind %q must be %s or %s",
			target.Kind,
			ExceptionTargetRuleID,
			ExceptionTargetFamily,
		)
	}
	if target.Value == "" {
		return ExceptionTarget{}, errors.New("value must not be empty")
	}
	if len(target.Value) > MaxExceptionTargetBytes {
		return ExceptionTarget{}, fmt.Errorf(
			"value length %d exceeds %d bytes",
			len(target.Value),
			MaxExceptionTargetBytes,
		)
	}
	if !utf8.ValidString(target.Value) {
		return ExceptionTarget{}, errors.New("value must be valid UTF-8")
	}
	if strings.IndexByte(target.Value, 0) >= 0 {
		return ExceptionTarget{}, errors.New("value must not contain NUL")
	}
	return target, nil
}

func normalizeExceptionCIDRs(values []string) ([]string, error) {
	if len(values) > MaxExceptionCIDRs {
		return nil, fmt.Errorf("has %d entries, maximum is %d", len(values), MaxExceptionCIDRs)
	}
	seen := make(map[string]struct{}, len(values))
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		cidr, err := normalizeCIDR(value)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[cidr]; ok {
			continue
		}
		seen[cidr] = struct{}{}
		normalized = append(normalized, cidr)
	}
	slices.Sort(normalized)
	return normalized, nil
}

// IsExpired reports whether the exception expiry is at or before now. Rules
// without an expiry never expire.
func (r ExceptionRule) IsExpired(now time.Time) bool {
	return expiryIsPast(r.ExpiresAt, now)
}
