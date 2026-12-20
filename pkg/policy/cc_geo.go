package policy

import (
	"fmt"
	"slices"
	"time"
)

const (
	// GeoModeBlock rejects requests whose country matches the country list.
	GeoModeBlock = "block"
	// GeoModeObserve records matches without rejecting.
	GeoModeObserve = "observe"

	// GeoUnknownAllow permits requests whose country is unknown.
	GeoUnknownAllow = "allow"
	// GeoUnknownBlock rejects requests whose country is unknown.
	GeoUnknownBlock = "block"

	// CCKeyIP counts requests per client IP.
	CCKeyIP = "ip"
	// CCKeyIPPath counts requests per client IP and request path.
	CCKeyIPPath = "ip+path"

	// CCActionBlock rejects requests over the threshold.
	CCActionBlock = "block"
	// CCActionObserve records requests over the threshold without rejecting.
	CCActionObserve = "observe"

	// MaxCCRules bounds the number of CC rules in one document.
	MaxCCRules = 4096
	// MaxGeoCountries bounds the GeoIP country list in one document.
	MaxGeoCountries = 249

	// CC threshold and window bounds from the Pack v2 contract.
	MinCCThreshold     = 1
	MaxCCThreshold     = 1_000_000
	MinCCWindowSeconds = 1
	MaxCCWindowSeconds = 86_400
	MinCCStatus        = 400
	MaxCCStatus        = 599
)

// Geo configures country-based blocking or observation.
type Geo struct {
	Enabled   bool     `json:"enabled"`
	Mode      string   `json:"mode"`
	Countries []string `json:"countries"`
	Unknown   string   `json:"unknown"`
}

// CC configures per-client request rate rules.
type CC struct {
	Enabled bool     `json:"enabled"`
	Rules   []CCRule `json:"rules"`
}

// CCRule is one rate-limit entry. ExpiresAt is RFC3339 text or null. Expired
// is a computed response marker and is never part of the canonical policy hash
// or the compiled pack.
type CCRule struct {
	ID            string        `json:"id"`
	Path          PathSelector `json:"path"`
	Key           string        `json:"key"`
	Threshold     int           `json:"threshold"`
	WindowSeconds int           `json:"window_seconds"`
	Action        string        `json:"action"`
	Status        int           `json:"status"`
	ExpiresAt     *string       `json:"expires_at"`
	Enabled       bool          `json:"enabled"`
	Expired       bool          `json:"expired,omitempty"`
}

// DefaultGeo returns the disabled, allow-unknown GeoIP defaults.
func DefaultGeo() Geo {
	return Geo{
		Enabled:   false,
		Mode:      GeoModeBlock,
		Countries: []string{},
		Unknown:   GeoUnknownAllow,
	}
}

// DefaultCC returns the disabled empty CC defaults.
func DefaultCC() CC {
	return CC{
		Enabled: false,
		Rules:   []CCRule{},
	}
}

type geoInput struct {
	Enabled   *bool    `json:"enabled"`
	Mode      *string  `json:"mode"`
	Countries []string `json:"countries"`
	Unknown   *string  `json:"unknown"`
}

type ccInput struct {
	Enabled *bool         `json:"enabled"`
	Rules   []ccRuleInput `json:"rules"`
}

type ccRuleInput struct {
	ID            string        `json:"id"`
	Path          PathSelector `json:"path"`
	Key           string        `json:"key"`
	Threshold     *int          `json:"threshold"`
	WindowSeconds *int          `json:"window_seconds"`
	Action        string        `json:"action"`
	Status        *int          `json:"status"`
	ExpiresAt     *string       `json:"expires_at"`
	Enabled       *bool         `json:"enabled"`
}

func normalizeCC(cc CC) (CC, error) {
	if len(cc.Rules) > MaxCCRules {
		return CC{}, fmt.Errorf("cc.rules has more than %d entries", MaxCCRules)
	}

	rules := make([]CCRule, len(cc.Rules))
	for i, rule := range cc.Rules {
		normalized, err := normalizeCCRule(fmt.Sprintf("cc.rules[%d]", i), rule)
		if err != nil {
			return CC{}, err
		}
		rules[i] = normalized
	}

	if err := sortRulesByID(rules, func(rule CCRule) string { return rule.ID }, "cc.rules"); err != nil {
		return CC{}, err
	}
	if rules == nil {
		rules = []CCRule{}
	}
	cc.Rules = rules
	return cc, nil
}

func normalizeCCRule(prefix string, rule CCRule) (CCRule, error) {
	if err := validateIDField(prefix+".id", rule.ID); err != nil {
		return CCRule{}, err
	}
	path, err := normalizePathSelector(rule.Path)
	if err != nil {
		return CCRule{}, fmt.Errorf("%s.path: %w", prefix, err)
	}
	if err := validateCCKey(prefix+".key", rule.Key); err != nil {
		return CCRule{}, err
	}
	if err := validateIntRange(prefix+".threshold", rule.Threshold, MinCCThreshold, MaxCCThreshold); err != nil {
		return CCRule{}, err
	}
	if err := validateIntRange(prefix+".window_seconds", rule.WindowSeconds, MinCCWindowSeconds, MaxCCWindowSeconds); err != nil {
		return CCRule{}, err
	}
	if err := validateCCAction(prefix+".action", rule.Action); err != nil {
		return CCRule{}, err
	}
	if err := validateIntRange(prefix+".status", rule.Status, MinCCStatus, MaxCCStatus); err != nil {
		return CCRule{}, err
	}
	expiry, err := normalizeExpiry(rule.ExpiresAt)
	if err != nil {
		return CCRule{}, fmt.Errorf("%s.expires_at: %w", prefix, err)
	}
	return CCRule{
		ID:            rule.ID,
		Path:          path,
		Key:           rule.Key,
		Threshold:     rule.Threshold,
		WindowSeconds: rule.WindowSeconds,
		Action:        rule.Action,
		Status:        rule.Status,
		ExpiresAt:     expiry,
		Enabled:       rule.Enabled,
	}, nil
}

func normalizeGeo(geo Geo) (Geo, error) {
	if err := validateGeoMode(geo.Mode); err != nil {
		return Geo{}, err
	}
	if err := validateGeoUnknown(geo.Unknown); err != nil {
		return Geo{}, err
	}
	countries, err := normalizeGeoCountries(geo.Countries)
	if err != nil {
		return Geo{}, err
	}
	geo.Countries = countries
	return geo, nil
}

func validateGeoMode(mode string) error {
	switch mode {
	case GeoModeBlock, GeoModeObserve:
		return nil
	default:
		return fmt.Errorf(
			"geo.mode %q must be %s or %s",
			mode,
			GeoModeBlock,
			GeoModeObserve,
		)
	}
}

func validateGeoUnknown(unknown string) error {
	switch unknown {
	case GeoUnknownAllow, GeoUnknownBlock:
		return nil
	default:
		return fmt.Errorf(
			"geo.unknown %q must be %s or %s",
			unknown,
			GeoUnknownAllow,
			GeoUnknownBlock,
		)
	}
}

func normalizeGeoCountries(countries []string) ([]string, error) {
	if len(countries) > MaxGeoCountries {
		return nil, fmt.Errorf(
			"geo.countries has more than %d entries",
			MaxGeoCountries,
		)
	}

	seen := make(map[string]struct{}, len(countries))
	normalized := make([]string, 0, len(countries))
	for i, country := range countries {
		if err := validateCountryCode(i, country); err != nil {
			return nil, err
		}
		if _, ok := seen[country]; ok {
			continue
		}
		seen[country] = struct{}{}
		normalized = append(normalized, country)
	}
	slices.Sort(normalized)
	if normalized == nil {
		normalized = []string{}
	}
	return normalized, nil
}

func validateCountryCode(index int, country string) error {
	if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' ||
		country[1] < 'A' || country[1] > 'Z' {
		return fmt.Errorf(
			"geo.countries[%d] %q must be two uppercase ASCII letters",
			index,
			country,
		)
	}
	return nil
}

func validateCCKey(field, key string) error {
	switch key {
	case CCKeyIP, CCKeyIPPath:
		return nil
	default:
		return fmt.Errorf("%s %q must be %s or %s", field, key, CCKeyIP, CCKeyIPPath)
	}
}

func validateCCAction(field, action string) error {
	switch action {
	case CCActionBlock, CCActionObserve:
		return nil
	default:
		return fmt.Errorf(
			"%s %q must be %s or %s",
			field,
			action,
			CCActionBlock,
			CCActionObserve,
		)
	}
}

// IsExpired reports whether the CC rule expiry is at or before now. Rules
// without an expiry never expire.
func (r CCRule) IsExpired(now time.Time) bool {
	return expiryIsPast(r.ExpiresAt, now)
}
