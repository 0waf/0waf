package ban

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxCIDRBytes   = 64
	MaxNoteBytes   = 256
	MaxSiteIDBytes = 512
	MaxRuleIDBytes = 256
)

// NormalizeRule validates and canonicalizes a manual ban rule. Timestamps and
// Expired are left for the store/API layer.
func NormalizeRule(rule Rule) (Rule, error) {
	out := rule
	switch rule.Scope {
	case ScopeGlobal:
		if rule.SiteID != "" {
			return Rule{}, errors.New("site_id must be empty for global scope")
		}
	case ScopeSite:
		if rule.SiteID == "" {
			return Rule{}, errors.New("site_id is required for site scope")
		}
		if len(rule.SiteID) > MaxSiteIDBytes {
			return Rule{}, fmt.Errorf("site_id length %d exceeds %d bytes", len(rule.SiteID), MaxSiteIDBytes)
		}
		if !utf8.ValidString(rule.SiteID) || strings.IndexByte(rule.SiteID, 0) >= 0 {
			return Rule{}, errors.New("site_id must be valid UTF-8 without NUL")
		}
	default:
		return Rule{}, errors.New("scope must be global or site")
	}
	if rule.ID == "" || len(rule.ID) > MaxRuleIDBytes {
		return Rule{}, errors.New("rule id is empty or too long")
	}
	cidr, err := NormalizeCIDR(rule.CIDR)
	if err != nil {
		return Rule{}, err
	}
	out.CIDR = cidr
	if len(rule.Note) > MaxNoteBytes {
		return Rule{}, fmt.Errorf("note length %d exceeds %d bytes", len(rule.Note), MaxNoteBytes)
	}
	if !utf8.ValidString(rule.Note) {
		return Rule{}, errors.New("note must be valid UTF-8")
	}
	if strings.IndexByte(rule.Note, 0) >= 0 {
		return Rule{}, errors.New("note must not contain NUL")
	}
	expiry, err := NormalizeExpiry(rule.ExpiresAt)
	if err != nil {
		return Rule{}, err
	}
	out.ExpiresAt = expiry
	out.Expired = false
	return out, nil
}

// NormalizeCIDR canonicalizes an IPv4/IPv6 address or CIDR prefix. It rejects
// zones, host bits, /0, and unmaps IPv4-mapped IPv6 addresses.
func NormalizeCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("cidr must not be empty")
	}
	if len(value) > MaxCIDRBytes {
		return "", fmt.Errorf("cidr length %d exceeds %d bytes", len(value), MaxCIDRBytes)
	}
	if strings.ContainsRune(value, '%') {
		return "", errors.New("cidr zones are not supported")
	}

	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid cidr %q: %w", value, err)
		}
		if prefix.Addr().Zone() != "" {
			return "", errors.New("cidr zones are not supported")
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", errors.New("IPv4-mapped IPv6 cidr prefix must be at least /96")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix != prefix.Masked() {
			return "", fmt.Errorf("%q is not a canonical network; host bits must be zero", value)
		}
		if prefix.Bits() == 0 {
			return "", errors.New("cidr prefix /0 is not allowed")
		}
		return prefix.String(), nil
	}

	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("invalid IP address %q: %w", value, err)
	}
	if addr.Zone() != "" {
		return "", errors.New("IP zones are not supported")
	}
	addr = addr.Unmap()
	return addr.String(), nil
}

// NormalizeExpiry validates an optional RFC3339 expiry and stores it in UTC.
func NormalizeExpiry(value *string) (*string, error) {
	if value == nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(*value)
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		return nil, fmt.Errorf("expires_at must be RFC3339: %w", err)
	}
	canonical := parsed.UTC().Format(time.RFC3339)
	return &canonical, nil
}

// IsExpired reports whether a rule expiry is at or before now.
func (r Rule) IsExpired(now time.Time) bool {
	if r.ExpiresAt == nil {
		return false
	}
	parsed, err := time.Parse(time.RFC3339, *r.ExpiresAt)
	if err != nil {
		return false
	}
	return !parsed.After(now)
}

// NormalizeIP canonicalizes a bare IP address (used for event-derived bans
// and runtime state validation).
func NormalizeIP(value string) (string, int, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return "", 0, fmt.Errorf("invalid IP address %q: %w", value, err)
	}
	if addr.Zone() != "" {
		return "", 0, errors.New("IP zones are not supported")
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String(), 4, nil
	}
	return addr.String(), 6, nil
}
