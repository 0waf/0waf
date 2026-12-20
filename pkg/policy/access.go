package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/ptr"
)

const (
	// PathAny matches every request path.
	PathAny = "any"
	// PathExact matches one exact request path.
	PathExact = "exact"
	// PathPrefix matches a request path prefix.
	PathPrefix = "prefix"
)

// PathSelector is the shared any/exact/prefix request path selector used by
// allowlist, CC, and exception rules.
type PathSelector struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

const (
	// MaxCIDRBytes bounds canonical IP/CIDR text.
	MaxCIDRBytes = 64
	// MaxPathSelectorBytes bounds exact/prefix path text.
	MaxPathSelectorBytes = 4096
)

// Pack v2 allowlist method mask bits.
const (
	MethodMaskGET     uint32 = 1 << 0
	MethodMaskHEAD    uint32 = 1 << 1
	MethodMaskPOST    uint32 = 1 << 2
	MethodMaskPUT     uint32 = 1 << 3
	MethodMaskPATCH   uint32 = 1 << 4
	MethodMaskDELETE  uint32 = 1 << 5
	MethodMaskOPTIONS uint32 = 1 << 6
	MethodMaskCONNECT uint32 = 1 << 7
	MethodMaskTRACE   uint32 = 1 << 8
)

var methodOrder = []string{
	"GET",
	"HEAD",
	"POST",
	"PUT",
	"PATCH",
	"DELETE",
	"OPTIONS",
	"CONNECT",
	"TRACE",
}

var methodBits = map[string]uint32{
	"GET":     MethodMaskGET,
	"HEAD":    MethodMaskHEAD,
	"POST":    MethodMaskPOST,
	"PUT":     MethodMaskPUT,
	"PATCH":   MethodMaskPATCH,
	"DELETE":  MethodMaskDELETE,
	"OPTIONS": MethodMaskOPTIONS,
	"CONNECT": MethodMaskCONNECT,
	"TRACE":   MethodMaskTRACE,
}

// Normalize returns a canonical copy of the document with CIDR, path, method,
// expiry, and Content-Type values normalized. It validates field-local rules
// such as duplicate allowlist IDs and known methods.
func (d Document) Normalize() (Document, error) {
	return normalizeDocument(d)
}

// MethodMask maps an allowlist method list to the Pack v2 bit mask.
func MethodMask(methods []string) (uint32, error) {
	normalized, err := normalizeMethods(methods)
	if err != nil {
		return 0, err
	}
	var mask uint32
	for _, method := range normalized {
		mask |= methodBits[method]
	}
	return mask, nil
}

func normalizeDocument(doc Document) (Document, error) {
	if doc.WAF.Common.FamilyOverrides == nil {
		doc.WAF.Common.FamilyOverrides = map[string]bool{}
	} else {
		doc.WAF.Common.FamilyOverrides = ptr.Map(doc.WAF.Common.FamilyOverrides)
	}
	if doc.WAF.Vuln.FamilyOverrides == nil {
		doc.WAF.Vuln.FamilyOverrides = map[string]bool{}
	} else {
		doc.WAF.Vuln.FamilyOverrides = ptr.Map(doc.WAF.Vuln.FamilyOverrides)
	}
	if doc.WAF.Vuln.RuleOverrides == nil {
		doc.WAF.Vuln.RuleOverrides = map[string]bool{}
	} else {
		doc.WAF.Vuln.RuleOverrides = ptr.Map(doc.WAF.Vuln.RuleOverrides)
	}

	allowlist, err := normalizeAllowlist(doc.Allowlist)
	if err != nil {
		return Document{}, err
	}
	doc.Allowlist = allowlist

	httpConfig, err := normalizeHTTP(doc.HTTP)
	if err != nil {
		return Document{}, err
	}
	doc.HTTP = httpConfig

	exceptions, err := normalizeExceptions(doc.Exceptions)
	if err != nil {
		return Document{}, err
	}
	doc.Exceptions = exceptions

	geo, err := normalizeGeo(doc.Geo)
	if err != nil {
		return Document{}, err
	}
	doc.Geo = geo

	cc, err := normalizeCC(doc.CC)
	if err != nil {
		return Document{}, err
	}
	doc.CC = cc

	customRules, err := normalizeCustomRuleRefs(doc.WAF.Vuln.CustomRules)
	if err != nil {
		return Document{}, err
	}
	doc.WAF.Vuln.CustomRules = customRules
	return doc, nil
}

func normalizeCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("must not be empty")
	}
	if len(value) > MaxCIDRBytes {
		return "", fmt.Errorf("length %d exceeds %d bytes", len(value), MaxCIDRBytes)
	}
	if strings.ContainsRune(value, '%') {
		return "", errors.New("zones are not supported")
	}
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("invalid IP/CIDR prefix %q: %w", value, err)
		}
		if prefix.Addr().Zone() != "" {
			return "", errors.New("zones are not supported")
		}
		if prefix != prefix.Masked() {
			return "", fmt.Errorf("%q is not a canonical network; host bits must be zero", value)
		}
		return prefix.String(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("invalid IP/CIDR address %q: %w", value, err)
	}
	if addr.Zone() != "" {
		return "", errors.New("zones are not supported")
	}
	return addr.String(), nil
}

func normalizePathSelector(path PathSelector) (PathSelector, error) {
	pathType := path.Type
	if pathType == "" {
		pathType = PathAny
	}
	switch pathType {
	case PathAny:
		if path.Value != "" {
			return PathSelector{}, errors.New("any path must not have a value")
		}
		return PathSelector{Type: PathAny}, nil
	case PathExact, PathPrefix:
		if path.Value == "" {
			return PathSelector{}, fmt.Errorf("%s path value must not be empty", pathType)
		}
		if !utf8.ValidString(path.Value) {
			return PathSelector{}, errors.New("value must be valid UTF-8")
		}
		if strings.IndexByte(path.Value, 0) >= 0 {
			return PathSelector{}, errors.New("value must not contain NUL")
		}
		if len(path.Value) > MaxPathSelectorBytes {
			return PathSelector{}, fmt.Errorf(
				"value length %d exceeds %d bytes",
				len(path.Value),
				MaxPathSelectorBytes,
			)
		}
		if !strings.HasPrefix(path.Value, "/") {
			return PathSelector{}, errors.New("value must start with '/'")
		}
		if strings.ContainsAny(path.Value, "?#") {
			return PathSelector{}, errors.New("value must not contain query or fragment")
		}
		return PathSelector{Type: pathType, Value: path.Value}, nil
	default:
		return PathSelector{}, fmt.Errorf(
			"type %q must be %s, %s, or %s",
			path.Type,
			PathAny,
			PathExact,
			PathPrefix,
		)
	}
}

func expiryIsPast(expiresAt *string, now time.Time) bool {
	if expiresAt == nil {
		return false
	}
	parsed, err := time.Parse(time.RFC3339, *expiresAt)
	if err != nil {
		return false
	}
	return !parsed.After(now)
}

func normalizeMethods(methods []string) ([]string, error) {
	seen := make(map[string]struct{}, len(methods))
	for _, method := range methods {
		if method == "" {
			return nil, errors.New("method must not be empty")
		}
		if !utf8.ValidString(method) {
			return nil, fmt.Errorf("method %q must be valid UTF-8", method)
		}
		if strings.IndexByte(method, 0) >= 0 {
			return nil, fmt.Errorf("method %q must not contain NUL", method)
		}
		if _, ok := methodBits[method]; !ok {
			return nil, fmt.Errorf("method %q must be an uppercase standard HTTP method", method)
		}
		seen[method] = struct{}{}
	}
	normalized := make([]string, 0, len(seen))
	for _, method := range methodOrder {
		if _, ok := seen[method]; ok {
			normalized = append(normalized, method)
		}
	}
	return normalized, nil
}

func normalizeExpiry(value *string) (*string, error) {
	if value == nil {
		return nil, nil
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(*value))
	if err != nil {
		return nil, fmt.Errorf("must be RFC3339: %w", err)
	}
	canonical := expiresAt.UTC().Format(time.RFC3339)
	return &canonical, nil
}

func validateIDField(field, value string) error {
	return validateIDFieldMax(field, value, MaxRuleIDBytes)
}

func validateIDFieldMax(field, value string, maxBytes int) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if len(value) > maxBytes {
		return fmt.Errorf("%s length %d exceeds %d bytes", field, len(value), maxBytes)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s must be valid UTF-8", field)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%s must not contain NUL", field)
	}
	return nil
}

// RefreshExpiry returns a copy of the document with the computed expired
// marker refreshed for every allowlist, exception, and CC rule.
func (d Document) RefreshExpiry(now time.Time) Document {
	d.Allowlist.Rules = refreshedRules(d.Allowlist.Rules, func(r *AllowlistRule) {
		r.Expired = r.IsExpired(now)
	})
	d.Exceptions.Rules = refreshedRules(d.Exceptions.Rules, func(r *ExceptionRule) {
		r.Expired = r.IsExpired(now)
	})
	d.CC.Rules = refreshedRules(d.CC.Rules, func(r *CCRule) {
		r.Expired = r.IsExpired(now)
	})
	return d
}

func (d *Document) clearExpiryMarkers() {
	d.Allowlist.Rules = refreshedRules(d.Allowlist.Rules, func(r *AllowlistRule) {
		r.Expired = false
	})
	d.Exceptions.Rules = refreshedRules(d.Exceptions.Rules, func(r *ExceptionRule) {
		r.Expired = false
	})
	d.CC.Rules = refreshedRules(d.CC.Rules, func(r *CCRule) {
		r.Expired = false
	})
}

// refreshedRules returns a copy of rules with set applied to every element.
func refreshedRules[T any](rules []T, set func(*T)) []T {
	if rules == nil {
		return nil
	}
	out := make([]T, len(rules))
	copy(out, rules)
	for i := range out {
		set(&out[i])
	}
	return out
}
