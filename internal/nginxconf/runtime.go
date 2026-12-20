package nginxconf

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"

	"github.com/0waf/0waf/internal/domain"
)

const (
	// MaxEventSocketPathBytes is the maximum waf_event_socket path length
	// accepted by the NGINX module.
	MaxEventSocketPathBytes = 107

	// MaxCCZoneNameBytes is the maximum waf_cc_zone name length accepted by
	// the NGINX module.
	MaxCCZoneNameBytes = 255

	// MinCCZoneSizeBytes is the minimum waf_cc_zone size accepted by the
	// NGINX module.
	MinCCZoneSizeBytes = 64 << 10

	// MaxCCZoneSizeBytes matches the documented 64 MiB upper bound for
	// shared-memory zones.
	MaxCCZoneSizeBytes = 64 << 20
)

var (
	ccZoneNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,255}$`)
	ccZoneSizePattern = regexp.MustCompile(`^[1-9][0-9]*(k|m)?$`)
)

// Runtime configures the optional http-context NGINX directives rendered into
// the inner active.conf. Zero values omit every directive.
type Runtime struct {
	EventSocket             string   `json:"event_socket,omitempty"`
	CCZoneName              string   `json:"cc_zone_name,omitempty"`
	CCZoneSize              string   `json:"cc_zone_size,omitempty"`
	BanZoneName             string   `json:"ban_zone_name,omitempty"`
	BanZoneSize             string   `json:"ban_zone_size,omitempty"`
	BanSocket               string   `json:"ban_socket,omitempty"`
	BanState                string   `json:"ban_state,omitempty"`
	BanEventIntervalSeconds *int     `json:"ban_event_interval_seconds,omitempty"`
	GeoIPDB                 string   `json:"geoip_db,omitempty"`
	TrustedProxies          []string `json:"trusted_proxies,omitempty"`
}

type preparedRuntime struct {
	eventSocket             string
	ccZoneName              string
	ccZoneSize              string
	banZoneName             string
	banZoneSize             string
	banSocket               string
	banState                string
	banEventIntervalSet     bool
	banEventIntervalSeconds int
	geoIPDB                 string
	trustedProxies          []string
}

// ValidateRuntime validates the optional runtime NGINX settings without
// touching the filesystem. GeoIP existence and module loading are validated by
// nginx -t.
func ValidateRuntime(runtime Runtime) error {
	_, err := prepareRuntime(runtime)
	return err
}

func prepareRuntime(input Runtime) (preparedRuntime, error) {
	var out preparedRuntime

	if input.EventSocket != "" {
		path, err := validateRuntimePath(
			"event_socket",
			input.EventSocket,
			MaxEventSocketPathBytes,
		)
		if err != nil {
			return preparedRuntime{}, err
		}
		out.eventSocket = path
	}

	if (input.CCZoneName == "") != (input.CCZoneSize == "") {
		return preparedRuntime{}, errors.New(
			"cc_zone_name/cc_zone_size: must either both be set or both be empty",
		)
	}
	if input.CCZoneName != "" {
		if err := validateCCZoneName(input.CCZoneName); err != nil {
			return preparedRuntime{}, err
		}
		if err := validateCCZoneSize(input.CCZoneSize); err != nil {
			return preparedRuntime{}, err
		}
		out.ccZoneName = input.CCZoneName
		out.ccZoneSize = input.CCZoneSize
	}

	if (input.BanZoneName == "") != (input.BanZoneSize == "") {
		return preparedRuntime{}, errors.New(
			"ban_zone_name/ban_zone_size: must either both be set or both be empty",
		)
	}
	if input.BanZoneName != "" {
		if err := validateBanZoneName(input.BanZoneName); err != nil {
			return preparedRuntime{}, err
		}
		if err := validateBanZoneSize(input.BanZoneSize); err != nil {
			return preparedRuntime{}, err
		}
		out.banZoneName = input.BanZoneName
		out.banZoneSize = input.BanZoneSize
		if input.BanSocket != "" {
			path, err := validateRuntimePath(
				"ban_socket", input.BanSocket, MaxEventSocketPathBytes,
			)
			if err != nil {
				return preparedRuntime{}, err
			}
			out.banSocket = path
		}
		if input.BanState != "" {
			path, err := validateRuntimePath(
				"ban_state", input.BanState, maxPathBytes,
			)
			if err != nil {
				return preparedRuntime{}, err
			}
			out.banState = path
		}
		if input.BanEventIntervalSeconds != nil {
			value := *input.BanEventIntervalSeconds
			if value < 0 || value > 86400 {
				return preparedRuntime{}, errors.New(
					"ban_event_interval_seconds: must be between 0 and 86400",
				)
			}
			out.banEventIntervalSet = true
			out.banEventIntervalSeconds = value
		}
		if input.BanZoneName == input.CCZoneName ||
			input.BanZoneName == "waf_metrics" {
			return preparedRuntime{}, errors.New(
				"ban_zone_name: must not collide with cc or metrics zone",
			)
		}
	} else if input.BanSocket != "" || input.BanState != "" ||
		input.BanEventIntervalSeconds != nil {
		return preparedRuntime{}, errors.New(
			"ban_socket/ban_state/ban_event_interval_seconds require ban_zone_name/ban_zone_size",
		)
	}

	if input.GeoIPDB != "" {
		path, err := validateRuntimePath(
			"geoip_db",
			input.GeoIPDB,
			maxPathBytes,
		)
		if err != nil {
			return preparedRuntime{}, err
		}
		out.geoIPDB = path
	}

	proxies, err := normalizeTrustedProxies(input.TrustedProxies)
	if err != nil {
		return preparedRuntime{}, err
	}
	out.trustedProxies = proxies

	return out, nil
}

func validateRuntimePath(field, value string, maxBytes int) (string, error) {
	return validateSafeAbsolutePath(field, value, maxBytes)
}

func validateCCZoneName(value string) error {
	if len(value) > MaxCCZoneNameBytes {
		return fmt.Errorf(
			"cc_zone_name: length %d exceeds %d bytes",
			len(value),
			MaxCCZoneNameBytes,
		)
	}
	if !ccZoneNamePattern.MatchString(value) {
		return errors.New(
			"cc_zone_name: must match [A-Za-z0-9_.-]{1,255}",
		)
	}
	return nil
}

func validateCCZoneSize(value string) error {
	if !ccZoneSizePattern.MatchString(value) {
		return fmt.Errorf(
			"cc_zone_size: %q must be a canonical NGINX size using bytes, k, or m",
			value,
		)
	}

	digits := value
	scale := uint64(1)
	switch value[len(value)-1] {
	case 'k':
		digits = value[:len(value)-1]
		scale = 1 << 10
	case 'm':
		digits = value[:len(value)-1]
		scale = 1 << 20
	}
	quantity, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || quantity > uint64(MaxCCZoneSizeBytes)/scale {
		return fmt.Errorf(
			"cc_zone_size: must be between 64k and 64m",
		)
	}
	size := quantity * scale
	if size < MinCCZoneSizeBytes || size > MaxCCZoneSizeBytes {
		return fmt.Errorf(
			"cc_zone_size: must be between 64k and 64m",
		)
	}
	return nil
}

func validateBanZoneName(value string) error {
	if len(value) > MaxCCZoneNameBytes {
		return fmt.Errorf(
			"ban_zone_name: length %d exceeds %d bytes",
			len(value),
			MaxCCZoneNameBytes,
		)
	}
	if !ccZoneNamePattern.MatchString(value) {
		return errors.New(
			"ban_zone_name: must match [A-Za-z0-9_.-]{1,255}",
		)
	}
	return nil
}

func validateBanZoneSize(value string) error {
	if !ccZoneSizePattern.MatchString(value) {
		return fmt.Errorf(
			"ban_zone_size: %q must be a canonical NGINX size using bytes, k, or m",
			value,
		)
	}
	digits := value
	scale := uint64(1)
	switch value[len(value)-1] {
	case 'k':
		digits = value[:len(value)-1]
		scale = 1 << 10
	case 'm':
		digits = value[:len(value)-1]
		scale = 1 << 20
	}
	quantity, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || quantity > uint64(MaxCCZoneSizeBytes)/scale {
		return errors.New(
			"ban_zone_size: must be between 64k and 64m",
		)
	}
	size := quantity * scale
	if size < MinCCZoneSizeBytes || size > MaxCCZoneSizeBytes {
		return errors.New(
			"ban_zone_size: must be between 64k and 64m",
		)
	}
	return nil
}

func normalizeTrustedProxies(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, nil
	}
	normalized := make([]string, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for index, value := range input {
		field := fmt.Sprintf("trusted_proxies[%d]", index)
		if value == "" {
			return nil, fmt.Errorf("%s: must not be empty", field)
		}
		if domain.HasUnsafeASCII(value) {
			return nil, fmt.Errorf(
				"%s: contains whitespace, control, or non-ASCII bytes",
				field,
			)
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid CIDR %q: %w", field, value, err)
		}
		canonical := network.String()
		if _, exists := seen[canonical]; exists {
			return nil, fmt.Errorf(
				"%s: duplicate CIDR %q (canonical %q)",
				field,
				value,
				canonical,
			)
		}
		seen[canonical] = struct{}{}
		normalized = append(normalized, canonical)
	}
	slices.Sort(normalized)
	return normalized, nil
}
