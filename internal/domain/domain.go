// Package domain defines the control-plane listener and shared validation
// helpers. It deliberately has no database or HTTP dependencies so the API,
// store, and publish pipeline share one canonical contract.
package domain

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/ptr"
)

const (
	// ProtocolHTTP and ProtocolHTTPS are the supported listener protocols.
	ProtocolHTTP  = "http"
	ProtocolHTTPS = "https"

	// Upstream load-balancing algorithms accepted by the renderer.
	AlgorithmRoundRobin = "round_robin"
	AlgorithmLeastConn  = "least_conn"
	AlgorithmIPHash     = "ip_hash"
	AlgorithmHash       = "hash"

	// DefaultUpstreamWeight and DefaultUpstreamAlgorithm match the renderer
	// defaults for omitted fields.
	DefaultUpstreamWeight    = 100
	DefaultUpstreamAlgorithm = AlgorithmRoundRobin

	// MaxUpstreamWeight and MaxHealthCheckMaxFails are the renderer limits.
	MaxUpstreamWeight      = 1_000_000
	MaxHealthCheckMaxFails = 1_000_000

	MaxIDBytes       = 128
	MaxDNSHostBytes  = 253
	MaxDNSLabelBytes = 63
	MaxListenerPort  = 65535

	// Event-sink ranges shared by config validation and the logd runtime.
	MinLogdQueueCapacity            = 1
	MaxLogdQueueCapacity            = 65536
	DefaultLogdQueueCapacity        = 4096
	MinLogdRequestSampleBytes       = 0
	MaxLogdRequestSampleBytes       = 8 << 10
	DefaultLogdRequestSampleBytes   = 8 << 10
	MinLogdDiskWatermarkPercent     = 1
	MaxLogdDiskWatermarkPercent     = 100
	DefaultLogdDiskWatermarkPercent = 90
	MinLogdRetentionDays            = 0
	MaxLogdRetentionDays            = 3650
	MinLogdMaxDatabaseBytes         = int64(1 << 20)
	MaxLogdMaxDatabaseBytes         = int64(16 << 30)
	DefaultLogdMaxDatabaseBytes     = int64(256 << 20)
	MinLogdMaxEventRows             = int64(100)
	MaxLogdMaxEventRows             = int64(10_000_000)
	DefaultLogdMaxEventRows         = int64(200_000)

	// Audit-log retention and row-cap defaults shared by config and API.
	MinAuditRetentionDays     = 1
	MaxAuditRetentionDays     = 3650
	DefaultAuditRetentionDays = 90
	MinAuditMaxRows           = 1000
	MaxAuditMaxRows           = 1_000_000
	DefaultAuditMaxRows       = 200_000
)

var (
	identifierPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	hashKeyPattern     = regexp.MustCompile(`^\$[A-Za-z0-9_]+$`)
	failTimeoutPattern = regexp.MustCompile(`^[1-9][0-9]*(ms|s|m|h|d|w|M|y)?$`)
)

// IsValidIdentifier reports whether value uses the shared identifier alphabet.
func IsValidIdentifier(value string) bool {
	return identifierPattern.MatchString(value)
}

// IsIdentifierByte reports whether c is allowed inside an identifier.
func IsIdentifierByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '_' || c == '-' || c == '.'
}

// isValidHashKey reports whether value is an NGINX variable name such as $request_uri.
func isValidHashKey(value string) bool {
	return hashKeyPattern.MatchString(value)
}

// isValidFailTimeout reports whether value is a positive NGINX time.
func isValidFailTimeout(value string) bool {
	return failTimeoutPattern.MatchString(value)
}

// validateUpstreamProtocol checks an upstream protocol value.
func validateUpstreamProtocol(field, value string) error {
	if value == ProtocolHTTP || value == ProtocolHTTPS {
		return nil
	}
	return fmt.Errorf("%s: must be %q or %q", field, ProtocolHTTP, ProtocolHTTPS)
}

// validateUpstreamAlgorithm checks an upstream load-balancing algorithm.
func validateUpstreamAlgorithm(field, value string) error {
	switch value {
	case AlgorithmRoundRobin, AlgorithmLeastConn, AlgorithmIPHash, AlgorithmHash:
		return nil
	default:
		return fmt.Errorf("%s: unsupported algorithm %q", field, value)
	}
}

// validateHashKey enforces hash-key presence and syntax for hash upstreams.
func validateHashKey(field, algorithm, value string) error {
	if algorithm == AlgorithmHash {
		if !isValidHashKey(value) {
			return fmt.Errorf(
				"%s: hash algorithm requires an NGINX variable such as $request_uri",
				field,
			)
		}
		return nil
	}
	if value != "" {
		return fmt.Errorf("%s: only valid with algorithm %q", field, AlgorithmHash)
	}
	return nil
}

// validateHealthCheckSettings checks passive health-check bounds.
func validateHealthCheckSettings(
	field string,
	maxFails int,
	failTimeout string,
) error {
	if maxFails < 0 || maxFails > MaxHealthCheckMaxFails {
		return fmt.Errorf(
			"%s.max_fails: must be between 0 and %d",
			field,
			MaxHealthCheckMaxFails,
		)
	}
	if failTimeout != "" && !isValidFailTimeout(failTimeout) {
		return fmt.Errorf(
			"%s.fail_timeout: invalid NGINX time %q",
			field,
			failTimeout,
		)
	}
	return nil
}

func joinField(prefix, name string) string {
	if prefix == "" {
		return name
	}
	return prefix + "." + name
}

// normalizeUpstreamSSL applies defaults and validates HTTPS upstream options.
func normalizeUpstreamSSL(
	fieldPrefix string,
	protocol string,
	serverName *bool,
	verify *bool,
	name string,
) (bool, bool, string, error) {
	serverNameValue := true
	if serverName != nil {
		serverNameValue = *serverName
	}
	verifyValue := true
	if verify != nil {
		verifyValue = *verify
	}
	if protocol == ProtocolHTTPS {
		normalizedName := ""
		if name != "" {
			normalized, err := NormalizeHost(name)
			if err != nil {
				return false, false, "", fmt.Errorf(
					"%s: %w",
					joinField(fieldPrefix, "proxy_ssl_name"),
					err,
				)
			}
			normalizedName = normalized
		}
		return serverNameValue, verifyValue, normalizedName, nil
	}
	if name != "" {
		return false, false, "", fmt.Errorf(
			"%s: only valid with protocol %q",
			joinField(fieldPrefix, "proxy_ssl_name"),
			ProtocolHTTPS,
		)
	}
	if !serverNameValue {
		return false, false, "", fmt.Errorf(
			"%s: only valid with protocol %q",
			joinField(fieldPrefix, "proxy_ssl_server_name"),
			ProtocolHTTPS,
		)
	}
	if !verifyValue {
		return false, false, "", fmt.Errorf(
			"%s: only valid with protocol %q",
			joinField(fieldPrefix, "proxy_ssl_verify"),
			ProtocolHTTPS,
		)
	}
	return true, true, "", nil
}

// Listener is one control-plane listen socket. BindAddress is an optional bare,
// canonical IPv4 or IPv6 address; IPv6 never carries brackets here. Empty
// BindAddress renders nginx "listen <port>;" (all IPv4 interfaces). TLS
// certificates are configured on sites that bind an HTTPS listener.
type Listener struct {
	ID          string `json:"id"`
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	HTTP2       bool   `json:"http2"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// HealthCheck mirrors the renderer passive health-check settings. A zero
// value means the setting is omitted.
type HealthCheck struct {
	MaxFails    int    `json:"max_fails,omitempty"`
	FailTimeout string `json:"fail_timeout,omitempty"`
}

// ListenerBinding is the shared listen-address and protocol portion of a
// listener, normalized by both the control plane and the renderer.
type ListenerBinding struct {
	BindAddress string
	Port        int
	Protocol    string
	HTTP2       bool
}

// NormalizeListenerBinding applies listener validation and canonicalization.
// fieldPrefix is empty for top-level listeners or "listeners[i]" in specs.
func NormalizeListenerBinding(
	fieldPrefix string,
	input ListenerBinding,
) (ListenerBinding, error) {
	binding := input
	if binding.BindAddress != "" {
		bindAddress, err := NormalizeBindAddress(binding.BindAddress)
		if err != nil {
			return ListenerBinding{}, fmt.Errorf(
				"%s: %w",
				joinField(fieldPrefix, "bind_address"),
				err,
			)
		}
		binding.BindAddress = bindAddress
	}
	if binding.Port < 1 || binding.Port > MaxListenerPort {
		return ListenerBinding{}, fmt.Errorf(
			"%s: must be between 1 and %d",
			joinField(fieldPrefix, "port"),
			MaxListenerPort,
		)
	}
	switch binding.Protocol {
	case ProtocolHTTP, ProtocolHTTPS:
	default:
		return ListenerBinding{}, fmt.Errorf(
			"%s: must be %q or %q",
			joinField(fieldPrefix, "protocol"),
			ProtocolHTTP,
			ProtocolHTTPS,
		)
	}
	return binding, nil
}

// NormalizeListener validates and canonicalizes a listener.
func NormalizeListener(input Listener) (Listener, error) {
	listener := input
	if err := validateListenerID("listener.id", listener.ID); err != nil {
		return Listener{}, err
	}
	binding, err := NormalizeListenerBinding("", ListenerBinding{
		BindAddress: listener.BindAddress,
		Port:        listener.Port,
		Protocol:    listener.Protocol,
		HTTP2:       listener.HTTP2,
	})
	if err != nil {
		return Listener{}, err
	}
	listener.BindAddress = binding.BindAddress
	listener.Port = binding.Port
	listener.Protocol = binding.Protocol
	listener.HTTP2 = binding.HTTP2
	return listener, nil
}

// NormalizeBindAddress returns the canonical bare IPv4 or IPv6 literal.
func NormalizeBindAddress(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", errors.New("must be valid UTF-8")
	}
	if value == "" {
		return "", errors.New("must not be empty")
	}
	if strings.HasPrefix(value, "[") || strings.HasSuffix(value, "]") {
		return "", errors.New("must be a bare address without brackets")
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("must be a bare IPv4 or IPv6 address: %w", err)
	}
	if address.Zone() != "" {
		return "", errors.New("IPv6 zone identifiers are not supported")
	}
	return address.Unmap().String(), nil
}

// NormalizeHost returns a canonical exact DNS host, IPv4 literal, or bracketed
// IPv6 literal. Wildcards, regular expressions, ports, and paths are rejected.
func NormalizeHost(value string) (string, error) {
	if value == "" {
		return "", errors.New("must not be empty")
	}
	if !utf8.ValidString(value) {
		return "", errors.New("must be valid UTF-8")
	}
	if strings.ContainsAny(value, "/\\?#@") || HasUnsafeASCII(value) {
		return "", errors.New("contains unsupported characters")
	}

	if strings.HasPrefix(value, "[") {
		if !strings.HasSuffix(value, "]") {
			return "", errors.New("must not include a port")
		}
		inner := value[1 : len(value)-1]
		address, err := netip.ParseAddr(inner)
		if err != nil || !address.Is6() {
			return "", errors.New("invalid bracketed IPv6 host")
		}
		if address.Zone() != "" {
			return "", errors.New("IPv6 zone identifiers are not supported")
		}
		if address.Is4In6() {
			return address.Unmap().String(), nil
		}
		return "[" + address.String() + "]", nil
	}

	if address, err := netip.ParseAddr(value); err == nil {
		if address.Zone() != "" {
			return "", errors.New("IPv6 zone identifiers are not supported")
		}
		if address.Is4In6() || address.Is4() {
			return address.Unmap().String(), nil
		}
		return "[" + address.String() + "]", nil
	}
	if strings.Contains(value, ":") {
		if _, _, err := net.SplitHostPort(value); err == nil {
			return "", errors.New("must not include a port")
		}
		return "", errors.New("invalid IPv6 host")
	}
	return normalizeDNSHost(value)
}

// NormalizeUpstreamHost canonicalizes an optional Host header value sent to
// an upstream. An empty value stays empty and means "use the site host".
// Non-empty values accept host or host:port, where host is a DNS name, IPv4
// literal, or bracketed IPv6 literal.
func NormalizeUpstreamHost(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if !utf8.ValidString(value) {
		return "", errors.New("must be valid UTF-8")
	}
	if strings.ContainsAny(value, "/\\?#@") || HasUnsafeASCII(value) {
		return "", errors.New("contains unsupported characters")
	}

	hostPart := value
	portText := ""
	hasPort := false
	if strings.HasPrefix(value, "[") {
		closeIndex := strings.LastIndexByte(value, ']')
		if closeIndex < 0 {
			return "", errors.New("invalid bracketed IPv6 host")
		}
		rest := value[closeIndex+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", errors.New("invalid bracketed IPv6 host")
			}
			hostPart = value[:closeIndex+1]
			portText = rest[1:]
			hasPort = true
		}
	} else if strings.Count(value, ":") == 1 {
		host, port, err := net.SplitHostPort(value)
		if err != nil {
			return "", errors.New("must be host or host:port")
		}
		if host == "" {
			return "", errors.New("host must not be empty")
		}
		hostPart = host
		portText = port
		hasPort = true
	}

	normalizedHost, err := NormalizeHost(hostPart)
	if err != nil {
		return "", err
	}
	if !hasPort {
		return normalizedHost, nil
	}
	if portText == "" {
		return "", fmt.Errorf("port must be between 1 and %d", MaxListenerPort)
	}
	for i := 0; i < len(portText); i++ {
		if portText[i] < '0' || portText[i] > '9' {
			return "", fmt.Errorf("port must be between 1 and %d", MaxListenerPort)
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > MaxListenerPort {
		return "", fmt.Errorf("port must be between 1 and %d", MaxListenerPort)
	}
	return normalizedHost + ":" + strconv.Itoa(port), nil
}

func normalizeDNSHost(value string) (string, error) {
	value = strings.TrimSuffix(value, ".")
	if value == "" {
		return "", errors.New("must not be empty")
	}
	if len(value) > MaxDNSHostBytes {
		return "", fmt.Errorf("length exceeds %d bytes", MaxDNSHostBytes)
	}
	value = strings.ToLower(value)

	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 {
			return "", errors.New("contains an empty DNS label")
		}
		if len(label) > MaxDNSLabelBytes {
			return "", fmt.Errorf(
				"DNS label %q exceeds %d bytes",
				label,
				MaxDNSLabelBytes,
			)
		}
		for i := 0; i < len(label); i++ {
			character := label[i]
			alphanumeric := character >= 'a' && character <= 'z' ||
				character >= '0' && character <= '9'
			if !alphanumeric && character != '-' {
				return "", fmt.Errorf("invalid DNS label %q", label)
			}
			if character == '-' && (i == 0 || i == len(label)-1) {
				return "", fmt.Errorf("invalid DNS label %q", label)
			}
		}
	}
	return value, nil
}

// normalizeUpstreamAddress returns a canonical host:port with brackets around
// IPv6 addresses.
func normalizeUpstreamAddress(value string) (string, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", fmt.Errorf("must be host:port: %w", err)
	}
	if host == "" {
		return "", errors.New("host must not be empty")
	}
	for i := 0; i < len(portText); i++ {
		if portText[i] < '0' || portText[i] > '9' {
			return "", fmt.Errorf("port must be between 1 and %d", MaxListenerPort)
		}
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > MaxListenerPort {
		return "", fmt.Errorf("port must be between 1 and %d", MaxListenerPort)
	}

	if address, err := netip.ParseAddr(host); err == nil {
		if address.Zone() != "" {
			return "", errors.New("IPv6 zone identifiers are not supported")
		}
		return net.JoinHostPort(
			address.Unmap().String(),
			strconv.Itoa(port),
		), nil
	}
	if strings.Contains(host, ":") {
		return "", errors.New("invalid IPv6 address")
	}
	normalizedHost, err := normalizeDNSHost(host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(normalizedHost, strconv.Itoa(port)), nil
}

// FormatListenAddress renders a listener address for diagnostics and API
// detail messages.
func FormatListenAddress(address string, port int) string {
	if address == "" {
		return "*:" + strconv.Itoa(port)
	}
	if strings.Contains(address, ":") {
		return "[" + address + "]:" + strconv.Itoa(port)
	}
	return address + ":" + strconv.Itoa(port)
}

func validateListenerID(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s: must not be empty", field)
	}
	if len(value) > MaxIDBytes {
		return fmt.Errorf(
			"%s: length %d exceeds %d bytes",
			field,
			len(value),
			MaxIDBytes,
		)
	}
	if !identifierPattern.MatchString(value) {
		return fmt.Errorf(
			"%s: must match [A-Za-z0-9][A-Za-z0-9_.-]*",
			field,
		)
	}
	return nil
}

// UpstreamSettings is the shared upstream option/health-check surface
// normalized by both site configuration and configuration rendering.
type UpstreamSettings struct {
	Algorithm          string
	HashKey            string
	HealthCheck        *HealthCheck
	Protocol           string
	ProxySSLServerName *bool
	ProxySSLVerify     *bool
	ProxySSLName       string
}

// NormalizeUpstreamSettings applies upstream defaults and validates options.
func NormalizeUpstreamSettings(
	fieldPrefix string,
	input UpstreamSettings,
) (UpstreamSettings, error) {
	settings := input
	if settings.Algorithm == "" {
		settings.Algorithm = DefaultUpstreamAlgorithm
	}
	if err := validateUpstreamAlgorithm(
		joinField(fieldPrefix, "algorithm"),
		settings.Algorithm,
	); err != nil {
		return UpstreamSettings{}, err
	}
	if err := validateHashKey(
		joinField(fieldPrefix, "hash_key"),
		settings.Algorithm,
		settings.HashKey,
	); err != nil {
		return UpstreamSettings{}, err
	}
	if settings.Protocol == "" {
		settings.Protocol = ProtocolHTTP
	}
	if err := validateUpstreamProtocol(
		joinField(fieldPrefix, "protocol"),
		settings.Protocol,
	); err != nil {
		return UpstreamSettings{}, err
	}
	serverName, verify, sslName, err := normalizeUpstreamSSL(
		fieldPrefix,
		settings.Protocol,
		settings.ProxySSLServerName,
		settings.ProxySSLVerify,
		settings.ProxySSLName,
	)
	if err != nil {
		return UpstreamSettings{}, err
	}
	settings.ProxySSLServerName = ptr.BoolPtr(serverName)
	settings.ProxySSLVerify = ptr.BoolPtr(verify)
	settings.ProxySSLName = sslName
	healthCheck, err := normalizeHealthCheck(fieldPrefix, settings.HealthCheck)
	if err != nil {
		return UpstreamSettings{}, err
	}
	settings.HealthCheck = healthCheck
	return settings, nil
}

// normalizeHealthCheck validates passive health-check settings and drops an
// all-zero configuration.
func normalizeHealthCheck(
	fieldPrefix string,
	input *HealthCheck,
) (*HealthCheck, error) {
	if input == nil {
		return nil, nil
	}
	hc := *input
	if err := validateHealthCheckSettings(
		joinField(fieldPrefix, "health_check"),
		hc.MaxFails,
		hc.FailTimeout,
	); err != nil {
		return nil, err
	}
	if hc.MaxFails == 0 && hc.FailTimeout == "" {
		return nil, nil
	}
	return &hc, nil
}

// UpstreamServerSetting is one upstream origin server before normalization.
type UpstreamServerSetting struct {
	Address string
	Weight  int
	Enabled bool
}

// NormalizeUpstreamServers validates, deduplicates, and sorts an
// upstream server list. A maxServers <= 0 disables the count limit.
func NormalizeUpstreamServers(
	fieldPrefix string,
	servers []UpstreamServerSetting,
	maxServers int,
	requireEnabled bool,
) ([]UpstreamServerSetting, error) {
	serversField := joinField(fieldPrefix, "servers")
	if len(servers) == 0 {
		return nil, fmt.Errorf(
			"%s: at least one upstream server is required",
			serversField,
		)
	}
	if maxServers > 0 && len(servers) > maxServers {
		return nil, fmt.Errorf(
			"%s: at most %d upstream servers are supported",
			serversField,
			maxServers,
		)
	}
	normalized := make([]UpstreamServerSetting, 0, len(servers))
	seenAddresses := make(map[string]struct{}, len(servers))
	enabledCount := 0
	for index, server := range servers {
		serverField := fmt.Sprintf("%s[%d]", serversField, index)
		address, err := normalizeUpstreamAddress(server.Address)
		if err != nil {
			return nil, fmt.Errorf("%s.address: %w", serverField, err)
		}
		if _, exists := seenAddresses[address]; exists {
			return nil, fmt.Errorf(
				"%s.address: duplicate upstream address %q",
				serverField,
				address,
			)
		}
		seenAddresses[address] = struct{}{}
		weight := server.Weight
		if weight < 1 || weight > MaxUpstreamWeight {
			return nil, fmt.Errorf(
				"%s.weight: must be between 1 and %d",
				serverField,
				MaxUpstreamWeight,
			)
		}
		if server.Enabled {
			enabledCount++
		}
		normalized = append(normalized, UpstreamServerSetting{
			Address: address,
			Weight:  weight,
			Enabled: server.Enabled,
		})
	}
	if requireEnabled && enabledCount == 0 {
		return nil, fmt.Errorf(
			"%s: at least one enabled upstream server is required",
			serversField,
		)
	}
	slices.SortFunc(normalized, func(a, b UpstreamServerSetting) int {
		return strings.Compare(a.Address, b.Address)
	})
	return normalized, nil
}

// HasUnsafeASCII reports whether value contains bytes outside printable ASCII
// excluding space.
func HasUnsafeASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		character := value[i]
		if character < 0x21 || character > 0x7e {
			return true
		}
	}
	return false
}
