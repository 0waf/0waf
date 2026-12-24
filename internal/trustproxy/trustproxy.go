// Package trustproxy resolves client addresses and transport security only
// when the direct peer belongs to an explicitly configured trusted proxy CIDR.
package trustproxy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const maxForwardedEntries = 64

// ParseCIDRs parses and validates a trusted proxy CIDR list. Entries must be
// canonical network addresses and must not be duplicated.
func ParseCIDRs(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	seen := make(map[netip.Prefix]struct{}, len(values))
	for index, raw := range values {
		if raw == "" || strings.TrimSpace(raw) != raw {
			return nil, fmt.Errorf(
				"entry %d must be a CIDR without surrounding whitespace",
				index,
			)
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", index, err)
		}
		if !prefix.Addr().Is4() && !prefix.Addr().Is6() {
			return nil, fmt.Errorf("entry %d must be an IPv4 or IPv6 CIDR", index)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("entry %d must not trust every address", index)
		}
		if prefix != prefix.Masked() {
			return nil, fmt.Errorf(
				"entry %d must use the canonical network address %s",
				index,
				prefix.Masked(),
			)
		}
		if _, duplicate := seen[prefix]; duplicate {
			return nil, fmt.Errorf("duplicate CIDR %s", prefix)
		}
		seen[prefix] = struct{}{}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// IsTrusted reports whether addr falls inside one of the trusted proxy
// prefixes. IPv4-mapped IPv6 addresses are normalized to IPv4.
func IsTrusted(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseRemoteAddr extracts a normalized IP address from an HTTP RemoteAddr
// value (host:port or a bare address).
func ParseRemoteAddr(remote string) (netip.Addr, bool) {
	remote = strings.TrimSpace(remote)
	if remote == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if strings.HasPrefix(remote, "[") && strings.HasSuffix(remote, "]") {
		remote = remote[1 : len(remote)-1]
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// LocalAddresses returns the non-unicast and unicast IP addresses assigned to
// local network interfaces. It is used only to keep local health checks and
// SSH-tunnel-style local administration working when the control listener is
// bound to a specific local interface address.
func LocalAddresses() []netip.Addr {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	addresses := make([]netip.Addr, 0, len(interfaces))
	seen := make(map[netip.Addr]struct{}, len(interfaces))
	for _, item := range interfaces {
		var ip net.IP
		switch value := item.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if _, exists := seen[addr]; exists {
			continue
		}
		seen[addr] = struct{}{}
		addresses = append(addresses, addr)
	}
	return addresses
}

// IsLocalAddress reports whether addr belongs to this host's loopback or an
// assigned local interface address.
func IsLocalAddress(addr netip.Addr, local []netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, candidate := range local {
		if addr == candidate.Unmap() {
			return true
		}
	}
	return false
}

// ClientIP returns the effective client IP. Forwarding headers are ignored
// unless the direct peer is in trusted. Only the rightmost untrusted address
// in a forwarding chain is accepted, so an untrusted client cannot prepend a
// spoofed address ahead of the address appended by a trusted proxy.
func ClientIP(
	remoteAddr string,
	headers http.Header,
	trusted []netip.Prefix,
) string {
	peer, ok := ParseRemoteAddr(remoteAddr)
	if !ok {
		return strings.TrimSpace(remoteAddr)
	}
	if !IsTrusted(peer, trusted) {
		return peer.String()
	}

	chain := forwardedForChain(headers)
	if len(chain) == 0 {
		chain = forwardedHeaderForChain(headers)
	}
	if len(chain) == 0 {
		return peer.String()
	}
	for index := len(chain) - 1; index >= 0; index-- {
		if !IsTrusted(chain[index], trusted) {
			return chain[index].String()
		}
	}
	return chain[0].String()
}

// RequestIsHTTPS reports whether the request reached the control listener
// over TLS or through a trusted proxy that terminated HTTPS.
func RequestIsHTTPS(r *http.Request, trusted []netip.Prefix) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	peer, ok := ParseRemoteAddr(r.RemoteAddr)
	if !ok || !IsTrusted(peer, trusted) {
		return false
	}

	xForwardedProto := r.Header.Values("X-Forwarded-Proto")
	if len(xForwardedProto) > 0 {
		last := ""
		for _, value := range xForwardedProto {
			for _, part := range strings.Split(value, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					last = trimmed
				}
			}
		}
		switch strings.ToLower(last) {
		case "https":
			return true
		case "http":
			return false
		}
	}

	// RFC 7239 Forwarded: use the rightmost element's proto parameter.
	elements := splitForwarded(r.Header.Values("Forwarded"))
	for index := len(elements) - 1; index >= 0; index-- {
		element := elements[index]
		proto := ""
		for _, param := range splitOutsideQuotes(element, ';') {
			key, value, ok := splitForwardedParam(param)
			if ok && key == "proto" {
				proto = strings.ToLower(value)
			}
		}
		if proto != "" {
			return proto == "https"
		}
	}
	return false
}

func forwardedForChain(headers http.Header) []netip.Addr {
	values := headers.Values("X-Forwarded-For")
	if len(values) == 0 {
		return nil
	}
	chain := make([]netip.Addr, 0, 4)
	for _, value := range values {
		for _, raw := range strings.Split(value, ",") {
			if len(chain) >= maxForwardedEntries {
				return chain
			}
			addr, ok := parseForwardedFor(raw)
			if !ok {
				continue
			}
			chain = append(chain, addr)
		}
	}
	return chain
}

func forwardedHeaderForChain(headers http.Header) []netip.Addr {
	elements := splitForwarded(headers.Values("Forwarded"))
	if len(elements) == 0 {
		return nil
	}
	chain := make([]netip.Addr, 0, len(elements))
	for _, element := range elements {
		if len(chain) >= maxForwardedEntries {
			break
		}
		for _, param := range splitOutsideQuotes(element, ';') {
			key, value, ok := splitForwardedParam(param)
			if !ok || key != "for" {
				continue
			}
			addr, ok := parseForwardedFor(value)
			if ok {
				chain = append(chain, addr)
			}
			break
		}
	}
	return chain
}

func splitForwarded(values []string) []string {
	var elements []string
	for _, value := range values {
		for _, element := range splitOutsideQuotes(value, ',') {
			element = strings.TrimSpace(element)
			if element == "" {
				continue
			}
			elements = append(elements, element)
			if len(elements) >= maxForwardedEntries {
				return elements
			}
		}
	}
	return elements
}

func splitForwardedParam(param string) (key, value string, ok bool) {
	param = strings.TrimSpace(param)
	equal := strings.IndexByte(param, '=')
	if equal <= 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(param[:equal]))
	value = strings.TrimSpace(param[equal+1:])
	value = unquoteForwardedValue(value)
	return key, value, true
}

func unquoteForwardedValue(value string) string {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return value
	}
	var builder strings.Builder
	escaped := false
	for index := 1; index < len(value)-1; index++ {
		character := value[index]
		if escaped {
			builder.WriteByte(character)
			escaped = false
			continue
		}
		if character == '\\' {
			escaped = true
			continue
		}
		builder.WriteByte(character)
	}
	if escaped {
		builder.WriteByte('\\')
	}
	return builder.String()
}

func splitOutsideQuotes(value string, separator byte) []string {
	parts := make([]string, 0, 2)
	start := 0
	quoted := false
	escaped := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		if escaped {
			escaped = false
			continue
		}
		if quoted && character == '\\' {
			escaped = true
			continue
		}
		if character == '"' {
			quoted = !quoted
			continue
		}
		if character == separator && !quoted {
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	parts = append(parts, value[start:])
	return parts
}

func parseForwardedFor(raw string) (netip.Addr, bool) {
	value := strings.TrimSpace(raw)
	value = unquoteForwardedValue(value)
	value = strings.TrimSpace(value)
	if value == "" || value == "unknown" || strings.HasPrefix(value, "_") {
		return netip.Addr{}, false
	}

	if strings.HasPrefix(value, "[") {
		end := strings.IndexByte(value, ']')
		if end < 0 {
			return netip.Addr{}, false
		}
		host := value[1:end]
		rest := value[end+1:]
		if rest != "" && (!strings.HasPrefix(rest, ":") || len(rest) == 1) {
			return netip.Addr{}, false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}

	if addr, err := netip.ParseAddr(value); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
