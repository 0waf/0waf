package nginxconf

import (
	"net/netip"
	"strings"
)

func listenAddressesConflict(a, b string) bool {
	addressA, ipv6A := normalizeListenAddress(a)
	addressB, ipv6B := normalizeListenAddress(b)
	if ipv6A != ipv6B {
		return false
	}
	if addressA == addressB {
		return true
	}
	if ipv6A {
		return addressA == "::" || addressB == "::"
	}
	return addressA == "0.0.0.0" || addressB == "0.0.0.0"
}

// normalizeListenAddress maps the omitted address to the IPv4 wildcard and
// canonicalizes literal addresses so conflict checks are order-independent.
func normalizeListenAddress(address string) (string, bool) {
	if address == "" {
		return "0.0.0.0", false
	}
	if parsed, err := netip.ParseAddr(address); err == nil {
		parsed = parsed.Unmap()
		return parsed.String(), parsed.Is6()
	}
	return address, strings.Contains(address, ":")
}
