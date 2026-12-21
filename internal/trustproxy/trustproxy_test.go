package trustproxy

import (
	"crypto/tls"
	"net/http"
	"net/netip"
	"testing"
)

func TestParseCIDRs(t *testing.T) {
	t.Parallel()

	prefixes, err := ParseCIDRs([]string{"127.0.0.1/32", "10.0.0.0/8", "2001:db8::/32"})
	if err != nil {
		t.Fatalf("ParseCIDRs: %v", err)
	}
	if len(prefixes) != 3 {
		t.Fatalf("prefixes = %v", prefixes)
	}
	for _, invalid := range [][]string{
		{""},
		{" 10.0.0.0/8"},
		{"10.0.0.1/8"},
		{"10.0.0.0/33"},
		{"0.0.0.0/0"},
		{"::/0"},
		{"10.0.0.0/8", "10.0.0.0/8"},
	} {
		if _, err := ParseCIDRs(invalid); err == nil {
			t.Fatalf("ParseCIDRs(%q) succeeded", invalid)
		}
	}
}

func TestClientIPTrustBoundaryAndChains(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.0.2.10/32"),
	}
	headers := http.Header{}
	headers.Set("X-Forwarded-For", "203.0.113.5, 198.51.100.22, 10.1.2.3, 192.0.2.10")

	// An untrusted peer cannot spoof forwarding headers.
	if got := ClientIP("203.0.113.99:4321", headers, trusted); got != "203.0.113.99" {
		t.Fatalf("untrusted ClientIP = %q", got)
	}
	// From a trusted peer, skip trusted proxies from right to left and return
	// the rightmost untrusted client.
	if got := ClientIP("192.0.2.10:4321", headers, trusted); got != "198.51.100.22" {
		t.Fatalf("trusted chain ClientIP = %q", got)
	}
	// A client-prepended spoofed address is never chosen over the address
	// appended by the trusted proxy.
	headers.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.7")
	if got := ClientIP("192.0.2.10:4321", headers, trusted); got != "203.0.113.7" {
		t.Fatalf("spoofed XFF ClientIP = %q", got)
	}
	// A chain containing only trusted proxies resolves to the leftmost one.
	headers.Set("X-Forwarded-For", "10.2.3.4, 192.0.2.10")
	if got := ClientIP("192.0.2.10:4321", headers, trusted); got != "10.2.3.4" {
		t.Fatalf("all-trusted ClientIP = %q", got)
	}
}

func TestClientIPForwardedHeaderAndIPv6(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	headers := http.Header{}
	headers.Set("Forwarded", `for="[2001:db8::10]:4711";proto=https, for=10.1.1.1;proto=http`)
	if got := ClientIP("10.0.0.2:443", headers, trusted); got != "2001:db8::10" {
		t.Fatalf("Forwarded IPv6 ClientIP = %q", got)
	}

	headers = http.Header{}
	headers.Set("Forwarded", "for=unknown;proto=https")
	if got := ClientIP("10.0.0.2:443", headers, trusted); got != "10.0.0.2" {
		t.Fatalf("invalid Forwarded ClientIP = %q, want peer", got)
	}
}

func TestRequestIsHTTPSOnlyTrustsConfiguredProxies(t *testing.T) {
	t.Parallel()

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	request := &http.Request{RemoteAddr: "10.0.0.5:4444", Header: http.Header{}}
	request.Header.Set("X-Forwarded-Proto", "https")
	if !RequestIsHTTPS(request, trusted) {
		t.Fatal("trusted proxy X-Forwarded-Proto=https was not recognized")
	}
	request.RemoteAddr = "203.0.113.8:4444"
	if RequestIsHTTPS(request, trusted) {
		t.Fatal("untrusted X-Forwarded-Proto=https was trusted")
	}
	request.RemoteAddr = "10.0.0.5:4444"
	request.Header.Del("X-Forwarded-Proto")
	request.Header.Set("Forwarded", "for=203.0.113.8;proto=http, for=10.0.0.5;proto=https")
	if !RequestIsHTTPS(request, trusted) {
		t.Fatal("trusted Forwarded proto=https was not recognized")
	}
	request.Header.Set("Forwarded", "for=203.0.113.8;proto=https, for=10.0.0.5;proto=http")
	if RequestIsHTTPS(request, trusted) {
		t.Fatal("rightmost Forwarded proto=http was not honored")
	}
	request.Header.Set("X-Forwarded-Proto", "http")
	if RequestIsHTTPS(request, trusted) {
		t.Fatal("X-Forwarded-Proto=http was treated as HTTPS")
	}
	request.Header.Del("X-Forwarded-Proto")
	request.Header.Del("Forwarded")
	request.TLS = &tls.ConnectionState{}
	if !RequestIsHTTPS(request, trusted) {
		t.Fatal("direct TLS connection was not recognized as HTTPS")
	}
}
