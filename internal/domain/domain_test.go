package domain

import (
	"testing"
)

func TestNormalizeHostAndAddresses(t *testing.T) {
	t.Parallel()

	hosts := []struct {
		input string
		want  string
	}{
		{input: "Example.COM.", want: "example.com"},
		{input: "192.0.2.1", want: "192.0.2.1"},
		{input: "2001:db8::1", want: "[2001:db8::1]"},
		{input: "[2001:DB8::1]", want: "[2001:db8::1]"},
	}
	for _, test := range hosts {
		got, err := NormalizeHost(test.input)
		if err != nil {
			t.Fatalf("NormalizeHost(%q): %v", test.input, err)
		}
		if got != test.want {
			t.Fatalf("NormalizeHost(%q) = %q, want %q", test.input, got, test.want)
		}
	}
	for _, input := range []string{"*.example", "bad host", "example.com:443", "example..com"} {
		if _, err := NormalizeHost(input); err == nil {
			t.Fatalf("NormalizeHost(%q) succeeded, want error", input)
		}
	}

	addresses := []struct {
		input string
		want  string
	}{
		{input: "Backend.EXAMPLE:8080", want: "backend.example:8080"},
		{input: "[2001:db8::1]:443", want: "[2001:db8::1]:443"},
		{input: "192.0.2.5:80", want: "192.0.2.5:80"},
	}
	for _, test := range addresses {
		got, err := normalizeUpstreamAddress(test.input)
		if err != nil {
			t.Fatalf("normalizeUpstreamAddress(%q): %v", test.input, err)
		}
		if got != test.want {
			t.Fatalf(
				"normalizeUpstreamAddress(%q) = %q, want %q",
				test.input,
				got,
				test.want,
			)
		}
	}
	for _, input := range []string{"192.0.2.5", "2001:db8::1:80", "[::1]", "host:0", "host:65536", "host:+80"} {
		if _, err := normalizeUpstreamAddress(input); err == nil {
			t.Fatalf("normalizeUpstreamAddress(%q) succeeded, want error", input)
		}
	}

	upstreamHosts := []struct {
		input string
		want  string
	}{
		{input: "", want: ""},
		{input: "Example.COM.", want: "example.com"},
		{input: "Origin.EXAMPLE:8443", want: "origin.example:8443"},
		{input: "192.0.2.5", want: "192.0.2.5"},
		{input: "192.0.2.5:080", want: "192.0.2.5:80"},
		{input: "2001:db8::1", want: "[2001:db8::1]"},
		{input: "[2001:DB8::1]:443", want: "[2001:db8::1]:443"},
	}
	for _, test := range upstreamHosts {
		got, err := NormalizeUpstreamHost(test.input)
		if err != nil {
			t.Fatalf("NormalizeUpstreamHost(%q): %v", test.input, err)
		}
		if got != test.want {
			t.Fatalf(
				"NormalizeUpstreamHost(%q) = %q, want %q",
				test.input,
				got,
				test.want,
			)
		}
	}
	for _, input := range []string{
		"bad host",
		"http://example.com",
		"example.com/path",
		"*.example.com",
		"example.com:0",
		"example.com:65536",
		"example.com:",
		"example.com:abc",
		":8080",
		"[::1",
		"[::1]extra",
		"[::1]:0",
		"example.com;evil",
		"example.com\r\nX-Test: 1",
	} {
		if _, err := NormalizeUpstreamHost(input); err == nil {
			t.Fatalf("NormalizeUpstreamHost(%q) succeeded, want error", input)
		}
	}
}

func TestNormalizeListener(t *testing.T) {
	t.Parallel()

	listener, err := NormalizeListener(Listener{
		ID:          "listener_01jtest",
		BindAddress: "::ffff:192.0.2.10",
		Port:        443,
		Protocol:    ProtocolHTTPS,
		HTTP2:       true,
	})
	if err != nil {
		t.Fatalf("NormalizeListener: %v", err)
	}
	if listener.BindAddress != "192.0.2.10" || listener.Protocol != ProtocolHTTPS ||
		!listener.HTTP2 {
		t.Fatalf("normalized listener = %+v", listener)
	}
	wildcard, err := NormalizeListener(Listener{
		ID:       "listener_wildcard",
		Port:     80,
		Protocol: ProtocolHTTP,
	})
	if err != nil {
		t.Fatalf("NormalizeListener wildcard: %v", err)
	}
	if wildcard.BindAddress != "" {
		t.Fatalf("wildcard bind address = %q, want empty", wildcard.BindAddress)
	}
	if got := FormatListenAddress("", 80); got != "*:80" {
		t.Fatalf("FormatListenAddress empty = %q, want *:80", got)
	}

	for name, input := range map[string]Listener{
		"empty id": {
			ID: "", BindAddress: "127.0.0.1", Port: 80, Protocol: ProtocolHTTP,
		},
		"bad id": {
			ID: "listener bad", BindAddress: "127.0.0.1", Port: 80, Protocol: ProtocolHTTP,
		},
		"bracketed bind": {
			ID: "listener_bracket", BindAddress: "[::1]", Port: 80, Protocol: ProtocolHTTP,
		},
		"port zero": {
			ID: "listener_port", BindAddress: "127.0.0.1", Port: 0, Protocol: ProtocolHTTP,
		},
		"unknown protocol": {
			ID: "listener_proto", BindAddress: "127.0.0.1", Port: 80, Protocol: "tcp",
		},
	} {
		if _, err := NormalizeListener(input); err == nil {
			t.Fatalf("%s: NormalizeListener succeeded, want error", name)
		}
	}
}
