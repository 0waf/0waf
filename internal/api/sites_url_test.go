package api

import (
	"testing"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/store"
)

func TestSiteAccessURL(t *testing.T) {
	t.Parallel()

	listeners := map[string]store.Listener{
		"http_8080": {
			ID:          "http_8080",
			BindAddress: "0.0.0.0",
			Port:        8080,
			Protocol:    domain.ProtocolHTTP,
		},
		"https_8443": {
			ID:          "https_8443",
			BindAddress: "0.0.0.0",
			Port:        8443,
			Protocol:    domain.ProtocolHTTPS,
		},
		"http_80": {
			ID:       "http_80",
			Port:     80,
			Protocol: domain.ProtocolHTTP,
		},
		"https_443": {
			ID:       "https_443",
			Port:     443,
			Protocol: domain.ProtocolHTTPS,
		},
	}

	tests := []struct {
		name        string
		host        string
		listenerIDs []string
		want        string
	}{
		{
			name:        "http non-default port",
			host:        "shop.example",
			listenerIDs: []string{"http_8080"},
			want:        "http://shop.example:8080",
		},
		{
			name:        "https preferred over http",
			host:        "api.example",
			listenerIDs: []string{"http_8080", "https_8443"},
			want:        "https://api.example:8443",
		},
		{
			name:        "default http and https ports omitted",
			host:        "default.example",
			listenerIDs: []string{"http_80"},
			want:        "http://default.example",
		},
		{
			name:        "https default port omitted",
			host:        "secure.example",
			listenerIDs: []string{"http_80", "https_443"},
			want:        "https://secure.example",
		},
		{
			name:        "ipv6 host bracketed",
			host:        "[2001:db8::10]",
			listenerIDs: []string{"http_8080"},
			want:        "http://[2001:db8::10]:8080",
		},
		{
			name:        "unbound site",
			host:        "pending.example",
			listenerIDs: nil,
			want:        "",
		},
		{
			name:        "missing listener",
			host:        "pending.example",
			listenerIDs: []string{"missing"},
			want:        "",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := siteAccessURL(test.host, test.listenerIDs, listeners); got != test.want {
				t.Fatalf("siteAccessURL(%q, %v) = %q, want %q", test.host, test.listenerIDs, got, test.want)
			}
		})
	}
}
