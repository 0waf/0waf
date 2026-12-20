package nginxconf

import (
	"strings"
	"testing"
)

func TestRenderListenerOnlyBaseline(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_http",
			BindAddress: "0.0.0.0",
			Port:        8080,
			Protocol:    ProtocolHTTP,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/baseline.pack",
	}
	body, err := renderHTTPBody(spec)
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	for _, want := range []string{
		"    waf_pack /var/lib/waf/artifacts/packs/baseline.pack;\n",
		"        listen 0.0.0.0:8080;\n",
		"        location / {\n            return 404;\n        }\n",
		"        listen 127.0.0.1:18080;\n",
		"            waf_status;\n",
		"            waf_metrics;\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("baseline config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "waf_site ") {
		t.Fatalf("baseline config unexpectedly contains a waf_site location:\n%s", text)
	}
}

func TestRenderPlaceholderForUnusedListenerAlongsideSite(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{
			{ID: "listener_used", BindAddress: "0.0.0.0", Port: 8080, Protocol: ProtocolHTTP},
			{ID: "listener_idle", BindAddress: "0.0.0.0", Port: 8081, Protocol: ProtocolHTTP},
		},
		Sites: []Site{{
			ID:          "site_a",
			Host:        "example.com",
			ListenerIDs: []string{"listener_used"},
			Upstream: UpstreamPool{
				Servers: []UpstreamServer{{Address: "127.0.0.1:9000", Weight: 100}},
			},
			Mode: ModeEnforce,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/global.pack",
	}
	body, err := renderHTTPBody(spec)
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	if !strings.Contains(text, "        listen 0.0.0.0:8080;\n        server_name example.com;\n") {
		t.Fatalf("site listener missing:\n%s", text)
	}
	if !strings.Contains(text, "        listen 0.0.0.0:8081;\n        location / {\n            return 404;\n") {
		t.Fatalf("idle listener placeholder missing:\n%s", text)
	}
	if strings.Count(text, "waf_status;") != 1 || strings.Count(text, "waf_metrics;") != 1 {
		t.Fatalf("diagnostics locations must only exist on the dedicated server:\n%s", text)
	}
}

func TestRenderHTTPSPlaceholderWithoutCertificate(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_https_idle",
			BindAddress: "127.0.0.1",
			Port:        8443,
			Protocol:    ProtocolHTTPS,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/global.pack",
	}
	body, err := renderHTTPBody(spec)
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	if !strings.Contains(text, "        listen 127.0.0.1:8443;\n") {
		t.Fatalf("HTTPS placeholder missing plain listen:\n%s", text)
	}
	if strings.Contains(text, "8443 ssl;") || strings.Contains(text, "ssl_certificate") {
		t.Fatalf("HTTPS placeholder without site rendered TLS directives:\n%s", text)
	}
}

func TestRenderZeroListenersAndSitesStillHasDiagnostics(t *testing.T) {
	t.Parallel()
	body, err := renderHTTPBody(Spec{
		SchemaVersion: SchemaVersion,
		PackPath:      "/var/lib/waf/artifacts/packs/empty.pack",
	})
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	if strings.Contains(text, "location / {") {
		t.Fatalf("zero-site config unexpectedly contains a placeholder location:\n%s", text)
	}
	if !strings.Contains(text, "listen 127.0.0.1:18080;") ||
		!strings.Contains(text, "waf_status;") ||
		!strings.Contains(text, "waf_metrics;") {
		t.Fatalf("zero-site config missing diagnostics server:\n%s", text)
	}
}

func TestDiagnosticsListenerRejectsOverlapWithUserListener(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:          "listener_http",
			BindAddress: "0.0.0.0",
			Port:        18080,
			Protocol:    ProtocolHTTP,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/empty.pack",
	}
	err := Validate(spec)
	if err == nil || !strings.Contains(err.Error(), "diagnostics.status_listen") {
		t.Fatalf("Validate error = %v, want diagnostics.status_listen conflict", err)
	}
}

func TestValidateDiagnosticsListen(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "127.0.0.1:18080", "[::1]:18080"} {
		if err := ValidateDiagnosticsListen(valid); err != nil {
			t.Fatalf("ValidateDiagnosticsListen(%q): %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"0.0.0.0:18080",
		"localhost:18080",
		"127.0.0.1",
		"127.0.0.1:0",
		"127.0.0.1:18080 ",
		"127.0.0.1:18080;",
		"[::1]:018080",
	} {
		if err := ValidateDiagnosticsListen(invalid); err == nil {
			t.Fatalf("ValidateDiagnosticsListen(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestPackPathIsAlwaysRequired(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID: "listener_http", BindAddress: "0.0.0.0", Port: 8080, Protocol: ProtocolHTTP,
		}},
	}
	if err := Validate(spec); err == nil || !strings.Contains(err.Error(), "pack_path") {
		t.Fatalf("Validate error = %v, want pack_path requirement", err)
	}
}

func TestRenderWildcardListenerOmitsBindAddress(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{
			{ID: "listener_http", Port: 8080, Protocol: ProtocolHTTP},
			{ID: "listener_https", Port: 8443, Protocol: ProtocolHTTPS},
		},
		Sites: []Site{{
			ID:                 "site_wild",
			Host:               "wild.example",
			ListenerIDs:        []string{"listener_http", "listener_https"},
			CertificatePath:    "/etc/waf/certs/site_wild/fullchain.pem",
			CertificateKeyPath: "/etc/waf/certs/site_wild/key.pem",
			Upstream: UpstreamPool{
				Servers: []UpstreamServer{{Address: "127.0.0.1:9000", Weight: 100}},
			},
			Mode: ModeEnforce,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/wild.pack",
	}
	body, err := renderHTTPBody(spec)
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	for _, want := range []string{
		"        listen 8080;\n",
		"        listen 8443 ssl;\n",
		"        listen 127.0.0.1:18080;\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("wildcard listener config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "listen 0.0.0.0:") || strings.Contains(text, "listen :") {
		t.Fatalf("wildcard listener rendered an explicit address:\n%s", text)
	}
}

func TestRenderUnboundSiteWithPlaceholderListener(t *testing.T) {
	t.Parallel()
	spec := Spec{
		SchemaVersion: SchemaVersion,
		Listeners: []Listener{{
			ID:       "listener_http",
			Port:     8080,
			Protocol: ProtocolHTTP,
		}},
		Sites: []Site{{
			ID:          "site_unbound",
			Host:        "pending.example",
			ListenerIDs: []string{},
			Upstream: UpstreamPool{
				Servers: []UpstreamServer{{Address: "127.0.0.1:9000", Weight: 100}},
			},
			Mode: ModeObserve,
		}},
		PackPath: "/var/lib/waf/artifacts/packs/unbound.pack",
	}
	body, err := renderHTTPBody(spec)
	if err != nil {
		t.Fatalf("RenderHTTPBody: %v", err)
	}
	text := string(body)
	if !strings.Contains(text, "        listen 8080;\n") ||
		!strings.Contains(text, "            return 404;\n") {
		t.Fatalf("listener placeholder missing:\n%s", text)
	}
	if strings.Contains(text, "waf_site site_unbound;") ||
		strings.Contains(text, "upstream site_unbound") ||
		strings.Contains(text, "server_name pending.example") {
		t.Fatalf("unbound site was rendered as a business server:\n%s", text)
	}
}

func TestValidateRejectsWildcardListenerConflicts(t *testing.T) {
	t.Parallel()
	base := Spec{
		SchemaVersion: SchemaVersion,
		PackPath:      "/var/lib/waf/artifacts/packs/conflict.pack",
		Listeners: []Listener{
			{ID: "listener_wild", Port: 8080, Protocol: ProtocolHTTP},
			{ID: "listener_addr", BindAddress: "127.0.0.1", Port: 8080, Protocol: ProtocolHTTP},
		},
	}
	if err := Validate(base); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("Validate wildcard conflict error = %v, want conflict", err)
	}

	diagnostics := base
	diagnostics.Listeners = []Listener{
		{ID: "listener_wild", Port: 18080, Protocol: ProtocolHTTP},
	}
	if err := Validate(diagnostics); err == nil ||
		!strings.Contains(err.Error(), "diagnostics.status_listen") {
		t.Fatalf("Validate diagnostics conflict error = %v, want diagnostics.status_listen", err)
	}
}
