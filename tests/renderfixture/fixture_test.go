package renderfixture_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/tests/renderfixture"
)

func TestRenderRepresentativeConfig(t *testing.T) {
	t.Parallel()

	packPath := filepath.Join(t.TempDir(), "render.pack")
	spec, err := renderfixture.Build(renderfixture.Options{
		PackPath:        packPath,
		ListenAddress:   "127.0.0.1",
		ListenPort:      18080,
		UpstreamAddress: "127.0.0.1:18081",
		StatusListen:    "127.0.0.1:18082",
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	first, err := renderfixture.RenderCombined(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	second, err := renderfixture.RenderCombined(spec)
	if err != nil {
		t.Fatalf("Render second: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("repeated render differs")
	}
	if err := renderfixture.ValidateDirectives(first); err != nil {
		t.Fatalf("ValidateDirectives: %v", err)
	}
	if err := renderfixture.ValidateStatusGuard(first, nginxconf.DefaultStatusPath); err != nil {
		t.Fatalf("ValidateStatusGuard: %v", err)
	}
	if err := renderfixture.ValidateMetricsGuard(first, nginxconf.DefaultMetricsPath); err != nil {
		t.Fatalf("ValidateMetricsGuard: %v", err)
	}

	text := string(first)
	for _, want := range []string{
		"waf_pack " + packPath + ";",
		"waf_metrics_zone waf_metrics 1m;",
		"map $http_upgrade $waf_connection_upgrade {",
		"upstream " + renderfixture.EnforceSiteID + " {",
		"upstream " + renderfixture.ObserveSiteID + " {",
		"upstream " + renderfixture.SafeSiteID + " {",
		"proxy_pass http://" + renderfixture.EnforceSiteID + ";",
		"proxy_pass http://" + renderfixture.ObserveSiteID + ";",
		"proxy_pass http://" + renderfixture.SafeSiteID + ";",
		"server_name enforce." + renderfixture.DefaultHost + ";",
		"server_name observe." + renderfixture.DefaultHost + ";",
		"server_name safe." + renderfixture.DefaultHost + ";",
		"location = " + nginxconf.DefaultStatusPath + " {",
		"location = " + nginxconf.DefaultMetricsPath + " {",
		"listen 127.0.0.1:18082;",
		"waf_site " + renderfixture.EnforceSiteID + ";",
		"waf_site " + renderfixture.ObserveSiteID + ";",
		"waf_site " + renderfixture.SafeSiteID + ";",
		"waf_mode observe;",
		"waf_body_mode stream;",
		"waf_body_mode buffer;",
		"waf_stream_forward on;",
		"proxy_request_buffering off;",
		"proxy_http_version 1.1;",
		"proxy_set_header Host $host;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $waf_connection_upgrade;",
		"proxy_buffering off;",
		"proxy_read_timeout 3600s;",
		"proxy_send_timeout 3600s;",
		"allow 127.0.0.1;",
		"allow ::1;",
		"deny all;",
		"waf_metrics;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rendered config missing %q:\n%s", want, text)
		}
	}
	if got := strings.Count(text, "        location / {\n"); got != 3 {
		t.Fatalf("site location / count = %d, want 3:\n%s", got, text)
	}
	if got := strings.Count(text, "waf_status;"); got != 1 {
		t.Fatalf("waf_status count = %d, want 1:\n%s", got, text)
	}
	for _, forbidden := range []string{
		"waf_fail_mode",
		"default_server",
		"location = / {",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("rendered config contains %q:\n%s", forbidden, text)
		}
	}
}

func TestValidateDirectivesRejectsUnsupportedModuleDirective(t *testing.T) {
	t.Parallel()

	err := renderfixture.ValidateDirectives([]byte("http {\n    waf_fail_mode open;\n}\n"))
	if err == nil || !strings.Contains(err.Error(), "not a directive supported") {
		t.Fatalf("ValidateDirectives error = %v", err)
	}
}

func TestValidateDirectivesAllowsMetricsDirectives(t *testing.T) {
	t.Parallel()

	config := []byte(
		"    waf_metrics_zone waf_metrics 1m;\n" +
			"    location = /__waf/metrics {\n" +
			"        allow 127.0.0.1;\n" +
			"        allow ::1;\n" +
			"        deny all;\n" +
			"        waf_metrics;\n" +
			"    }\n",
	)
	if err := renderfixture.ValidateDirectives(config); err != nil {
		t.Fatalf("ValidateDirectives: %v", err)
	}
}

func TestValidateDirectivesAllowsUpgradeMapAndProxyDirectives(t *testing.T) {
	t.Parallel()

	config := []byte(
		"    map $http_upgrade $waf_connection_upgrade {\n" +
			"        default upgrade;\n" +
			"        '' '';\n" +
			"    }\n" +
			"    server {\n" +
			"        location / {\n" +
			"            proxy_http_version 1.1;\n" +
			"            proxy_set_header Upgrade $http_upgrade;\n" +
			"            proxy_set_header Connection $waf_connection_upgrade;\n" +
			"            proxy_buffering off;\n" +
			"            proxy_read_timeout 3600s;\n" +
			"            proxy_send_timeout 3600s;\n" +
			"        }\n" +
			"    }\n",
	)
	if err := renderfixture.ValidateDirectives(config); err != nil {
		t.Fatalf("ValidateDirectives: %v", err)
	}
}

func TestValidateMetricsGuardRejectsMissingGuard(t *testing.T) {
	t.Parallel()

	config := []byte(
		"        location = /__waf/metrics {\n" +
			"            allow 127.0.0.1;\n" +
			"            waf_metrics;\n" +
			"        }\n",
	)
	err := renderfixture.ValidateMetricsGuard(config, "")
	if err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("ValidateMetricsGuard error = %v", err)
	}
}
