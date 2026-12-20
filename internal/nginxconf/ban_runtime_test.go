package nginxconf

import (
	"strings"
	"testing"
)

func banIntPtr(value int) *int {
	return &value
}

func banRuntimeFromSpec(spec Spec) Runtime {
	return Runtime{
		EventSocket:             spec.EventSocket,
		CCZoneName:              spec.CCZoneName,
		CCZoneSize:              spec.CCZoneSize,
		BanZoneName:             spec.BanZoneName,
		BanZoneSize:             spec.BanZoneSize,
		BanSocket:               spec.BanSocket,
		BanState:                spec.BanState,
		BanEventIntervalSeconds: spec.BanEventIntervalSeconds,
		GeoIPDB:                 spec.GeoIPDB,
		TrustedProxies:          spec.TrustedProxies,
	}
}

func TestBanRuntimeRenderAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("full ban runtime renders directives", func(t *testing.T) {
		t.Parallel()
		spec := httpSpec()
		spec.BanZoneName = "waf_ban"
		spec.BanZoneSize = "16m"
		spec.BanSocket = "/run/waf/ban.sock"
		spec.BanState = "/run/waf/ban-state.bin"
		spec.BanEventIntervalSeconds = banIntPtr(60)
		if err := ValidateRuntime(banRuntimeFromSpec(spec)); err != nil {
			t.Fatalf("ValidateRuntime: %v", err)
		}
		body, err := renderHTTPBody(spec)
		if err != nil {
			t.Fatalf("RenderHTTPBody: %v", err)
		}
		for _, want := range []string{
			"    waf_ban_zone waf_ban 16m;\n",
			"    waf_ban_sock /run/waf/ban.sock;\n",
			"    waf_ban_state /run/waf/ban-state.bin;\n",
			"    waf_ban_event_interval 60;\n",
		} {
			if !strings.Contains(string(body), want) {
				t.Fatalf("ban body missing %q:\n%s", want, body)
			}
		}
	})

	t.Run("zero ban runtime adds no directives", func(t *testing.T) {
		t.Parallel()
		body, err := renderHTTPBody(httpSpec())
		if err != nil {
			t.Fatalf("RenderHTTPBody: %v", err)
		}
		for _, absent := range []string{
			"waf_ban_zone",
			"waf_ban_sock",
			"waf_ban_state",
			"waf_ban_event_interval",
		} {
			if strings.Contains(string(body), absent) {
				t.Fatalf("zero ban runtime rendered %q:\n%s", absent, body)
			}
		}
	})

	t.Run("interval zero and omitted socket/state are valid", func(t *testing.T) {
		t.Parallel()
		spec := httpSpec()
		spec.BanZoneName = "waf_ban"
		spec.BanZoneSize = "64k"
		spec.BanEventIntervalSeconds = banIntPtr(0)
		if err := ValidateRuntime(banRuntimeFromSpec(spec)); err != nil {
			t.Fatalf("ValidateRuntime: %v", err)
		}
		body, err := renderHTTPBody(spec)
		if err != nil {
			t.Fatalf("RenderHTTPBody: %v", err)
		}
		if !strings.Contains(string(body), "    waf_ban_event_interval 0;\n") {
			t.Fatalf("body missing zero interval:\n%s", body)
		}
		if strings.Contains(string(body), "waf_ban_sock") ||
			strings.Contains(string(body), "waf_ban_state") {
			t.Fatalf("omitted socket/state rendered:\n%s", body)
		}
	})
}

func TestBanRuntimeValidationRejectsInvalidValues(t *testing.T) {
	t.Parallel()

	base := func() Runtime {
		return Runtime{
			BanZoneName: "waf_ban",
			BanZoneSize: "16m",
			BanSocket:   "/run/waf/ban.sock",
			BanState:    "/run/waf/ban-state.bin",
		}
	}
	cases := []struct {
		name   string
		mutate func(*Runtime)
		want   string
	}{
		{"name without size", func(r *Runtime) { r.BanZoneSize = "" }, "ban_zone_name/ban_zone_size"},
		{"size without name", func(r *Runtime) { r.BanZoneName = "" }, "ban_zone_name/ban_zone_size"},
		{"option without zone", func(r *Runtime) { r.BanZoneName = ""; r.BanZoneSize = "" }, "require ban_zone_name"},
		{"invalid name", func(r *Runtime) { r.BanZoneName = "bad name" }, "ban_zone_name"},
		{"long name", func(r *Runtime) { r.BanZoneName = strings.Repeat("a", 256) }, "ban_zone_name"},
		{"small size", func(r *Runtime) { r.BanZoneSize = "63k" }, "ban_zone_size"},
		{"large size", func(r *Runtime) { r.BanZoneSize = "65m" }, "ban_zone_size"},
		{"noncanonical size", func(r *Runtime) { r.BanZoneSize = "064k" }, "ban_zone_size"},
		{"uppercase size", func(r *Runtime) { r.BanZoneSize = "16M" }, "ban_zone_size"},
		{"metrics collision", func(r *Runtime) { r.BanZoneName = "waf_metrics" }, "must not collide"},
		{"cc collision", func(r *Runtime) { r.CCZoneName = "waf_ban"; r.CCZoneSize = "16m" }, "must not collide"},
		{"relative socket", func(r *Runtime) { r.BanSocket = "ban.sock" }, "ban_socket"},
		{"long socket", func(r *Runtime) { r.BanSocket = "/" + strings.Repeat("a", MaxEventSocketPathBytes) }, "ban_socket"},
		{"relative state", func(r *Runtime) { r.BanState = "ban-state.bin" }, "ban_state"},
		{"negative interval", func(r *Runtime) { r.BanEventIntervalSeconds = banIntPtr(-1) }, "ban_event_interval_seconds"},
		{"large interval", func(r *Runtime) { r.BanEventIntervalSeconds = banIntPtr(86401) }, "ban_event_interval_seconds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runtime := base()
			tc.mutate(&runtime)
			err := ValidateRuntime(runtime)
			if err == nil {
				t.Fatalf("ValidateRuntime(%+v) = nil, want error containing %q", runtime, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateRuntime(%+v) = %v, want substring %q", runtime, err, tc.want)
			}
		})
	}

	ok := Runtime{BanZoneName: "waf_ban", BanZoneSize: "64m"}
	if err := ValidateRuntime(ok); err != nil {
		t.Fatalf("ValidateRuntime(valid minimal): %v", err)
	}
}
