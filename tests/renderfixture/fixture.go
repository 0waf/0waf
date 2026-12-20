// Package renderfixture builds the representative renderer input and validates
// rendered output for the render/deploy smoke harness.
package renderfixture

import (
	"fmt"
	"net"
	"strings"

	"github.com/0waf/0waf/internal/nginxconf"
)

const (
	// EnforceSiteID is the site whose policy blocks the smoke marker.
	EnforceSiteID = "render_enforce"
	// ObserveSiteID is the site that allows but observes the smoke marker.
	ObserveSiteID = "render_observe"
	// SafeSiteID is the site with no matching rules that allows normally.
	SafeSiteID = "render_safe"

	// BlockMarker is the literal rule used by the enforce and observe sites.
	BlockMarker = "render-e2e-block"
	// UpstreamBody is the response body served by the disposable upstream.
	UpstreamBody = "upstream-ok"

	// DefaultHost is the base host used to derive one exact host per site:
	// enforce.<host>, observe.<host>, and safe.<host>.
	DefaultHost = "render.e2e.test"
)

// Options parameterizes the fixture with runtime-local paths and ports.
type Options struct {
	PackPath        string
	ListenAddress   string
	ListenPort      int
	UpstreamAddress string
	Host            string
	StatusPath      string
	StatusListen    string
}

// Build returns a representative Spec covering enforce, observe, and safe
// sites plus all three body modes. Each site has its own exact host on the
// shared HTTP listener and its own single upstream pool. It does not require
// the artifacts to exist; the renderer validates paths syntactically and
// rejects symlink components.
func Build(options Options) (nginxconf.Spec, error) {
	if options.PackPath == "" {
		return nginxconf.Spec{}, fmt.Errorf("pack path is required")
	}
	if options.ListenAddress == "" {
		options.ListenAddress = "127.0.0.1"
	}
	if options.ListenPort < 1 || options.ListenPort > 65535 {
		return nginxconf.Spec{}, fmt.Errorf("listen port must be between 1 and 65535")
	}
	if options.UpstreamAddress == "" {
		return nginxconf.Spec{}, fmt.Errorf("upstream address is required")
	}
	if _, _, err := net.SplitHostPort(options.UpstreamAddress); err != nil {
		return nginxconf.Spec{}, fmt.Errorf("upstream address %q: %w", options.UpstreamAddress, err)
	}
	if options.Host == "" {
		options.Host = DefaultHost
	}
	if options.StatusPath == "" {
		options.StatusPath = nginxconf.DefaultStatusPath
	}
	if options.StatusListen == "" {
		options.StatusListen = nginxconf.DefaultStatusListen
	}

	upstream := func() nginxconf.UpstreamPool {
		return nginxconf.UpstreamPool{
			Algorithm: nginxconf.AlgorithmLeastConn,
			HealthCheck: &nginxconf.HealthCheck{
				MaxFails:    3,
				FailTimeout: "10s",
			},
			Servers: []nginxconf.UpstreamServer{{
				Address: options.UpstreamAddress,
				Weight:  100,
			}},
		}
	}
	listenerIDs := []string{"render_listener"}

	return nginxconf.Spec{
		SchemaVersion: nginxconf.SchemaVersion,
		Listeners: []nginxconf.Listener{{
			ID:          "render_listener",
			BindAddress: options.ListenAddress,
			Port:        options.ListenPort,
			Protocol:    nginxconf.ProtocolHTTP,
		}},
		Sites: []nginxconf.Site{
			{
				ID:          EnforceSiteID,
				Host:        "enforce." + options.Host,
				ListenerIDs: listenerIDs,
				Upstream:    upstream(),
				Mode:        nginxconf.ModeEnforce,
				Body: nginxconf.BodyPolicy{
					Mode:             nginxconf.BodyModeStream,
					WindowBytes:      64 << 10,
					OverlapBytes:     4 << 10,
					StreamLimitBytes: 16 << 20,
				},
			},
			{
				ID:          ObserveSiteID,
				Host:        "observe." + options.Host,
				ListenerIDs: listenerIDs,
				Upstream:    upstream(),
				Mode:        nginxconf.ModeObserve,
				Body: nginxconf.BodyPolicy{
					Mode:             nginxconf.BodyModeStream,
					WindowBytes:      64 << 10,
					OverlapBytes:     4 << 10,
					StreamLimitBytes: 16 << 20,
					StreamForward:    true,
				},
			},
			{
				ID:          SafeSiteID,
				Host:        "safe." + options.Host,
				ListenerIDs: listenerIDs,
				Upstream:    upstream(),
				Mode:        nginxconf.ModeEnforce,
				Body: nginxconf.BodyPolicy{
					Mode:             nginxconf.BodyModeBuffer,
					WindowBytes:      32 << 10,
					OverlapBytes:     8 << 10,
					StreamLimitBytes: 1 << 20,
				},
			},
		},
		PackPath: options.PackPath,
		Diagnostics: nginxconf.Diagnostics{
			StatusPath:   options.StatusPath,
			MetricsPath:  nginxconf.DefaultMetricsPath,
			StatusListen: options.StatusListen,
		},
	}, nil
}

// supportedDirective is the directive set emitted by the renderer and
// implemented by the WAF module. Any other waf_* directive must fail the smoke.
var supportedDirective = map[string]struct{}{
	"http":                    {},
	"map":                     {},
	"waf_pack":                {},
	"upstream":                {},
	"least_conn":              {},
	"ip_hash":                 {},
	"hash":                    {},
	"server":                  {},
	"listen":                  {},
	"http2":                   {},
	"ssl_certificate":         {},
	"ssl_certificate_key":     {},
	"server_name":             {},
	"location":                {},
	"waf_site":                {},
	"waf_mode":                {},
	"waf_body_mode":           {},
	"waf_body_window":         {},
	"waf_body_overlap":        {},
	"waf_body_stream_limit":   {},
	"waf_stream_forward":      {},
	"client_max_body_size":    {},
	"proxy_request_buffering": {},
	"proxy_http_version":      {},
	"proxy_set_header":        {},
	"proxy_buffering":         {},
	"proxy_read_timeout":      {},
	"proxy_send_timeout":      {},
	"proxy_pass":              {},
	"allow":                   {},
	"deny":                    {},
	"waf_status":              {},
	"waf_metrics_zone":        {},
	"waf_metrics":             {},
	"waf_event_socket":        {},
	"waf_cc_zone":             {},
	"waf_geoip":               {},
	"waf_trusted_proxy":       {},
	"waf_policy_revision":     {},
	"waf_block_page":          {},
}

// ValidateDirectives rejects any rendered directive outside the whitelist,
// including waf_* directives the current NGINX module does not implement.
func ValidateDirectives(config []byte) error {
	inMap := false
	for index, raw := range strings.Split(string(config), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "}" {
			inMap = false
			continue
		}
		if inMap {
			continue
		}

		token := line
		if end := strings.IndexAny(line, " \t;{"); end >= 0 {
			token = line[:end]
		}
		if _, ok := supportedDirective[token]; !ok {
			if strings.HasPrefix(token, "waf_") {
				return fmt.Errorf(
					"line %d: %q is not a directive supported by the WAF module",
					index+1,
					token,
				)
			}
			return fmt.Errorf("line %d: unsupported rendered directive %q", index+1, token)
		}
		if token == "map" {
			inMap = true
		}
	}
	return nil
}

// RenderCombined renders spec as a single http-context configuration using
// the production split-file entry points: active.conf plus every per-site
// file are assembled into one http block for the smoke harness.
func RenderCombined(spec nginxconf.Spec) ([]byte, error) {
	files, err := nginxconf.RenderFiles(spec)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("# Generated by wafd nginxconf renderer. Do not edit.\n")
	b.WriteString("http {\n")
	b.Write(files.Active)
	for _, site := range files.Sites {
		b.Write(site.Body)
	}
	b.WriteString("}\n")
	return []byte(b.String()), nil
}

// ValidateStatusGuard checks that a rendered status location is loopback-only
// and uses the module's waf_status handler.
func ValidateStatusGuard(config []byte, statusPath string) error {
	if statusPath == "" {
		statusPath = nginxconf.DefaultStatusPath
	}
	return validateLoopbackLocation(config, "status", statusPath, "waf_status;")
}

// ValidateMetricsGuard checks that a rendered metrics location is loopback-only
// and uses the module's waf_metrics handler.
func ValidateMetricsGuard(config []byte, metricsPath string) error {
	if metricsPath == "" {
		metricsPath = nginxconf.DefaultMetricsPath
	}
	return validateLoopbackLocation(config, "metrics", metricsPath, "waf_metrics;")
}

func validateLoopbackLocation(
	config []byte,
	label string,
	path string,
	handler string,
) error {
	lines := strings.Split(string(config), "\n")
	header := "location = " + path + " {"
	found := 0
	for start, raw := range lines {
		if strings.TrimSpace(raw) != header {
			continue
		}
		found++
		depth := 0
		body := map[string]struct{}{}
		for index := start; index < len(lines); index++ {
			line := strings.TrimSpace(lines[index])
			depth += strings.Count(line, "{") - strings.Count(line, "}")
			if index > start && line != "}" {
				body[line] = struct{}{}
			}
			if depth <= 0 {
				break
			}
		}
		for _, want := range []string{
			"allow 127.0.0.1;",
			"allow ::1;",
			"deny all;",
			handler,
		} {
			if _, ok := body[want]; !ok {
				return fmt.Errorf("%s location %q is missing %q", label, path, want)
			}
		}
	}
	if found == 0 {
		return fmt.Errorf("rendered config has no %s location %q", label, path)
	}
	return nil
}
