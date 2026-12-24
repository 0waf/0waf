// Package nginxconf renders deterministic NGINX configuration from a
// validated control-plane snapshot.
//
// The renderer is deliberately offline: it does not read or publish artifacts,
// run `nginx -t`, or reload NGINX. Callers are responsible for installing the
// referenced certificate and rule-pack files and for validating the rendered
// document with the target NGINX build.
package nginxconf

import (
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/pkg/policy"
)

const (
	// SchemaVersion is the only supported renderer input schema version.
	SchemaVersion = 1

	// MaxConfigBytes bounds one rendered configuration. It matches the
	// deployer's default candidate-config limit.
	MaxConfigBytes = 1 << 20

	// ProtocolHTTP and ProtocolHTTPS are the supported listener protocols.
	ProtocolHTTP  = domain.ProtocolHTTP
	ProtocolHTTPS = domain.ProtocolHTTPS

	// Site modes.
	ModeObserve = policy.ModeObserve
	ModeEnforce = policy.ModeEnforce

	// Body inspection modes.
	BodyModeHeaderOnly = policy.BodyModeHeaderOnly
	BodyModeStream     = policy.BodyModeStream
	BodyModeBuffer     = policy.BodyModeBuffer

	// Upstream load-balancing algorithms.
	AlgorithmRoundRobin = domain.AlgorithmRoundRobin
	AlgorithmLeastConn  = domain.AlgorithmLeastConn
	AlgorithmIPHash     = domain.AlgorithmIPHash
	AlgorithmHash       = domain.AlgorithmHash

	// DefaultStatusPath and DefaultMetricsPath are the loopback-only
	// diagnostics endpoints served by the dedicated diagnostics server.
	DefaultStatusPath   = "/__waf/status"
	DefaultMetricsPath  = "/__waf/metrics"
	DefaultStatusListen = "127.0.0.1:18080"
)

// Body defaults and limits mirror the documented site-policy contract.
const (
	DefaultBodyWindowBytes      = policy.DefaultWindowBytes
	DefaultBodyOverlapBytes     = policy.DefaultOverlapBytes
	DefaultBodyStreamLimitBytes = policy.DefaultStreamLimitBytes

	MinBodyWindowBytes      = policy.MinWindowBytes
	MaxBodyWindowBytes      = policy.MaxWindowBytes
	MinBodyOverlapBytes     = policy.MinOverlapBytes
	MaxBodyStreamLimitBytes = policy.MaxStreamLimitBytes
)

const (
	maxPathBytes             = 4096
	maxUpstreamWeight        = domain.MaxUpstreamWeight
	maxHealthCheckMaxFails   = domain.MaxHealthCheckMaxFails
	maxIdentifierBytes       = 64
	maxDNSHostBytes          = domain.MaxDNSHostBytes
	maxDNSLabelBytes         = domain.MaxDNSLabelBytes
	maxUpstreamPort          = domain.MaxListenerPort
	defaultUpstreamWeight    = domain.DefaultUpstreamWeight
	defaultUpstreamAlgorithm = AlgorithmRoundRobin
)

// Spec is the complete renderer input. Listeners, sites, and upstream servers
// are sorted by stable keys during rendering, so input order does not affect
// the output.
//
// Every site maps one exact Host on one or more listeners to one upstream
// pool; all paths for that host are proxied and inspected through `location /`.
// TLS certificates are configured on the site and are required when any bound
// listener uses HTTPS.
type Spec struct {
	SchemaVersion           int         `json:"schema_version"`
	Listeners               []Listener  `json:"listeners"`
	Sites                   []Site      `json:"sites"`
	PackPath                string      `json:"pack_path"`
	Diagnostics             Diagnostics `json:"diagnostics"`
	EventSocket             string      `json:"event_socket,omitempty"`
	CCZoneName              string      `json:"cc_zone_name,omitempty"`
	CCZoneSize              string      `json:"cc_zone_size,omitempty"`
	BanZoneName             string      `json:"ban_zone_name,omitempty"`
	BanZoneSize             string      `json:"ban_zone_size,omitempty"`
	BanSocket               string      `json:"ban_socket,omitempty"`
	BanState                string      `json:"ban_state,omitempty"`
	BanEventIntervalSeconds *int        `json:"ban_event_interval_seconds,omitempty"`
	GeoIPDB                 string      `json:"geoip_db,omitempty"`
	TrustedProxies          []string    `json:"trusted_proxies,omitempty"`
}

// Listener is one NGINX listen socket. BindAddress is an optional bare,
// canonicalizable IPv4 or IPv6 address without a port; empty renders
// "listen <port>;" (NGINX wildcard IPv4 listen).
type Listener struct {
	ID          string `json:"id"`
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	HTTP2       bool   `json:"http2,omitempty"`
}

// Site maps one exact Host on ListenerIDs to one upstream pool and one WAF
// policy. UpstreamHost optionally overrides the Host header sent to the
// upstream; when empty, proxy_set_header Host uses the $host variable.
// ListenerIDs may be empty for a saved site that is not yet exposed.
// CertificatePath is required when any bound listener is HTTPS and both
// certificate paths are forbidden otherwise. CertificateKeyPath is optional;
// when empty, CertificatePath is used for both ssl_certificate and
// ssl_certificate_key (combined PEM).
type Site struct {
	ID                 string                  `json:"id"`
	Host               string                  `json:"host"`
	UpstreamHost       string                  `json:"upstream_host,omitempty"`
	CustomConfig       string                  `json:"custom_config,omitempty"`
	RequestHeaders     *[]domain.RequestHeader `json:"request_headers,omitempty"`
	BlockPage          *BlockPagePaths         `json:"block_page,omitempty"`
	ListenerIDs        []string                `json:"listener_ids"`
	CertificatePath    string                  `json:"certificate_path,omitempty"`
	CertificateKeyPath string                  `json:"certificate_key_path,omitempty"`
	Upstream           UpstreamPool            `json:"upstream"`
	Mode               string                  `json:"mode,omitempty"`
	Body               BodyPolicy              `json:"body"`
	PolicyRevision     int                     `json:"policy_revision,omitempty"`
}

// BlockPagePaths are the absolute content-addressed HTML page paths rendered
// as site-level waf_block_page directives.
type BlockPagePaths struct {
	Default string `json:"default,omitempty"`
	Ban     string `json:"ban,omitempty"`
	CC      string `json:"cc,omitempty"`
}

// UpstreamPool is the single generated NGINX upstream block for a site.
type UpstreamPool struct {
	Servers            []UpstreamServer `json:"servers"`
	Algorithm          string           `json:"algorithm,omitempty"`
	HashKey            string           `json:"hash_key,omitempty"`
	HealthCheck        *HealthCheck     `json:"health_check,omitempty"`
	Protocol           string           `json:"protocol,omitempty"`
	ProxySSLServerName *bool            `json:"proxy_ssl_server_name,omitempty"`
	ProxySSLVerify     *bool            `json:"proxy_ssl_verify,omitempty"`
	ProxySSLName       string           `json:"proxy_ssl_name,omitempty"`
}

// UpstreamServer is one weighted origin address. Address must include a port;
// IPv6 addresses use the standard bracketed host:port form.
type UpstreamServer struct {
	Address string `json:"address"`
	Weight  int    `json:"weight,omitempty"`
}

// HealthCheck configures NGINX passive health checks for every server in the
// upstream pool. Zero values omit the corresponding server parameter.
type HealthCheck = domain.HealthCheck

// BodyPolicy is the body-inspection subtree. Byte fields are rendered as
// canonical NGINX sizes (for example 64k and 16m).
type BodyPolicy struct {
	Mode             string `json:"mode,omitempty"`
	WindowBytes      int    `json:"window_bytes,omitempty"`
	OverlapBytes     int    `json:"overlap_bytes,omitempty"`
	StreamLimitBytes int    `json:"stream_limit_bytes,omitempty"`
	StreamForward    bool   `json:"stream_forward,omitempty"`
	// ClientMaxBodySizeBytes overrides client_max_body_size. Nil falls back to
	// StreamLimitBytes for compatibility; 0 renders NGINX's unlimited value.
	ClientMaxBodySizeBytes *int `json:"client_max_body_size_bytes,omitempty"`
}

// Diagnostics configures the dedicated loopback-only diagnostics server that
// serves the exact status and metrics paths. StatusListen defaults to
// DefaultStatusListen (127.0.0.1:18080) when empty. Diagnostics locations are
// not rendered into business site servers, so site paths belong to the
// upstream application.
type Diagnostics struct {
	StatusPath   string `json:"status_path,omitempty"`
	MetricsPath  string `json:"metrics_path,omitempty"`
	StatusListen string `json:"status_listen,omitempty"`
}

// RenderOptions lowers the rendered-size cap. A zero or negative value uses
// MaxConfigBytes; values above the hard cap are clamped to it.
type RenderOptions struct {
	MaxConfigBytes int
}
