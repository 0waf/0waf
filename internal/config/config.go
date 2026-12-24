// Package config loads the shared wafd configuration file.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/deployer"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/nginxconf"
	"github.com/0waf/0waf/internal/trustproxy"
)

const (
	maxConfigBytes          = 1 << 20
	maxNginxModulePathBytes = 4096
	maxInstallRootPathBytes = 4096
)

// AdminPasswordEnv is the one-time startup bootstrap environment variable for
// the single admin password. When control.auth is enabled and password_hash is
// empty, wafd control hashes this value with Argon2id at startup and never
// logs or persists the plaintext.
const AdminPasswordEnv = "WAFD_ADMIN_PASSWORD"

// ControlAllowInsecureEnv is the opt-in escape hatch for running the control
// plane on a non-loopback address over plain HTTP. It maps to
// control.allow_insecure and defaults to false; it never disables
// authentication, only the transport-security requirements.
const ControlAllowInsecureEnv = "WAF_CONTROL_ALLOW_INSECURE"

// DefaultRuleFeedURL is the built-in feed URL used when neither
// WAF_RULE_FEED_URL nor control.rule_feed.url supplies one. It is a plain
// public endpoint that serves free rules without a subscription token;
// signature verification still fails closed without a configured public key.
const DefaultRuleFeedURL = "https://0waf.seclover.com/api/v1/feed/latest"

// Rule feed environment variables. Values override the matching
// control.rule_feed YAML/JSON fields at control startup; WAF_RULE_FEED_TOKEN
// is encrypted into SQLite once when no stored token exists.
const (
	RuleFeedURLEnv           = "WAF_RULE_FEED_URL"
	RuleFeedTokenEnv         = "WAF_RULE_FEED_TOKEN"
	RuleFeedPublicKeyEnv     = "WAF_RULE_FEED_PUBLIC_KEY"
	RuleFeedPublicKeysEnv    = "WAF_RULE_FEED_PUBLIC_KEYS"
	RuleFeedKeyIDEnv         = "WAF_RULE_FEED_KEY_ID"
	RuleFeedIntervalEnv      = "WAF_RULE_FEED_INTERVAL"
	RuleFeedAllowInsecureEnv = "WAF_RULE_FEED_ALLOW_INSECURE"
)

// Config is the shared configuration for all wafd roles. The file is YAML;
// because YAML is a JSON superset, a JSON object with the same keys also works.
type Config struct {
	Control  ControlConfig  `yaml:"control" json:"control"`
	Deployer DeployerConfig `yaml:"deployer" json:"deployer"`
	Logd     LogdConfig     `yaml:"logd" json:"logd"`
	Nginx    NginxConfig    `yaml:"nginx" json:"nginx"`
	Syslog   SyslogConfig   `yaml:"syslog" json:"syslog"`
}

// ControlConfig configures the HTTP control plane.
type ControlConfig struct {
	Listen   string `yaml:"listen" json:"listen"`
	Database string `yaml:"database" json:"database"`
	// TrustedProxies is the explicit CIDR allowlist for a TLS-terminating
	// reverse proxy in front of the control listener. Forwarding headers from
	// any other peer are ignored. Forwarding headers from a trusted peer are
	// used for the real client IP (login lockout and audit) and for TLS
	// detection.
	TrustedProxies []string `yaml:"trusted_proxies" json:"trusted_proxies"`
	// AllowInsecure relaxes the transport-security requirements for a
	// non-loopback control.listen: it permits cookie_secure=false and an empty
	// trusted_proxies list, and disables the runtime plaintext (HTTP 426)
	// rejection. It is OFF by default and is intended only for plain HTTP
	// access on a trusted network. Authentication is always still required.
	AllowInsecure bool `yaml:"allow_insecure" json:"allow_insecure"`
	// WAFEval is the C waf-eval binary used for custom-rule validation/testing.
	WAFEval      string            `yaml:"waf_eval" json:"waf_eval"`
	Auth         AuthConfig        `yaml:"auth" json:"auth"`
	Audit        AuditConfig       `yaml:"audit" json:"audit"`
	Certificates CertificateConfig `yaml:"certificates" json:"certificates"`
	RuleFeed     RuleFeedConfig    `yaml:"rule_feed" json:"rule_feed"`
}

// AuditConfig bounds the append-only audit log table. Rows older than
// RetentionDays and the oldest rows above MaxRows are pruned periodically.
type AuditConfig struct {
	RetentionDays int `yaml:"retention_days" json:"retention_days"`
	MaxRows       int `yaml:"max_rows" json:"max_rows"`
}

// RuleFeedConfig configures the signed online rule feed client. The default
// public key is intentionally empty; production builds inject a build-time
// default or operators set control.rule_feed.public_key /
// WAF_RULE_FEED_PUBLIC_KEY. Online verification fails closed when no key is
// configured.
type RuleFeedConfig struct {
	URL           string `yaml:"url" json:"url"`
	PublicKey     string `yaml:"public_key" json:"public_key"`
	KeyID         string `yaml:"key_id" json:"key_id"`
	Interval      string `yaml:"interval" json:"interval"`
	AllowInsecure bool   `yaml:"allow_insecure" json:"allow_insecure"`
}

// CertificateConfig configures certificate import encryption and
// materialization. Both fields are optional so existing configurations keep
// working without a master key: certificate import then fails closed with a
// problem+json response, while all other control API endpoints remain
// available.
//
// MasterKeyFile, when set, must be an absolute clean path to a regular,
// non-symlink file with mode 0400 or 0600. It contains a 32-byte AES-256 key
// encoded as either 64 hexadecimal characters (lowercase or uppercase) or
// standard base64 (with or without padding); leading and trailing ASCII
// whitespace is ignored.
//
// MaterializeDir, when set, must be an absolute clean path. When empty the
// control process uses <deployer.artifacts_root>/certs.
type CertificateConfig struct {
	MasterKeyFile  string `yaml:"master_key_file" json:"master_key_file"`
	MaterializeDir string `yaml:"materialize_dir" json:"materialize_dir"`
}

// ResolveMaterializeDir returns the configured certificate materialization
// directory, or the default <artifactsRoot>/certs when unset.
func (c CertificateConfig) ResolveMaterializeDir(artifactsRoot string) string {
	if c.MaterializeDir != "" {
		return c.MaterializeDir
	}
	if artifactsRoot == "" {
		return ""
	}
	return filepath.Join(artifactsRoot, "certs")
}

// AuthConfig configures single-admin authentication for the control API.
// Authentication is disabled by default so existing local development, tests,
// and E2E scripts keep working; when enabled, all /api/v1 endpoints except
// login, session, csrf, logout, and healthz require a valid session cookie.
type AuthConfig struct {
	Enabled           bool   `yaml:"enabled" json:"enabled"`
	AdminUsername     string `yaml:"admin_username" json:"admin_username"`
	PasswordHash      string `yaml:"password_hash" json:"password_hash"`
	SessionTTLSeconds int    `yaml:"session_ttl_seconds" json:"session_ttl_seconds"`
	CookieSecure      bool   `yaml:"cookie_secure" json:"cookie_secure"`
	MaxFailedAttempts int    `yaml:"max_failed_attempts" json:"max_failed_attempts"`
	LockoutSeconds    int    `yaml:"lockout_seconds" json:"lockout_seconds"`
	// InitialPasswordFile optionally names the one-time plaintext bootstrap
	// password file removed after the first successful login (container mode).
	InitialPasswordFile string `yaml:"initial_password_file" json:"initial_password_file"`
}

// DeployerConfig configures the local Unix-socket deployer skeleton.
type DeployerConfig struct {
	Socket            string   `yaml:"socket" json:"socket"`
	ArtifactsRoot     string   `yaml:"artifacts_root" json:"artifacts_root"`
	InstallRoot       string   `yaml:"install_root" json:"install_root"`
	StatusURL         string   `yaml:"status_url" json:"status_url"`
	NginxModule       string   `yaml:"nginx_module" json:"nginx_module"`
	NginxStatusURL    string   `yaml:"nginx_status_url" json:"nginx_status_url"`
	NginxTempRoot     string   `yaml:"nginx_temp_root" json:"nginx_temp_root"`
	AllowedUIDs       []uint32 `yaml:"allowed_uids" json:"allowed_uids"`
	AllowedGIDs       []uint32 `yaml:"allowed_gids" json:"allowed_gids"`
	AllowedServerUIDs []uint32 `yaml:"allowed_server_uids" json:"allowed_server_uids"`
	AuthSecretFile    string   `yaml:"auth_secret_file" json:"auth_secret_file"`
	MaxRequestBytes   int      `yaml:"max_request_bytes" json:"max_request_bytes"`
}

// ResolveInstallRoot returns the configured deployer install root, or the
// default /etc/waf when unset.
func (d DeployerConfig) ResolveInstallRoot() string {
	if d.InstallRoot != "" {
		return d.InstallRoot
	}
	return deployer.DefaultInstallRoot
}

// NginxConfig configures runtime NGINX directives rendered into the inner
// active.conf included by the deployer-managed wrapper. StatusListen is the
// required loopback-only diagnostics address served by a dedicated
// /__waf/status and /__waf/metrics server; Default supplies 127.0.0.1:18080.
type NginxConfig struct {
	EventSocket             string   `yaml:"event_socket" json:"event_socket"`
	CCZoneName              string   `yaml:"cc_zone_name" json:"cc_zone_name"`
	CCZoneSize              string   `yaml:"cc_zone_size" json:"cc_zone_size"`
	BanZoneName             string   `yaml:"ban_zone_name" json:"ban_zone_name"`
	BanZoneSize             string   `yaml:"ban_zone_size" json:"ban_zone_size"`
	BanSocket               string   `yaml:"ban_socket" json:"ban_socket"`
	BanState                string   `yaml:"ban_state" json:"ban_state"`
	BanEventIntervalSeconds *int     `yaml:"ban_event_interval_seconds" json:"ban_event_interval_seconds"`
	GeoIPDB                 string   `yaml:"geoip_db" json:"geoip_db"`
	TrustedProxies          []string `yaml:"trusted_proxies" json:"trusted_proxies"`
	StatusListen            string   `yaml:"status_listen" json:"status_listen"`
	BanServerUID            *uint32  `yaml:"ban_server_uid" json:"ban_server_uid"`
	BanMasterPIDFile        string   `yaml:"ban_master_pid_file" json:"ban_master_pid_file"`
}

// Runtime converts the nginx section into renderer runtime settings.
func (n NginxConfig) Runtime() nginxconf.Runtime {
	return nginxconf.Runtime{
		EventSocket:             n.EventSocket,
		CCZoneName:              n.CCZoneName,
		CCZoneSize:              n.CCZoneSize,
		BanZoneName:             n.BanZoneName,
		BanZoneSize:             n.BanZoneSize,
		BanSocket:               n.BanSocket,
		BanState:                n.BanState,
		BanEventIntervalSeconds: n.BanEventIntervalSeconds,
		GeoIPDB:                 n.GeoIPDB,
		TrustedProxies:          append([]string(nil), n.TrustedProxies...),
	}
}

// Validate checks runtime NGINX settings without touching the filesystem.
func (n NginxConfig) Validate() error {
	if err := nginxconf.ValidateRuntime(n.Runtime()); err != nil {
		return fmt.Errorf("nginx.%w", err)
	}
	if n.StatusListen == "" {
		return errors.New("nginx.status_listen must not be empty")
	}
	if err := nginxconf.ValidateDiagnosticsListen(n.StatusListen); err != nil {
		return fmt.Errorf("nginx.%w", err)
	}
	if err := validateOptionalAbsoluteCleanPath(
		"nginx.ban_master_pid_file",
		n.BanMasterPIDFile,
	); err != nil {
		return err
	}
	return nil
}

// LogdConfig configures the local event sink. All fields after socket have
// defaults, so existing configurations that only set socket keep working.
type LogdConfig struct {
	Socket                string `yaml:"socket" json:"socket"`
	ForwardSocket         string `yaml:"forward_socket" json:"forward_socket"`
	ControlSocket         string `yaml:"control_socket" json:"control_socket"`
	EventDatabase         string `yaml:"event_database" json:"event_database"`
	ArchiveDir            string `yaml:"archive_dir" json:"archive_dir"`
	QueueCapacity         int    `yaml:"queue_capacity" json:"queue_capacity"`
	RequestSamples        bool   `yaml:"request_samples" json:"request_samples"`
	MaxRequestSampleBytes int    `yaml:"max_request_sample_bytes" json:"max_request_sample_bytes"`
	RetentionDays         int    `yaml:"retention_days" json:"retention_days"`
	ArchiveRetentionDays  int    `yaml:"archive_retention_days" json:"archive_retention_days"`
	DiskWatermarkPercent  int    `yaml:"disk_watermark_percent" json:"disk_watermark_percent"`
	MaxDatabaseBytes      int64  `yaml:"max_database_bytes" json:"max_database_bytes"`
	MaxEventRows          int64  `yaml:"max_event_rows" json:"max_event_rows"`
}

// EventRetentionConfig is the runtime attack-log retention setting managed by
// the control plane and applied to logd.
type EventRetentionConfig struct {
	RetentionDays        int `json:"retention_days" yaml:"retention_days"`
	ArchiveRetentionDays int `json:"archive_retention_days" yaml:"archive_retention_days"`
}

// Validate checks the retention bounds shared by config, API, and logd.
func (c EventRetentionConfig) Validate() error {
	if c.RetentionDays < domain.MinLogdRetentionDays ||
		c.RetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"retention_days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	if c.ArchiveRetentionDays < domain.MinLogdRetentionDays ||
		c.ArchiveRetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"archive_retention_days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	return nil
}

const (
	defaultLogdQueueCapacity         = domain.DefaultLogdQueueCapacity
	defaultLogdMaxRequestSampleBytes = domain.DefaultLogdRequestSampleBytes
	defaultLogdRetentionDays         = 30
	defaultLogdArchiveRetentionDays  = 180
	defaultLogdDiskWatermarkPercent  = domain.DefaultLogdDiskWatermarkPercent
	defaultGeoIPDB                   = "/etc/waf/geoip/ip-country.mmdb"

	defaultAdminUsername      = auth.DefaultAdminUsername
	defaultSessionTTLSeconds  = auth.DefaultSessionTTLSeconds
	minSessionTTLSeconds      = 300
	maxSessionTTLSeconds      = 604800
	defaultMaxFailedAttempts  = auth.DefaultMaxFailedAttempts
	minMaxFailedAttempts      = 1
	maxMaxFailedAttempts      = 100
	defaultLockoutSeconds     = auth.DefaultLockoutSeconds
	minLockoutSeconds         = 1
	maxLockoutSeconds         = 86400
	maxAdminUsernameBytes     = 64
	maxBootstrapPasswordBytes = auth.MaxPasswordBytes
)

// Default returns the shared defaults.
func Default() Config {
	return Config{
		Control: ControlConfig{
			Listen:   "127.0.0.1:8443",
			Database: "/var/lib/waf/control.db",
			WAFEval:  "/usr/local/bin/waf-eval",
			Auth: AuthConfig{
				Enabled:           false,
				AdminUsername:     defaultAdminUsername,
				PasswordHash:      "",
				SessionTTLSeconds: defaultSessionTTLSeconds,
				CookieSecure:      true,
				MaxFailedAttempts: defaultMaxFailedAttempts,
				LockoutSeconds:    defaultLockoutSeconds,
			},
			Audit: AuditConfig{
				RetentionDays: domain.DefaultAuditRetentionDays,
				MaxRows:       domain.DefaultAuditMaxRows,
			},
			RuleFeed: RuleFeedConfig{
				Interval: "24h",
			},
		},
		Deployer: DeployerConfig{
			Socket:          "/run/waf/deployer.sock",
			ArtifactsRoot:   "/var/lib/waf/artifacts",
			StatusURL:       "",
			MaxRequestBytes: 64 << 10,
		},
		Logd: LogdConfig{
			Socket:                "/run/waf-events/events.sock",
			EventDatabase:         "/var/lib/waf/events.db",
			ArchiveDir:            "/var/log/waf/events",
			QueueCapacity:         defaultLogdQueueCapacity,
			RequestSamples:        false,
			MaxRequestSampleBytes: defaultLogdMaxRequestSampleBytes,
			RetentionDays:         defaultLogdRetentionDays,
			ArchiveRetentionDays:  defaultLogdArchiveRetentionDays,
			DiskWatermarkPercent:  defaultLogdDiskWatermarkPercent,
			MaxDatabaseBytes:      domain.DefaultLogdMaxDatabaseBytes,
			MaxEventRows:          domain.DefaultLogdMaxEventRows,
		},
		Nginx: NginxConfig{
			GeoIPDB:      defaultGeoIPDB,
			StatusListen: nginxconf.DefaultStatusListen,
		},
		Syslog: DefaultSyslogConfig(),
	}
}

// Load reads a YAML or JSON configuration file. Unknown keys are rejected so
// a typo cannot silently change the process identity or socket path.
func Load(path string) (Config, error) {
	if path == "" {
		return Config{}, errors.New("config path is required")
	}

	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("config %s exceeds %d bytes", path, maxConfigBytes)
	}

	cfg, err := decode(bytes.NewReader(data))
	if err != nil {
		return Config{}, fmt.Errorf("decode config %s: %w", path, err)
	}
	return cfg, nil
}

func decode(r io.Reader) (Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)

	if err := dec.Decode(&cfg); err != nil {
		return Config{}, err
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Config{}, errors.New("multiple YAML documents are not supported")
		}
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks values common to all roles.
func (c Config) Validate() error {
	if err := c.Control.validate(); err != nil {
		return err
	}
	if err := c.Deployer.validate(); err != nil {
		return err
	}
	if err := c.Nginx.Validate(); err != nil {
		return err
	}
	if err := c.Syslog.Validate(); err != nil {
		return err
	}
	return c.Logd.validate()
}

func (c ControlConfig) validate() error {
	if c.Listen == "" {
		return errors.New("control.listen must not be empty")
	}
	loopbackListen, err := validateControlListen(c.Listen)
	if err != nil {
		return err
	}
	if c.Database == "" {
		return errors.New("control.database must not be empty")
	}
	if _, err := trustproxy.ParseCIDRs(c.TrustedProxies); err != nil {
		return fmt.Errorf("control.trusted_proxies: %w", err)
	}
	if err := validateRequiredAbsoluteCleanPath("control.waf_eval", c.WAFEval); err != nil {
		return err
	}
	if err := c.Auth.Validate(); err != nil {
		return err
	}
	if err := c.Audit.Validate(); err != nil {
		return err
	}
	if err := c.Certificates.Validate(); err != nil {
		return err
	}
	if !loopbackListen {
		if !c.Auth.Enabled {
			return errors.New(
				"control.listen may bind a non-loopback address only when control.auth.enabled is true",
			)
		}
		// AllowInsecure is an explicit, off-by-default escape hatch for plain
		// HTTP access on a trusted network. It waives only the transport
		// requirements; authentication above is still mandatory.
		if !c.AllowInsecure {
			if !c.Auth.CookieSecure {
				return errors.New(
					"control.listen may bind a non-loopback address only when control.auth.cookie_secure is true",
				)
			}
			if len(c.TrustedProxies) == 0 {
				return errors.New(
					"control.listen may bind a non-loopback address only behind an HTTPS reverse proxy listed in control.trusted_proxies",
				)
			}
		}
	}
	return c.RuleFeed.Validate()
}

// RequiresSecureTransport reports whether the control plane must reject
// plaintext requests from non-loopback peers. It is the single source of truth
// for both config validation and runtime request handling: loopback listeners
// and an explicit AllowInsecure opt-in disable the requirement.
func (c ControlConfig) RequiresSecureTransport() bool {
	return !c.AllowInsecure && !ControlListenIsLoopback(c.Listen)
}

// validateControlListen validates host:port syntax and reports whether the
// listen address is loopback-only. Wildcard and non-loopback hosts return
// false so callers can enforce the explicit external-exposure contract.
func validateControlListen(listen string) (bool, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false, errors.New("control.listen must use host:port syntax")
	}
	if strings.ContainsAny(listen, " \t\r\n\"'\\;{}$#") {
		return false, errors.New("control.listen contains unsupported characters")
	}
	for _, character := range port {
		if character < '0' || character > '9' {
			return false, errors.New("control.listen port must be numeric")
		}
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return false, errors.New("control.listen port must be between 1 and 65535")
	}
	host = strings.TrimSpace(host)
	if host == "localhost" {
		return true, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback(), nil
	}
	// Any other hostname or wildcard form is treated as externally reachable
	// unless it explicitly names a loopback address above.
	if host == "" {
		return false, nil
	}
	for _, r := range host {
		if !(r == '.' || r == '-' || r == ':' ||
			(r >= '0' && r <= '9') ||
			(r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z')) {
			return false, errors.New("control.listen host contains invalid characters")
		}
	}
	return false, nil
}

// ControlListenIsLoopback reports whether a control.listen value is a valid
// loopback-only host:port address. Invalid values return false.
func ControlListenIsLoopback(listen string) bool {
	loopback, err := validateControlListen(listen)
	return err == nil && loopback
}

func (c DeployerConfig) validate() error {
	if err := validateRequiredAbsoluteCleanPath("deployer.socket", c.Socket); err != nil {
		return err
	}
	if err := validateRequiredAbsoluteCleanPath("deployer.artifacts_root", c.ArtifactsRoot); err != nil {
		return err
	}
	if err := validateOptionalInstallRootPath(c.InstallRoot); err != nil {
		return err
	}
	if c.MaxRequestBytes <= 0 {
		return errors.New("deployer.max_request_bytes must be positive")
	}
	if c.StatusURL != "" {
		if err := deployer.ValidateStatusURL(c.StatusURL); err != nil {
			return fmt.Errorf("deployer.status_url: %w", err)
		}
	}
	if err := validateOptionalNginxModulePath(c.NginxModule); err != nil {
		return err
	}
	if err := validateOptionalAbsoluteCleanPath(
		"deployer.nginx_temp_root",
		c.NginxTempRoot,
	); err != nil {
		return err
	}
	if err := validateOptionalAbsoluteCleanPath(
		"deployer.auth_secret_file",
		c.AuthSecretFile,
	); err != nil {
		return err
	}
	if c.NginxStatusURL != "" {
		if err := deployer.ValidateStatusURL(c.NginxStatusURL); err != nil {
			return fmt.Errorf("deployer.nginx_status_url: %w", err)
		}
	}
	return nil
}

func (c LogdConfig) validate() error {
	if c.Socket == "" {
		return errors.New("logd.socket must not be empty")
	}
	if err := validateOptionalUnixSocketPath("logd.socket", c.Socket); err != nil {
		return err
	}
	if c.ForwardSocket != "" {
		if err := validateOptionalUnixSocketPath("logd.forward_socket", c.ForwardSocket); err != nil {
			return err
		}
	}
	if c.ControlSocket != "" {
		if err := validateOptionalUnixSocketPath("logd.control_socket", c.ControlSocket); err != nil {
			return err
		}
	}
	if c.EventDatabase == "" {
		return errors.New("logd.event_database must not be empty")
	}
	if c.ArchiveDir == "" {
		return errors.New("logd.archive_dir must not be empty")
	}
	if c.QueueCapacity < domain.MinLogdQueueCapacity ||
		c.QueueCapacity > domain.MaxLogdQueueCapacity {
		return fmt.Errorf(
			"logd.queue_capacity must be between %d and %d",
			domain.MinLogdQueueCapacity,
			domain.MaxLogdQueueCapacity,
		)
	}
	if c.MaxRequestSampleBytes < domain.MinLogdRequestSampleBytes ||
		c.MaxRequestSampleBytes > domain.MaxLogdRequestSampleBytes {
		return fmt.Errorf(
			"logd.max_request_sample_bytes must be between %d and %d",
			domain.MinLogdRequestSampleBytes,
			domain.MaxLogdRequestSampleBytes,
		)
	}
	if c.RetentionDays < domain.MinLogdRetentionDays ||
		c.RetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"logd.retention_days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	if c.ArchiveRetentionDays < domain.MinLogdRetentionDays ||
		c.ArchiveRetentionDays > domain.MaxLogdRetentionDays {
		return fmt.Errorf(
			"logd.archive_retention_days must be between %d and %d",
			domain.MinLogdRetentionDays,
			domain.MaxLogdRetentionDays,
		)
	}
	if c.DiskWatermarkPercent < domain.MinLogdDiskWatermarkPercent ||
		c.DiskWatermarkPercent > domain.MaxLogdDiskWatermarkPercent {
		return fmt.Errorf(
			"logd.disk_watermark_percent must be between %d and %d",
			domain.MinLogdDiskWatermarkPercent,
			domain.MaxLogdDiskWatermarkPercent,
		)
	}
	if c.MaxDatabaseBytes < domain.MinLogdMaxDatabaseBytes ||
		c.MaxDatabaseBytes > domain.MaxLogdMaxDatabaseBytes {
		return fmt.Errorf(
			"logd.max_database_bytes must be between %d and %d",
			domain.MinLogdMaxDatabaseBytes,
			domain.MaxLogdMaxDatabaseBytes,
		)
	}
	if c.MaxEventRows < domain.MinLogdMaxEventRows ||
		c.MaxEventRows > domain.MaxLogdMaxEventRows {
		return fmt.Errorf(
			"logd.max_event_rows must be between %d and %d",
			domain.MinLogdMaxEventRows,
			domain.MaxLogdMaxEventRows,
		)
	}
	return nil
}

func validateOptionalUnixSocketPath(field, value string) error {
	if err := validateOptionalAbsoluteCleanPath(field, value); err != nil {
		return err
	}
	if len(value) > 107 {
		return fmt.Errorf("%s must not exceed 107 bytes", field)
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return fmt.Errorf("%s contains whitespace, control, or non-ASCII bytes", field)
		}
	}
	if strings.ContainsAny(value, "\"'\\;{}#$") {
		return fmt.Errorf("%s contains unsupported characters", field)
	}
	return nil
}

// Validate checks the audit retention and capacity bounds.
func (a AuditConfig) Validate() error {
	if a.RetentionDays < domain.MinAuditRetentionDays ||
		a.RetentionDays > domain.MaxAuditRetentionDays {
		return fmt.Errorf(
			"control.audit.retention_days must be between %d and %d",
			domain.MinAuditRetentionDays,
			domain.MaxAuditRetentionDays,
		)
	}
	if a.MaxRows < domain.MinAuditMaxRows ||
		a.MaxRows > domain.MaxAuditMaxRows {
		return fmt.Errorf(
			"control.audit.max_rows must be between %d and %d",
			domain.MinAuditMaxRows,
			domain.MaxAuditMaxRows,
		)
	}
	return nil
}

// Validate checks the optional certificate settings. File existence,
// symlink, permission, and key-encoding checks are performed when the master
// key is loaded by the control process so the shared config remains usable by
// roles that never handle certificates.
func (c CertificateConfig) Validate() error {
	if err := validateOptionalAbsoluteCleanPath(
		"control.certificates.master_key_file",
		c.MasterKeyFile,
	); err != nil {
		return err
	}
	if err := validateOptionalAbsoluteCleanPath(
		"control.certificates.materialize_dir",
		c.MaterializeDir,
	); err != nil {
		return err
	}
	return nil
}

// Validate checks the static rule feed configuration. URL scheme, public key
// encoding, and environment overrides are validated by wafd control startup so
// shared configs remain usable by roles that never contact the feed. Interval
// accepts a Go duration between 1s and 168h or off/disabled/false/0.
func (c RuleFeedConfig) Validate() error {
	if c.KeyID != "" {
		if len(c.KeyID) > 128 {
			return errors.New("control.rule_feed.key_id must not exceed 128 bytes")
		}
		if !utf8.ValidString(c.KeyID) || strings.TrimSpace(c.KeyID) != c.KeyID {
			return errors.New("control.rule_feed.key_id must be valid UTF-8 without surrounding whitespace")
		}
		for _, r := range c.KeyID {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return errors.New("control.rule_feed.key_id must not contain whitespace or control characters")
			}
		}
	}
	if len(c.URL) > 4096 {
		return errors.New("control.rule_feed.url must not exceed 4096 bytes")
	}
	if c.Interval != "" {
		value := strings.ToLower(strings.TrimSpace(c.Interval))
		switch value {
		case "off", "disabled", "false", "0", "0s":
			return nil
		}
		duration, err := time.ParseDuration(strings.TrimSpace(c.Interval))
		if err != nil || duration < time.Second || duration > 7*24*time.Hour {
			return errors.New("control.rule_feed.interval must be between 1s and 168h (for example 24h) or off")
		}
	}
	return nil
}

func validateRequiredAbsoluteCleanPath(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	return validateOptionalAbsoluteCleanPath(field, value)
}

func validateOptionalAbsoluteCleanPath(field, value string) error {
	if value == "" {
		return nil
	}
	if !filepath.IsAbs(value) {
		return fmt.Errorf("%s must be an absolute path", field)
	}
	if filepath.Clean(value) != value || value == string(filepath.Separator) {
		return fmt.Errorf("%s must be a clean non-root path", field)
	}
	return nil
}

func validateOptionalNginxModulePath(value string) error {
	return validateOptionalRootPath(
		"deployer.nginx_module",
		value,
		maxNginxModulePathBytes,
	)
}

func validateOptionalInstallRootPath(value string) error {
	return validateOptionalRootPath(
		"deployer.install_root",
		value,
		maxInstallRootPathBytes,
	)
}

func validateOptionalRootPath(field, value string, maxBytes int) error {
	if value == "" {
		return nil
	}
	if err := validateOptionalAbsoluteCleanPath(field, value); err != nil {
		return err
	}
	if len(value) > maxBytes {
		return fmt.Errorf(
			"%s must not exceed %d bytes",
			field,
			maxBytes,
		)
	}
	for i := 0; i < len(value); i++ {
		character := value[i]
		if character < 0x21 || character > 0x7e {
			return fmt.Errorf(
				"%s contains whitespace, control, or non-ASCII bytes",
				field,
			)
		}
	}
	if strings.ContainsAny(value, "\"'\\;{}#$") {
		return fmt.Errorf("%s contains unsupported characters", field)
	}
	return nil
}

// Validate checks the single-admin authentication settings. When enabled it
// requires either a valid Argon2id PHC password_hash or a non-empty
// WAFD_ADMIN_PASSWORD bootstrap value.
func (a AuthConfig) Validate() error {
	if err := validateAdminUsername(a.AdminUsername); err != nil {
		return err
	}
	if err := validateOptionalAbsoluteCleanPath(
		"control.auth.initial_password_file",
		a.InitialPasswordFile,
	); err != nil {
		return err
	}
	if a.SessionTTLSeconds < minSessionTTLSeconds || a.SessionTTLSeconds > maxSessionTTLSeconds {
		return fmt.Errorf(
			"control.auth.session_ttl_seconds must be between %d and %d",
			minSessionTTLSeconds,
			maxSessionTTLSeconds,
		)
	}
	if a.MaxFailedAttempts < minMaxFailedAttempts || a.MaxFailedAttempts > maxMaxFailedAttempts {
		return fmt.Errorf(
			"control.auth.max_failed_attempts must be between %d and %d",
			minMaxFailedAttempts,
			maxMaxFailedAttempts,
		)
	}
	if a.LockoutSeconds < minLockoutSeconds || a.LockoutSeconds > maxLockoutSeconds {
		return fmt.Errorf(
			"control.auth.lockout_seconds must be between %d and %d",
			minLockoutSeconds,
			maxLockoutSeconds,
		)
	}
	if a.PasswordHash != "" {
		if err := auth.ValidatePasswordHash(a.PasswordHash); err != nil {
			return errors.New("control.auth.password_hash must be a valid Argon2id PHC string")
		}
	}
	if a.Enabled && a.PasswordHash == "" {
		password, ok := os.LookupEnv(AdminPasswordEnv)
		if !ok || password == "" {
			return fmt.Errorf(
				"control.auth.password_hash is required when auth is enabled, or set %s to bootstrap the admin password at startup",
				AdminPasswordEnv,
			)
		}
		if len(password) > maxBootstrapPasswordBytes {
			return fmt.Errorf("%s must not exceed %d bytes", AdminPasswordEnv, maxBootstrapPasswordBytes)
		}
	}
	return nil
}

func validateAdminUsername(name string) error {
	if name == "" || len(name) > maxAdminUsernameBytes {
		return fmt.Errorf(
			"control.auth.admin_username must be 1-%d bytes",
			maxAdminUsernameBytes,
		)
	}
	if !utf8.ValidString(name) {
		return errors.New("control.auth.admin_username must be valid UTF-8")
	}
	if strings.TrimSpace(name) != name {
		return errors.New("control.auth.admin_username must not have leading or trailing whitespace")
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("control.auth.admin_username must not contain whitespace or control characters")
		}
	}
	return nil
}
