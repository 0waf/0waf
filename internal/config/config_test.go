package config

import (
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/domain"
)

func TestSharedLogdLimits(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Logd.QueueCapacity = domain.MaxLogdQueueCapacity
	cfg.Logd.MaxRequestSampleBytes = domain.MaxLogdRequestSampleBytes
	cfg.Logd.DiskWatermarkPercent = domain.MaxLogdDiskWatermarkPercent
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected shared upper bounds: %v", err)
	}
	cfg.Logd.QueueCapacity = domain.MaxLogdQueueCapacity + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted queue capacity above shared bound")
	}
}

func TestDecodeYAMLAndDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Control.Listen != "127.0.0.1:18443" || cfg.Control.Database != "/tmp/control.db" {
		t.Fatalf("unexpected control config: %+v", cfg.Control)
	}
	if cfg.Deployer.ArtifactsRoot != "/var/lib/waf/artifacts" {
		t.Fatalf("artifacts root default = %q", cfg.Deployer.ArtifactsRoot)
	}
	if cfg.Deployer.MaxRequestBytes != 64<<10 {
		t.Fatalf("max request default = %d", cfg.Deployer.MaxRequestBytes)
	}
	if cfg.Deployer.StatusURL != "" {
		t.Fatalf("status_url default = %q, want empty", cfg.Deployer.StatusURL)
	}
	if cfg.Logd.EventDatabase != "/var/lib/waf/events.db" {
		t.Fatalf("event database default = %q", cfg.Logd.EventDatabase)
	}
	if cfg.Logd.ArchiveDir != "/var/log/waf/events" {
		t.Fatalf("archive dir default = %q", cfg.Logd.ArchiveDir)
	}
	if cfg.Logd.QueueCapacity != 4096 {
		t.Fatalf("queue capacity default = %d", cfg.Logd.QueueCapacity)
	}
	if cfg.Logd.RequestSamples {
		t.Fatal("request samples must default off")
	}
	if cfg.Logd.MaxRequestSampleBytes != 8<<10 {
		t.Fatalf("max request sample default = %d", cfg.Logd.MaxRequestSampleBytes)
	}
	if cfg.Logd.RetentionDays != 30 || cfg.Logd.ArchiveRetentionDays != 180 {
		t.Fatalf("retention defaults = %d/%d",
			cfg.Logd.RetentionDays, cfg.Logd.ArchiveRetentionDays)
	}
	if cfg.Logd.DiskWatermarkPercent != 90 {
		t.Fatalf("disk watermark default = %d", cfg.Logd.DiskWatermarkPercent)
	}
}

func TestDecodeJSON(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`{
		"control": {"listen": "127.0.0.1:19443", "database": "/tmp/control-json.db"},
		"deployer": {"socket": "/tmp/deployer-json.sock", "artifacts_root": "/tmp/artifacts"},
		"logd": {"socket": "/tmp/events-json.sock"}
	}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Control.Listen != "127.0.0.1:19443" || cfg.Deployer.ArtifactsRoot != "/tmp/artifacts" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestDecodeRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	_, err := decode(strings.NewReader("control:\n  listen: 127.0.0.1:8443\n  typo: true\n"))
	if err == nil || !strings.Contains(err.Error(), "field typo not found") {
		t.Fatalf("decode error = %v, want unknown field error", err)
	}
}

func TestDecodeLogdOptions(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
logd:
  socket: /tmp/events.sock
  event_database: /tmp/events.db
  archive_dir: /tmp/archive
  queue_capacity: 8
  request_samples: true
  max_request_sample_bytes: 1024
  retention_days: 7
  archive_retention_days: 14
  disk_watermark_percent: 80
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	logd := cfg.Logd
	if logd.EventDatabase != "/tmp/events.db" ||
		logd.ArchiveDir != "/tmp/archive" ||
		logd.QueueCapacity != 8 ||
		!logd.RequestSamples ||
		logd.MaxRequestSampleBytes != 1024 ||
		logd.RetentionDays != 7 ||
		logd.ArchiveRetentionDays != 14 ||
		logd.DiskWatermarkPercent != 80 {
		t.Fatalf("unexpected logd config: %+v", logd)
	}
}

func TestDecodeDeployerStatusURL(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  status_url: http://127.0.0.1:18080/__waf/status
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Deployer.StatusURL != "http://127.0.0.1:18080/__waf/status" {
		t.Fatalf("deployer.status_url = %q", cfg.Deployer.StatusURL)
	}

	jsonCfg, err := decode(strings.NewReader(`{
		"control": {"listen": "127.0.0.1:18443", "database": "/tmp/control.db"},
		"deployer": {
			"socket": "/tmp/deployer.sock",
			"status_url": "https://localhost:8443/__waf/status"
		},
		"logd": {"socket": "/tmp/events.sock"}
	}`))
	if err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if jsonCfg.Deployer.StatusURL != "https://localhost:8443/__waf/status" {
		t.Fatalf("JSON deployer.status_url = %q", jsonCfg.Deployer.StatusURL)
	}
}

func TestValidateDeployerStatusURL(t *testing.T) {
	t.Parallel()

	valid := []string{
		"http://127.0.0.1/__waf/status",
		"http://127.0.0.1:8080/__waf/status",
		"http://127.0.0.2:18080/__waf/status",
		"http://localhost:8080/__waf/status",
		"https://localhost/__waf/status",
		"http://[::1]:8080/__waf/status",
	}
	for _, value := range valid {
		value := value
		t.Run("valid "+value, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			cfg.Deployer.StatusURL = value
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate rejected %q: %v", value, err)
			}
		})
	}

	invalid := []string{
		"/__waf/status",
		"127.0.0.1/__waf/status",
		"http:127.0.0.1/__waf/status",
		"ftp://127.0.0.1/__waf/status",
		"unix:///run/waf/status.sock",
		"http://example.com/__waf/status",
		"http://10.0.0.1/__waf/status",
		"http://0.0.0.0/__waf/status",
		"http://127.0.0.1:0/__waf/status",
		"http://127.0.0.1:70000/__waf/status",
		"http://:8080/__waf/status",
		"http://127.0.0.1@example.com/__waf/status",
		"http://[::1/__waf/status",
	}
	for _, value := range invalid {
		value := value
		t.Run("invalid "+value, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			cfg.Deployer.StatusURL = value
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate accepted invalid status_url %q", value)
			}
			if !strings.Contains(err.Error(), "deployer.status_url") {
				t.Fatalf("error = %v, want deployer.status_url prefix", err)
			}
		})
	}

	_, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  status_url: http://example.com/__waf/status
logd:
  socket: /tmp/events.sock
`))
	if err == nil || !strings.Contains(err.Error(), "deployer.status_url") {
		t.Fatalf("decode error = %v, want status_url validation error", err)
	}
}

func TestDecodeLogdJSONOptions(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`{
		"control": {"listen": "127.0.0.1:19443", "database": "/tmp/control-json.db"},
		"logd": {
			"socket": "/tmp/events-json.sock",
			"event_database": "/tmp/events-json.db",
			"archive_dir": "/tmp/archive-json",
			"queue_capacity": 12,
			"request_samples": true,
			"max_request_sample_bytes": 2048,
			"retention_days": 3,
			"archive_retention_days": 9,
			"disk_watermark_percent": 85
		}
	}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Logd.QueueCapacity != 12 || !cfg.Logd.RequestSamples ||
		cfg.Logd.EventDatabase != "/tmp/events-json.db" {
		t.Fatalf("unexpected logd config: %+v", cfg.Logd)
	}
}

func TestValidateRejectsInvalidLogdSettings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "empty event database",
			mutate: func(cfg *Config) {
				cfg.Logd.EventDatabase = ""
			},
		},
		{
			name: "empty archive dir",
			mutate: func(cfg *Config) {
				cfg.Logd.ArchiveDir = ""
			},
		},
		{
			name: "zero queue capacity",
			mutate: func(cfg *Config) {
				cfg.Logd.QueueCapacity = 0
			},
		},
		{
			name: "oversized sample limit",
			mutate: func(cfg *Config) {
				cfg.Logd.MaxRequestSampleBytes = 8<<10 + 1
			},
		},
		{
			name: "negative retention",
			mutate: func(cfg *Config) {
				cfg.Logd.RetentionDays = -1
			},
		},
		{
			name: "negative archive retention",
			mutate: func(cfg *Config) {
				cfg.Logd.ArchiveRetentionDays = -1
			},
		},
		{
			name: "oversized retention",
			mutate: func(cfg *Config) {
				cfg.Logd.RetentionDays = domain.MaxLogdRetentionDays + 1
			},
		},
		{
			name: "oversized archive retention",
			mutate: func(cfg *Config) {
				cfg.Logd.ArchiveRetentionDays = domain.MaxLogdRetentionDays + 1
			},
		},
		{
			name: "watermark too low",
			mutate: func(cfg *Config) {
				cfg.Logd.DiskWatermarkPercent = 0
			},
		},
		{
			name: "watermark too high",
			mutate: func(cfg *Config) {
				cfg.Logd.DiskWatermarkPercent = 101
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted invalid config")
			}
		})
	}
}

func TestValidateRequiresAbsoluteCleanDeployerPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "relative socket",
			mutate: func(cfg *Config) {
				cfg.Deployer.Socket = "run/deployer.sock"
			},
		},
		{
			name: "unclean socket",
			mutate: func(cfg *Config) {
				cfg.Deployer.Socket = "/run/waf/../waf/deployer.sock"
			},
		},
		{
			name: "root socket",
			mutate: func(cfg *Config) {
				cfg.Deployer.Socket = "/"
			},
		},
		{
			name: "relative artifacts root",
			mutate: func(cfg *Config) {
				cfg.Deployer.ArtifactsRoot = "artifacts"
			},
		},
		{
			name: "unclean artifacts root",
			mutate: func(cfg *Config) {
				cfg.Deployer.ArtifactsRoot = "/var/lib/waf/../waf/artifacts"
			},
		},
		{
			name: "root artifacts root",
			mutate: func(cfg *Config) {
				cfg.Deployer.ArtifactsRoot = "/"
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := Default()
			test.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted invalid deployer path")
			}
		})
	}
}

func fastPasswordHash(t *testing.T, password string) string {
	t.Helper()
	hash, err := auth.HashPassword(password, auth.Params{
		Memory:     1024,
		Time:       1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	})
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	return hash
}

func TestAuthConfigDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	authCfg := cfg.Control.Auth
	if authCfg.Enabled {
		t.Fatal("auth must be disabled by default")
	}
	if authCfg.AdminUsername != "admin" {
		t.Fatalf("admin_username default = %q", authCfg.AdminUsername)
	}
	if authCfg.PasswordHash != "" {
		t.Fatalf("password_hash default = %q", authCfg.PasswordHash)
	}
	if authCfg.SessionTTLSeconds != 43200 {
		t.Fatalf("session_ttl_seconds default = %d", authCfg.SessionTTLSeconds)
	}
	if !authCfg.CookieSecure {
		t.Fatal("cookie_secure must default to true")
	}
	if authCfg.MaxFailedAttempts != 5 {
		t.Fatalf("max_failed_attempts default = %d", authCfg.MaxFailedAttempts)
	}
	if authCfg.LockoutSeconds != 300 {
		t.Fatalf("lockout_seconds default = %d", authCfg.LockoutSeconds)
	}
}

func TestSecureControlExposureDefaults(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	cfg := Default()
	if cfg.Control.Listen != "127.0.0.1:8443" {
		t.Fatalf("control.listen default = %q, want loopback", cfg.Control.Listen)
	}
	if !cfg.Control.Auth.CookieSecure {
		t.Fatal("control.auth.cookie_secure must default to true")
	}
	if cfg.Control.Audit.RetentionDays != domain.DefaultAuditRetentionDays ||
		cfg.Control.Audit.MaxRows != domain.DefaultAuditMaxRows {
		t.Fatalf("default audit limits = %+v", cfg.Control.Audit)
	}
	if cfg.Logd.MaxDatabaseBytes != domain.DefaultLogdMaxDatabaseBytes ||
		cfg.Logd.MaxEventRows != domain.DefaultLogdMaxEventRows {
		t.Fatalf("default logd quotas = %d/%d", cfg.Logd.MaxDatabaseBytes, cfg.Logd.MaxEventRows)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config is invalid: %v", err)
	}

	// Plain HTTP on loopback remains useful for local testing.
	cfg.Control.Auth.Enabled = false
	cfg.Control.Auth.CookieSecure = false
	cfg.Control.Listen = "127.0.0.1:18443"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback plaintext local config rejected: %v", err)
	}

	// A remotely reachable listener requires auth, Secure cookies, and an
	// explicit trusted reverse proxy list.
	cfg = Default()
	cfg.Control.Listen = "0.0.0.0:8443"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.enabled") {
		t.Fatalf("non-loopback listen without auth error = %v", err)
	}

	cfg.Control.Auth.Enabled = true
	cfg.Control.Auth.PasswordHash = fastPasswordHash(t, "exposed-admin-password")
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
		t.Fatalf("non-loopback listen without trusted proxy error = %v", err)
	}

	cfg.Control.TrustedProxies = []string{"10.0.0.0/8"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid externally exposed config rejected: %v", err)
	}

	cfg.Control.Auth.CookieSecure = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cookie_secure") {
		t.Fatalf("non-loopback cookie_secure=false error = %v", err)
	}

	cfg.Control.TrustedProxies = []string{"10.0.0.1/8"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "control.trusted_proxies") {
		t.Fatalf("non-canonical trusted proxy CIDR error = %v", err)
	}
}

func TestControlAllowInsecureRemote(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	// The escape hatch is off by default and the secure baseline is unchanged.
	cfg := Default()
	if cfg.Control.AllowInsecure {
		t.Fatal("control.allow_insecure must default to false")
	}
	cfg.Control.Listen = "0.0.0.0:8443"
	cfg.Control.Auth.Enabled = true
	cfg.Control.Auth.PasswordHash = fastPasswordHash(t, "exposed-admin-password")
	cfg.Control.Auth.CookieSecure = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "cookie_secure") {
		t.Fatalf("allow_insecure=false must still reject non-loopback plaintext: %v", err)
	}

	// Opting in waives cookie_secure and trusted_proxies for non-loopback listen.
	cfg.Control.AllowInsecure = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("allow_insecure=true should accept non-loopback plaintext: %v", err)
	}

	// Authentication is never waived by the transport escape hatch.
	cfg.Control.Auth.Enabled = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.enabled") {
		t.Fatalf("allow_insecure must not waive authentication: %v", err)
	}
}

func TestValidateRejectsInvalidAuditAndLogdQuotas(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "audit retention too small",
			mutate: func(cfg *Config) {
				cfg.Control.Audit.RetentionDays = 0
			},
		},
		{
			name: "audit retention too large",
			mutate: func(cfg *Config) {
				cfg.Control.Audit.RetentionDays = domain.MaxAuditRetentionDays + 1
			},
		},
		{
			name: "audit max rows too small",
			mutate: func(cfg *Config) {
				cfg.Control.Audit.MaxRows = 0
			},
		},
		{
			name: "audit max rows too large",
			mutate: func(cfg *Config) {
				cfg.Control.Audit.MaxRows = domain.MaxAuditMaxRows + 1
			},
		},
		{
			name: "logd max database bytes below minimum",
			mutate: func(cfg *Config) {
				cfg.Logd.MaxDatabaseBytes = domain.MinLogdMaxDatabaseBytes - 1
			},
		},
		{
			name: "logd max database bytes above maximum",
			mutate: func(cfg *Config) {
				cfg.Logd.MaxDatabaseBytes = domain.MaxLogdMaxDatabaseBytes + 1
			},
		},
		{
			name: "logd max event rows below minimum",
			mutate: func(cfg *Config) {
				cfg.Logd.MaxEventRows = domain.MinLogdMaxEventRows - 1
			},
		},
		{
			name: "logd max event rows above maximum",
			mutate: func(cfg *Config) {
				cfg.Logd.MaxEventRows = domain.MaxLogdMaxEventRows + 1
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			test.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate accepted invalid quotas: %+v", cfg)
			}
		})
	}
}

func TestDecodeAuthYAMLAndJSON(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	hash := fastPasswordHash(t, "test-password")
	yamlCfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
  auth:
    enabled: true
    admin_username: ops-admin
    password_hash: "` + hash + `"
    session_ttl_seconds: 600
    cookie_secure: false
    max_failed_attempts: 3
    lockout_seconds: 60
`))
	if err != nil {
		t.Fatalf("decode yaml: %v", err)
	}
	authCfg := yamlCfg.Control.Auth
	if !authCfg.Enabled || authCfg.AdminUsername != "ops-admin" ||
		authCfg.PasswordHash != hash || authCfg.SessionTTLSeconds != 600 ||
		authCfg.CookieSecure || authCfg.MaxFailedAttempts != 3 ||
		authCfg.LockoutSeconds != 60 {
		t.Fatalf("unexpected yaml auth config: %+v", authCfg)
	}

	jsonCfg, err := decode(strings.NewReader(`{
		"control": {
			"listen": "127.0.0.1:19443",
			"database": "/tmp/control-json.db",
			"auth": {
				"enabled": true,
				"admin_username": "root-admin",
				"password_hash": "` + hash + `",
				"session_ttl_seconds": 7200,
				"cookie_secure": true,
				"max_failed_attempts": 8,
				"lockout_seconds": 900
			}
		}
	}`))
	if err != nil {
		t.Fatalf("decode json: %v", err)
	}
	jsonAuth := jsonCfg.Control.Auth
	if !jsonAuth.Enabled || jsonAuth.AdminUsername != "root-admin" ||
		jsonAuth.PasswordHash != hash || jsonAuth.SessionTTLSeconds != 7200 ||
		!jsonAuth.CookieSecure || jsonAuth.MaxFailedAttempts != 8 ||
		jsonAuth.LockoutSeconds != 900 {
		t.Fatalf("unexpected json auth config: %+v", jsonAuth)
	}
}

func TestAuthCookieSecureDefaultTrueWhenEnabled(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	hash := fastPasswordHash(t, "test-password")
	cfg, err := decode(strings.NewReader(`
control:
  auth:
    enabled: true
    password_hash: "` + hash + `"
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !cfg.Control.Auth.CookieSecure {
		t.Fatal("cookie_secure must default to true when auth is enabled")
	}

	cfg, err = decode(strings.NewReader(`
control:
  auth:
    enabled: true
    password_hash: "` + hash + `"
    cookie_secure: false
`))
	if err != nil {
		t.Fatalf("decode cookie_secure=false: %v", err)
	}
	if cfg.Control.Auth.CookieSecure {
		t.Fatal("explicit cookie_secure=false was not honored")
	}
}

func TestDecodeRejectsUnknownAuthField(t *testing.T) {
	t.Parallel()

	_, err := decode(strings.NewReader(`
control:
  auth:
    enabled: false
    typo_field: true
`))
	if err == nil || !strings.Contains(err.Error(), "field typo_field not found") {
		t.Fatalf("decode error = %v, want unknown auth field error", err)
	}
}

func TestValidateAuthEnabledRequiresHashOrEnv(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	cfg := Default()
	cfg.Control.Auth.Enabled = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted auth enabled without password hash or env bootstrap")
	}

	t.Setenv(AdminPasswordEnv, "bootstrap-secret")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected WAFD_ADMIN_PASSWORD bootstrap: %v", err)
	}

	t.Setenv(AdminPasswordEnv, "")
	cfg.Control.Auth.PasswordHash = fastPasswordHash(t, "configured-secret")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected valid Argon2id password_hash: %v", err)
	}
}

func TestValidateRejectsInvalidAuthSettings(t *testing.T) {
	t.Setenv(AdminPasswordEnv, "")

	hash := fastPasswordHash(t, "test-password")
	tests := []struct {
		name   string
		mutate func(*AuthConfig)
	}{
		{
			name: "empty admin username",
			mutate: func(cfg *AuthConfig) {
				cfg.AdminUsername = ""
			},
		},
		{
			name: "whitespace admin username",
			mutate: func(cfg *AuthConfig) {
				cfg.AdminUsername = " admin "
			},
		},
		{
			name: "long admin username",
			mutate: func(cfg *AuthConfig) {
				cfg.AdminUsername = strings.Repeat("a", 65)
			},
		},
		{
			name: "session ttl below minimum",
			mutate: func(cfg *AuthConfig) {
				cfg.SessionTTLSeconds = 299
			},
		},
		{
			name: "session ttl above maximum",
			mutate: func(cfg *AuthConfig) {
				cfg.SessionTTLSeconds = 604801
			},
		},
		{
			name: "zero max failed attempts",
			mutate: func(cfg *AuthConfig) {
				cfg.MaxFailedAttempts = 0
			},
		},
		{
			name: "too many failed attempts bound",
			mutate: func(cfg *AuthConfig) {
				cfg.MaxFailedAttempts = 101
			},
		},
		{
			name: "zero lockout",
			mutate: func(cfg *AuthConfig) {
				cfg.LockoutSeconds = 0
			},
		},
		{
			name: "too long lockout",
			mutate: func(cfg *AuthConfig) {
				cfg.LockoutSeconds = 86401
			},
		},
		{
			name: "malformed hash while disabled",
			mutate: func(cfg *AuthConfig) {
				cfg.Enabled = false
				cfg.PasswordHash = "not-a-phc-string"
			},
		},
		{
			name: "wrong hash algorithm while enabled",
			mutate: func(cfg *AuthConfig) {
				cfg.Enabled = true
				cfg.PasswordHash = strings.Replace(hash, "$argon2id$", "$argon2i$", 1)
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			cfg.Control.Auth.PasswordHash = hash
			test.mutate(&cfg.Control.Auth)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted invalid auth settings")
			}
		})
	}
}

func TestSecurityPathFieldsRequireAbsoluteCleanPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "initial password file relative",
			mutate: func(cfg *Config) {
				cfg.Control.Auth.InitialPasswordFile = "initial-admin-password"
			},
		},
		{
			name: "nginx temp root relative",
			mutate: func(cfg *Config) {
				cfg.Deployer.NginxTempRoot = "run/waf-nginx"
			},
		},
		{
			name: "deployer auth secret file unclean",
			mutate: func(cfg *Config) {
				cfg.Deployer.AuthSecretFile = "/run/../run/waf/deployer.secret"
			},
		},
		{
			name: "ban master pid file root",
			mutate: func(cfg *Config) {
				cfg.Nginx.BanMasterPIDFile = "/"
			},
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			test.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted unsafe security path")
			}
		})
	}
}

func TestDefaultEventSocketIsIsolated(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.Logd.Socket != "/run/waf-events/events.sock" {
		t.Fatalf("logd.socket default = %q, want /run/waf-events/events.sock", cfg.Logd.Socket)
	}
	if cfg.Deployer.Socket != "/run/waf/deployer.sock" {
		t.Fatalf("deployer.socket default = %q, want /run/waf/deployer.sock", cfg.Deployer.Socket)
	}
}
