package ops_test

import (
	"path/filepath"
	"testing"

	"github.com/0waf/0waf/internal/config"
)

func TestDeployConfigExampleLoadsWithStrictSchema(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "deploy", "waf.yaml.example")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", path, err)
	}
	if cfg.Control.Listen != "127.0.0.1:8443" {
		t.Fatalf("control.listen = %q", cfg.Control.Listen)
	}
	if cfg.Control.Database != "/var/lib/waf/control.db" {
		t.Fatalf("control.database = %q", cfg.Control.Database)
	}
	if cfg.Control.WAFEval != "/usr/local/bin/waf-eval" {
		t.Fatalf("control.waf_eval = %q", cfg.Control.WAFEval)
	}
	if cfg.Control.Certificates.MasterKeyFile != "" {
		t.Fatalf("control.certificates.master_key_file = %q, want empty", cfg.Control.Certificates.MasterKeyFile)
	}
	if cfg.Control.Certificates.MaterializeDir != "" {
		t.Fatalf("control.certificates.materialize_dir = %q, want empty", cfg.Control.Certificates.MaterializeDir)
	}
	if len(cfg.Control.TrustedProxies) != 0 {
		t.Fatalf("control.trusted_proxies = %v, want empty default", cfg.Control.TrustedProxies)
	}
	if cfg.Control.Audit.RetentionDays != 90 || cfg.Control.Audit.MaxRows != 200000 {
		t.Fatalf("control.audit = %+v", cfg.Control.Audit)
	}
	if got := cfg.Control.Certificates.ResolveMaterializeDir(cfg.Deployer.ArtifactsRoot); got != "/var/lib/waf/artifacts/certs" {
		t.Fatalf("resolved certificate materialize_dir = %q, want %q", got, "/var/lib/waf/artifacts/certs")
	}
	if cfg.Deployer.Socket != "/run/waf/deployer.sock" {
		t.Fatalf("deployer.socket = %q", cfg.Deployer.Socket)
	}
	if cfg.Deployer.ArtifactsRoot != "/var/lib/waf/artifacts" {
		t.Fatalf("deployer.artifacts_root = %q", cfg.Deployer.ArtifactsRoot)
	}
	if cfg.Deployer.InstallRoot != "/etc/waf" {
		t.Fatalf("deployer.install_root = %q, want /etc/waf", cfg.Deployer.InstallRoot)
	}
	if got := cfg.Deployer.ResolveInstallRoot(); got != "/etc/waf" {
		t.Fatalf("resolved deployer install root = %q, want /etc/waf", got)
	}
	if cfg.Deployer.StatusURL != "http://127.0.0.1:18080/__waf/status" {
		t.Fatalf("deployer.status_url = %q, want dedicated diagnostics endpoint", cfg.Deployer.StatusURL)
	}
	if cfg.Deployer.NginxModule != "" {
		t.Fatalf("deployer.nginx_module = %q, want empty", cfg.Deployer.NginxModule)
	}
	if cfg.Deployer.NginxStatusURL != "http://127.0.0.1:18080/__waf/status" {
		t.Fatalf("deployer.nginx_status_url = %q, want dedicated diagnostics endpoint", cfg.Deployer.NginxStatusURL)
	}
	if cfg.Deployer.MaxRequestBytes != 64<<10 {
		t.Fatalf("deployer.max_request_bytes = %d", cfg.Deployer.MaxRequestBytes)
	}
	if cfg.Logd.Socket != "/run/waf-events/events.sock" {
		t.Fatalf("logd.socket = %q", cfg.Logd.Socket)
	}
	if cfg.Logd.EventDatabase != "/var/lib/waf/events.db" {
		t.Fatalf("logd.event_database = %q", cfg.Logd.EventDatabase)
	}
	if cfg.Logd.ArchiveDir != "/var/log/waf/events" {
		t.Fatalf("logd.archive_dir = %q", cfg.Logd.ArchiveDir)
	}
	if cfg.Logd.MaxDatabaseBytes != 268435456 || cfg.Logd.MaxEventRows != 200000 {
		t.Fatalf("logd quotas = %d/%d", cfg.Logd.MaxDatabaseBytes, cfg.Logd.MaxEventRows)
	}
	if cfg.Logd.QueueCapacity != 4096 {
		t.Fatalf("logd.queue_capacity = %d", cfg.Logd.QueueCapacity)
	}
	if cfg.Logd.RequestSamples {
		t.Fatal("logd.request_samples must default off")
	}
	if cfg.Nginx.EventSocket != "/run/waf-events/events.sock" {
		t.Fatalf("nginx.event_socket = %q, want %q", cfg.Nginx.EventSocket, "/run/waf-events/events.sock")
	}
	if cfg.Nginx.CCZoneName != "waf_cc" {
		t.Fatalf("nginx.cc_zone_name = %q, want %q", cfg.Nginx.CCZoneName, "waf_cc")
	}
	if cfg.Nginx.CCZoneSize != "16m" {
		t.Fatalf("nginx.cc_zone_size = %q, want %q", cfg.Nginx.CCZoneSize, "16m")
	}
	if cfg.Nginx.BanZoneName != "waf_ban" || cfg.Nginx.BanZoneSize != "16m" {
		t.Fatalf("nginx ban zone = %q/%q, want waf_ban/16m",
			cfg.Nginx.BanZoneName, cfg.Nginx.BanZoneSize)
	}
	if cfg.Nginx.BanSocket != "/run/waf-ban/ban.sock" ||
		cfg.Nginx.BanState != "/var/lib/waf/ban-state.bin" {
		t.Fatalf("nginx ban socket/state = %q/%q",
			cfg.Nginx.BanSocket, cfg.Nginx.BanState)
	}
	if cfg.Nginx.BanServerUID == nil || *cfg.Nginx.BanServerUID != 33 {
		t.Fatalf("nginx.ban_server_uid = %v, want 33", cfg.Nginx.BanServerUID)
	}
	if cfg.Nginx.BanMasterPIDFile != "/run/waf/nginx-master.pid" {
		t.Fatalf("nginx.ban_master_pid_file = %q", cfg.Nginx.BanMasterPIDFile)
	}
	if cfg.Deployer.NginxTempRoot != "/run/waf-nginx" {
		t.Fatalf("deployer.nginx_temp_root = %q", cfg.Deployer.NginxTempRoot)
	}
	if cfg.Deployer.AuthSecretFile != "/run/waf/deployer.secret" {
		t.Fatalf("deployer.auth_secret_file = %q", cfg.Deployer.AuthSecretFile)
	}
	if len(cfg.Deployer.AllowedServerUIDs) != 1 || cfg.Deployer.AllowedServerUIDs[0] != 0 {
		t.Fatalf("deployer.allowed_server_uids = %v, want [0]", cfg.Deployer.AllowedServerUIDs)
	}
	if cfg.Nginx.BanEventIntervalSeconds == nil ||
		*cfg.Nginx.BanEventIntervalSeconds != 60 {
		t.Fatalf("nginx.ban_event_interval_seconds = %v, want 60",
			cfg.Nginx.BanEventIntervalSeconds)
	}
	if cfg.Nginx.GeoIPDB != "/etc/waf/geoip/ip-country.mmdb" {
		t.Fatalf("nginx.geoip_db = %q, want /etc/waf/geoip/ip-country.mmdb", cfg.Nginx.GeoIPDB)
	}
	if len(cfg.Nginx.TrustedProxies) != 0 {
		t.Fatalf("nginx.trusted_proxies = %v, want empty", cfg.Nginx.TrustedProxies)
	}
	if cfg.Nginx.StatusListen != "127.0.0.1:18080" {
		t.Fatalf("nginx.status_listen = %q, want 127.0.0.1:18080", cfg.Nginx.StatusListen)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config.Validate(%s): %v", path, err)
	}
}

func TestDeployConfigExampleAuthDefaults(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "deploy", "waf.yaml.example")
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load(%s): %v", path, err)
	}
	auth := cfg.Control.Auth
	if auth.Enabled {
		t.Fatal("control.auth.enabled must default to false")
	}
	if auth.AdminUsername != "admin" {
		t.Fatalf("control.auth.admin_username = %q, want %q", auth.AdminUsername, "admin")
	}
	if auth.PasswordHash != "" {
		t.Fatalf("control.auth.password_hash = %q, want empty", auth.PasswordHash)
	}
	if auth.SessionTTLSeconds != 43200 {
		t.Fatalf("control.auth.session_ttl_seconds = %d, want %d", auth.SessionTTLSeconds, 43200)
	}
	if !auth.CookieSecure {
		t.Fatal("control.auth.cookie_secure must default to true")
	}
	if auth.MaxFailedAttempts != 5 {
		t.Fatalf("control.auth.max_failed_attempts = %d, want %d", auth.MaxFailedAttempts, 5)
	}
	if auth.LockoutSeconds != 300 {
		t.Fatalf("control.auth.lockout_seconds = %d, want %d", auth.LockoutSeconds, 300)
	}
	if auth.InitialPasswordFile != "/var/lib/waf/initial-admin-password" {
		t.Fatalf("control.auth.initial_password_file = %q", auth.InitialPasswordFile)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config.Validate(%s): %v", path, err)
	}
}
