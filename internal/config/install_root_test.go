package config

import (
	"strings"
	"testing"
)

func TestDeployerInstallRootDefaultsAndResolution(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.Deployer.InstallRoot != "" {
		t.Fatalf("default deployer.install_root = %q, want empty", cfg.Deployer.InstallRoot)
	}
	if got := cfg.Deployer.ResolveInstallRoot(); got != "/etc/waf" {
		t.Fatalf("default resolved install root = %q, want /etc/waf", got)
	}

	cfg.Deployer.InstallRoot = "/srv/waf"
	if got := cfg.Deployer.ResolveInstallRoot(); got != "/srv/waf" {
		t.Fatalf("configured resolved install root = %q, want /srv/waf", got)
	}
}

func TestDecodeDeployerInstallRoot(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  install_root: /srv/waf
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode YAML: %v", err)
	}
	if cfg.Deployer.InstallRoot != "/srv/waf" {
		t.Fatalf("YAML deployer.install_root = %q", cfg.Deployer.InstallRoot)
	}
	if got := cfg.Deployer.ResolveInstallRoot(); got != "/srv/waf" {
		t.Fatalf("resolved install root = %q", got)
	}

	jsonCfg, err := decode(strings.NewReader(`{
		"control": {"listen": "127.0.0.1:18443", "database": "/tmp/control.db"},
		"deployer": {"socket": "/tmp/deployer.sock", "install_root": "/opt/waf"},
		"logd": {"socket": "/tmp/events.sock"}
	}`))
	if err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if jsonCfg.Deployer.InstallRoot != "/opt/waf" {
		t.Fatalf("JSON deployer.install_root = %q", jsonCfg.Deployer.InstallRoot)
	}
}

func TestValidateDeployerInstallRoot(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"", "/etc/waf", "/srv/waf", "/opt/waf-1.0"} {
		cfg := Default()
		cfg.Deployer.InstallRoot = value
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate rejected install_root %q: %v", value, err)
		}
	}

	invalid := []string{
		"relative/waf",
		"/srv/../waf",
		"/srv/waf/",
		"/",
		"/srv/waf install",
		"/srv/waf;rm",
		"/srv/waf\n",
		"/srv/" + strings.Repeat("a", 5000),
	}
	for _, value := range invalid {
		value := value
		t.Run("invalid "+value, func(t *testing.T) {
			t.Parallel()
			cfg := Default()
			cfg.Deployer.InstallRoot = value
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("Validate accepted invalid install_root %q", value)
			}
			if !strings.Contains(err.Error(), "deployer.install_root") {
				t.Fatalf("error = %v, want deployer.install_root prefix", err)
			}
		})
	}
}
