package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/deployer"
)

func TestParseDeployerFlagsDefaults(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	flags, err := parseDeployerFlags([]string{"--config", "/etc/waf/waf.yaml"}, &stderr)
	if err != nil {
		t.Fatalf("parseDeployerFlags: %v", err)
	}
	if flags.observeTimeout != deployer.DefaultObserveTimeout ||
		flags.applyTimeout != deployer.DefaultApplyTimeout ||
		flags.rollbackTimeout != deployer.DefaultRollbackTimeout {
		t.Fatalf("default timeouts = observe %s apply %s rollback %s",
			flags.observeTimeout, flags.applyTimeout, flags.rollbackTimeout)
	}
	if flags.observeTimeout != 10*time.Second ||
		flags.applyTimeout != 30*time.Second ||
		flags.rollbackTimeout != 10*time.Second {
		t.Fatalf("flag defaults = observe %s apply %s rollback %s, want 10s/30s/10s",
			flags.observeTimeout, flags.applyTimeout, flags.rollbackTimeout)
	}
	if flags.observeTimeout >= flags.applyTimeout {
		t.Fatalf("observe timeout %s must stay below apply timeout %s",
			flags.observeTimeout, flags.applyTimeout)
	}
	if flags.nginxModuleSet || flags.nginxStatusURLSet || flags.installRootSet {
		t.Fatalf("default flags unexpectedly marked explicit: %+v", flags)
	}
	if flags.installRoot != "" {
		t.Fatalf("default install root flag = %q, want empty for config fallback", flags.installRoot)
	}
	if flags.nginxModule != "" {
		t.Fatalf("default nginx module = %q, want empty", flags.nginxModule)
	}
	if flags.nginxStatusURL != "http://127.0.0.1/__waf/status" {
		t.Fatalf("default nginx status URL = %q", flags.nginxStatusURL)
	}
}

func TestParseDeployerFlagsConfiguredValues(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	flags, err := parseDeployerFlags([]string{
		"--config", "/etc/waf/waf.yaml",
		"--install-root", "/srv/waf",
		"--nginx-binary", "/usr/sbin/nginx",
		"--nginx-root", "/srv/waf/nginx",
		"--nginx-module", "/opt/waf/ngx_http_waf_module.so",
		"--nginx-main-config", "/srv/waf/nginx/nginx.conf",
		"--nginx-status-url", "http://127.0.0.1:8080/__waf/status",
		"--observe-timeout", "1500ms",
		"--apply-timeout", "2m",
		"--rollback-timeout", "5m",
	}, &stderr)
	if err != nil {
		t.Fatalf("parseDeployerFlags: %v", err)
	}
	if flags.configPath != "/etc/waf/waf.yaml" ||
		flags.installRoot != "/srv/waf" ||
		flags.nginxBinary != "/usr/sbin/nginx" ||
		flags.nginxRoot != "/srv/waf/nginx" ||
		flags.nginxModule != "/opt/waf/ngx_http_waf_module.so" ||
		flags.nginxMainConfig != "/srv/waf/nginx/nginx.conf" ||
		flags.nginxStatusURL != "http://127.0.0.1:8080/__waf/status" {
		t.Fatalf("parsed deployer flags = %+v", flags)
	}
	if flags.observeTimeout != 1500*time.Millisecond ||
		flags.applyTimeout != 2*time.Minute ||
		flags.rollbackTimeout != 5*time.Minute {
		t.Fatalf("parsed timeouts = observe %s apply %s rollback %s",
			flags.observeTimeout, flags.applyTimeout, flags.rollbackTimeout)
	}
	if !flags.nginxModuleSet || !flags.nginxStatusURLSet || !flags.installRootSet {
		t.Fatalf("explicit nginx flags were not marked set: %+v", flags)
	}
}

func TestParseDeployerFlagsRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "zero observe timeout",
			args: []string{"--config", "/etc/waf/waf.yaml", "--observe-timeout", "0s"},
			want: "--observe-timeout must be greater than zero",
		},
		{
			name: "negative observe timeout",
			args: []string{"--config", "/etc/waf/waf.yaml", "--observe-timeout", "-1s"},
			want: "--observe-timeout must be greater than zero",
		},
		{
			name: "zero apply timeout",
			args: []string{"--config", "/etc/waf/waf.yaml", "--apply-timeout", "0"},
			want: "--apply-timeout must be greater than zero",
		},
		{
			name: "negative apply timeout",
			args: []string{"--config", "/etc/waf/waf.yaml", "--apply-timeout", "-5s"},
			want: "--apply-timeout must be greater than zero",
		},
		{
			name: "zero rollback timeout",
			args: []string{"--config", "/etc/waf/waf.yaml", "--rollback-timeout", "0s"},
			want: "--rollback-timeout must be greater than zero",
		},
		{
			name: "observe timeout over bound",
			args: []string{"--config", "/etc/waf/waf.yaml", "--observe-timeout", "6m"},
			want: "--observe-timeout must not exceed 5m0s",
		},
		{
			name: "apply timeout over bound",
			args: []string{"--config", "/etc/waf/waf.yaml", "--apply-timeout", "5m1s"},
			want: "--apply-timeout must not exceed 5m0s",
		},
		{
			name: "rollback timeout over bound",
			args: []string{"--config", "/etc/waf/waf.yaml", "--rollback-timeout", "10m"},
			want: "--rollback-timeout must not exceed 5m0s",
		},
		{
			name: "malformed duration",
			args: []string{"--config", "/etc/waf/waf.yaml", "--observe-timeout", "ten"},
			want: "invalid value",
		},
		{
			name: "missing config",
			args: []string{"--observe-timeout", "10s"},
			want: "--config is required",
		},
		{
			name: "unexpected argument",
			args: []string{"--config", "/etc/waf/waf.yaml", "extra"},
			want: "unexpected arguments",
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			_, err := parseDeployerFlags(tt.args, &stderr)
			if err == nil {
				t.Fatalf("parseDeployerFlags(%q) succeeded, want error", tt.args)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("parseDeployerFlags error = %q, want %q", err.Error(), tt.want)
			}
		})
	}
}

func TestRunDeployerRejectsInvalidTimeoutBeforeConfigLoad(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	err := runDeployer([]string{
		"--config", filepath.Join(t.TempDir(), "missing.yaml"),
		"--observe-timeout", "0s",
	}, &stderr)
	if err == nil || !strings.Contains(err.Error(), "--observe-timeout must be greater than zero") {
		t.Fatalf("runDeployer error = %v, want observe timeout validation", err)
	}
}

func TestDeployerListenOptionsCarryConfiguredTimeouts(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Deployer.AllowedUIDs = []uint32{123}
	cfg.Deployer.AllowedGIDs = []uint32{456}
	cfg.Deployer.MaxRequestBytes = 8192
	cfg.Control.Certificates.MaterializeDir = "/srv/waf/materialized-certs"
	flags := deployerCLIOptions{
		installRoot:     "/etc/waf",
		observeTimeout:  12 * time.Second,
		applyTimeout:    45 * time.Second,
		rollbackTimeout: 8 * time.Second,
	}

	opts := deployerListenOptions(cfg, flags, nil, nil)
	if opts.SocketPath != cfg.Deployer.Socket ||
		opts.ArtifactsRoot != cfg.Deployer.ArtifactsRoot ||
		opts.InstallRoot != flags.installRoot ||
		opts.CertificateMaterializeRoot != cfg.Control.Certificates.MaterializeDir ||
		opts.MaxRequestBytes != cfg.Deployer.MaxRequestBytes ||
		opts.ObserveTimeout != flags.observeTimeout ||
		opts.ApplyTimeout != flags.applyTimeout ||
		opts.RollbackTimeout != flags.rollbackTimeout {
		t.Fatalf("deployer.Listen options = %+v", opts)
	}
	if len(opts.AllowedUIDs) != 1 || opts.AllowedUIDs[0] != 123 ||
		len(opts.AllowedGIDs) != 1 || opts.AllowedGIDs[0] != 456 {
		t.Fatalf("allowed uid/gid = %v/%v", opts.AllowedUIDs, opts.AllowedGIDs)
	}
}

func TestResolveDeployerCLIConfigInstallRootPrecedence(t *testing.T) {
	t.Parallel()

	parse := func(args ...string) deployerCLIOptions {
		t.Helper()
		var stderr bytes.Buffer
		opts, err := parseDeployerFlags(
			append([]string{"--config", "/etc/waf/waf.yaml"}, args...),
			&stderr,
		)
		if err != nil {
			t.Fatalf("parseDeployerFlags(%v): %v", args, err)
		}
		return opts
	}

	t.Run("config fills omitted CLI flag", func(t *testing.T) {
		t.Parallel()
		cfg := config.Default()
		cfg.Deployer.InstallRoot = "/srv/waf"
		opts := resolveDeployerCLIConfig(cfg, parse())
		if opts.installRoot != "/srv/waf" {
			t.Fatalf("install root = %q, want config /srv/waf", opts.installRoot)
		}
	})

	t.Run("empty config uses built-in default", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(config.Default(), parse())
		if opts.installRoot != "/etc/waf" {
			t.Fatalf("install root = %q, want /etc/waf", opts.installRoot)
		}
	})

	t.Run("explicit CLI flag overrides config", func(t *testing.T) {
		t.Parallel()
		cfg := config.Default()
		cfg.Deployer.InstallRoot = "/srv/waf"
		opts := resolveDeployerCLIConfig(cfg, parse("--install-root", "/opt/waf"))
		if opts.installRoot != "/opt/waf" {
			t.Fatalf("install root = %q, want CLI /opt/waf", opts.installRoot)
		}
	})

	t.Run("explicit empty CLI flag overrides config", func(t *testing.T) {
		t.Parallel()
		cfg := config.Default()
		cfg.Deployer.InstallRoot = "/srv/waf"
		opts := resolveDeployerCLIConfig(cfg, parse("--install-root", ""))
		if opts.installRoot != "/etc/waf" {
			t.Fatalf("install root = %q, want default /etc/waf", opts.installRoot)
		}
	})
}

func TestResolveDeployerCLIConfigNginxPrecedence(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Deployer.NginxModule = "/opt/waf/config-module.so"
	cfg.Deployer.NginxStatusURL = "http://127.0.0.1:8080/__waf/status"

	parse := func(args ...string) deployerCLIOptions {
		t.Helper()
		var stderr bytes.Buffer
		opts, err := parseDeployerFlags(
			append([]string{"--config", "/etc/waf/waf.yaml"}, args...),
			&stderr,
		)
		if err != nil {
			t.Fatalf("parseDeployerFlags(%v): %v", args, err)
		}
		return opts
	}

	t.Run("config fills omitted CLI flags", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(cfg, parse())
		if opts.nginxModule != cfg.Deployer.NginxModule {
			t.Fatalf("nginx module = %q, want config %q", opts.nginxModule, cfg.Deployer.NginxModule)
		}
		if opts.nginxStatusURL != cfg.Deployer.NginxStatusURL {
			t.Fatalf(
				"nginx status URL = %q, want config %q",
				opts.nginxStatusURL,
				cfg.Deployer.NginxStatusURL,
			)
		}
	})

	t.Run("explicit CLI flags override config", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(cfg, parse(
			"--nginx-module", "/opt/waf/cli-module.so",
			"--nginx-status-url", "http://127.0.0.1:9090/__waf/status",
		))
		if opts.nginxModule != "/opt/waf/cli-module.so" {
			t.Fatalf("nginx module = %q, want CLI override", opts.nginxModule)
		}
		if opts.nginxStatusURL != "http://127.0.0.1:9090/__waf/status" {
			t.Fatalf("nginx status URL = %q, want CLI override", opts.nginxStatusURL)
		}
	})

	t.Run("partial CLI override keeps config for the other field", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(cfg, parse(
			"--nginx-status-url", "http://127.0.0.1:9090/__waf/status",
		))
		if opts.nginxModule != cfg.Deployer.NginxModule {
			t.Fatalf("nginx module = %q, want config %q", opts.nginxModule, cfg.Deployer.NginxModule)
		}
		if opts.nginxStatusURL != "http://127.0.0.1:9090/__waf/status" {
			t.Fatalf("nginx status URL = %q, want CLI override", opts.nginxStatusURL)
		}
	})

	t.Run("explicit empty CLI values override config", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(cfg, parse(
			"--nginx-module", "",
			"--nginx-status-url", "",
		))
		if opts.nginxModule != "" {
			t.Fatalf("nginx module = %q, want explicit empty", opts.nginxModule)
		}
		if opts.nginxStatusURL != "" {
			t.Fatalf("nginx status URL = %q, want explicit empty", opts.nginxStatusURL)
		}
	})

	t.Run("empty config keeps built-in status default", func(t *testing.T) {
		t.Parallel()
		opts := resolveDeployerCLIConfig(config.Default(), parse())
		if opts.nginxModule != "" {
			t.Fatalf("nginx module = %q, want empty", opts.nginxModule)
		}
		if opts.nginxStatusURL != "http://127.0.0.1/__waf/status" {
			t.Fatalf("nginx status URL = %q, want built-in default", opts.nginxStatusURL)
		}
	})
}

func TestRunDeployerNginxConfigAndCLIValidation(t *testing.T) {
	t.Parallel()

	writeConfig := func(t *testing.T, deployerYAML string) string {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "waf.yaml")
		socket := filepath.Join(dir, "deployer.sock")
		artifacts := filepath.Join(dir, "artifacts")
		content := "deployer:\n" +
			"  socket: " + socket + "\n" +
			"  artifacts_root: " + artifacts + "\n" +
			deployerYAML
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return path
	}

	t.Run("invalid config nginx_module", func(t *testing.T) {
		t.Parallel()
		path := writeConfig(t, "  nginx_module: relative-module.so\n")
		var stderr bytes.Buffer
		err := runDeployer([]string{
			"--config", path,
			"--install-root", t.TempDir(),
		}, &stderr)
		if err == nil || !strings.Contains(err.Error(), "deployer.nginx_module") {
			t.Fatalf("runDeployer error = %v, want deployer.nginx_module validation", err)
		}
	})

	t.Run("invalid config nginx_status_url", func(t *testing.T) {
		t.Parallel()
		path := writeConfig(t, "  nginx_status_url: http://example.com/__waf/status\n")
		var stderr bytes.Buffer
		err := runDeployer([]string{
			"--config", path,
			"--install-root", t.TempDir(),
		}, &stderr)
		if err == nil || !strings.Contains(err.Error(), "deployer.nginx_status_url") {
			t.Fatalf("runDeployer error = %v, want deployer.nginx_status_url validation", err)
		}
	})

	t.Run("config nginx_module reaches runner", func(t *testing.T) {
		t.Parallel()
		configModule := filepath.Join(t.TempDir(), "config-module.so")
		path := writeConfig(t, "  nginx_module: "+configModule+"\n")
		var stderr bytes.Buffer
		err := runDeployer([]string{
			"--config", path,
			"--install-root", t.TempDir(),
		}, &stderr)
		if err == nil || !strings.Contains(err.Error(), configModule) {
			t.Fatalf("runDeployer error = %v, want runner error for configured %q", err, configModule)
		}
	})

	t.Run("CLI nginx_module overrides config", func(t *testing.T) {
		t.Parallel()
		configModule := filepath.Join(t.TempDir(), "config-module.so")
		cliModule := filepath.Join(t.TempDir(), "cli-module.so")
		path := writeConfig(t, "  nginx_module: "+configModule+"\n")
		var stderr bytes.Buffer
		err := runDeployer([]string{
			"--config", path,
			"--install-root", t.TempDir(),
			"--nginx-module", cliModule,
		}, &stderr)
		if err == nil || !strings.Contains(err.Error(), cliModule) {
			t.Fatalf("runDeployer error = %v, want runner error for CLI %q", err, cliModule)
		}
		if strings.Contains(err.Error(), configModule) {
			t.Fatalf("runDeployer used config module %q instead of CLI override: %v", configModule, err)
		}
	})

	t.Run("invalid CLI nginx_status_url is rejected", func(t *testing.T) {
		t.Parallel()
		path := writeConfig(t, "")
		var stderr bytes.Buffer
		err := runDeployer([]string{
			"--config", path,
			"--install-root", t.TempDir(),
			"--nginx-status-url", "http://192.0.2.1/__waf/status",
		}, &stderr)
		if err == nil || !strings.Contains(err.Error(), "not loopback") {
			t.Fatalf("runDeployer error = %v, want non-loopback status URL error", err)
		}
	})
}
