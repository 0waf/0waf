package config

import (
	"strings"
	"testing"
)

func TestDecodeCertificateDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  artifacts_root: /srv/waf/artifacts
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.Control.Certificates.MasterKeyFile != "" {
		t.Fatalf("master_key_file default = %q", cfg.Control.Certificates.MasterKeyFile)
	}
	if cfg.Control.Certificates.MaterializeDir != "" {
		t.Fatalf("materialize_dir default = %q", cfg.Control.Certificates.MaterializeDir)
	}
	if got := cfg.Control.Certificates.ResolveMaterializeDir(cfg.Deployer.ArtifactsRoot); got != "/srv/waf/artifacts/certs" {
		t.Fatalf("resolved materialize_dir = %q", got)
	}
	if got := cfg.Control.Certificates.ResolveMaterializeDir(""); got != "" {
		t.Fatalf("resolved empty artifacts root materialize_dir = %q", got)
	}
}

func TestDecodeCertificateOptionsYAMLAndJSON(t *testing.T) {
	t.Parallel()

	yamlCfg, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
  certificates:
    master_key_file: /etc/waf/cert-master.key
    materialize_dir: /var/lib/waf/materialized-certs
deployer:
  socket: /tmp/deployer.sock
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode yaml: %v", err)
	}
	certs := yamlCfg.Control.Certificates
	if certs.MasterKeyFile != "/etc/waf/cert-master.key" ||
		certs.MaterializeDir != "/var/lib/waf/materialized-certs" {
		t.Fatalf("yaml certificates = %+v", certs)
	}
	if got := certs.ResolveMaterializeDir("/var/lib/waf/artifacts"); got != "/var/lib/waf/materialized-certs" {
		t.Fatalf("explicit resolved materialize_dir = %q", got)
	}

	jsonCfg, err := decode(strings.NewReader(`{
		"control": {
			"listen": "127.0.0.1:19443",
			"database": "/tmp/control-json.db",
			"certificates": {
				"master_key_file": "/etc/waf/master.key",
				"materialize_dir": "/srv/certs"
			}
		},
		"deployer": {"socket": "/tmp/deployer-json.sock"},
		"logd": {"socket": "/tmp/events-json.sock"}
	}`))
	if err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if jsonCfg.Control.Certificates.MasterKeyFile != "/etc/waf/master.key" ||
		jsonCfg.Control.Certificates.MaterializeDir != "/srv/certs" {
		t.Fatalf("json certificates = %+v", jsonCfg.Control.Certificates)
	}
}

func TestDecodeRejectsUnknownCertificateField(t *testing.T) {
	t.Parallel()

	_, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
  certificates:
    master_key: nope
deployer:
  socket: /tmp/deployer.sock
logd:
  socket: /tmp/events.sock
`))
	if err == nil || !strings.Contains(err.Error(), "field master_key not found") {
		t.Fatalf("decode error = %v, want unknown certificate field error", err)
	}
}

func TestValidateRejectsInvalidCertificatePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name: "relative master key file",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MasterKeyFile = "etc/waf/master.key"
			},
		},
		{
			name: "unclean master key file",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MasterKeyFile = "/etc/waf/../waf/master.key"
			},
		},
		{
			name: "root master key file",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MasterKeyFile = "/"
			},
		},
		{
			name: "relative materialize dir",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MaterializeDir = "certs"
			},
		},
		{
			name: "unclean materialize dir",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MaterializeDir = "/var/lib/waf/../certs"
			},
		},
		{
			name: "root materialize dir",
			mutate: func(cfg *Config) {
				cfg.Control.Certificates.MaterializeDir = "/"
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
				t.Fatal("Validate accepted invalid certificate path")
			}
		})
	}
}

func TestValidateAcceptsCleanCertificatePaths(t *testing.T) {
	t.Parallel()

	cfg := Default()
	cfg.Control.Certificates.MasterKeyFile = "/etc/waf/cert-master.key"
	cfg.Control.Certificates.MaterializeDir = "/var/lib/waf/certs"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}
