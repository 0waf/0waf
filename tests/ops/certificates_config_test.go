package ops_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/config"
)

func TestConfigValidateCertificatePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		field  string
		value  string
		reject bool
	}{
		{
			name:   "relative master key file",
			field:  "master_key_file",
			value:  "etc/waf/cert-master.key",
			reject: true,
		},
		{
			name:   "root master key file",
			field:  "master_key_file",
			value:  "/",
			reject: true,
		},
		{
			name:   "unclean master key file",
			field:  "master_key_file",
			value:  "/etc/waf/../waf/cert-master.key",
			reject: true,
		},
		{
			name:   "trailing slash master key file",
			field:  "master_key_file",
			value:  "/etc/waf/cert-master.key/",
			reject: true,
		},
		{
			name:   "relative materialize dir",
			field:  "materialize_dir",
			value:  "certs",
			reject: true,
		},
		{
			name:   "root materialize dir",
			field:  "materialize_dir",
			value:  "/",
			reject: true,
		},
		{
			name:   "unclean materialize dir",
			field:  "materialize_dir",
			value:  "/var/lib/waf/../certs",
			reject: true,
		},
		{
			name:   "double slash materialize dir",
			field:  "materialize_dir",
			value:  "/var/lib/waf//certs",
			reject: true,
		},
		{
			name:  "absolute clean master key file",
			field: "master_key_file",
			value: "/etc/waf/cert-master.key",
		},
		{
			name:  "absolute clean materialize dir",
			field: "materialize_dir",
			value: "/var/lib/waf/artifacts/certs",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cfg := config.Default()
			switch test.field {
			case "master_key_file":
				cfg.Control.Certificates.MasterKeyFile = test.value
			case "materialize_dir":
				cfg.Control.Certificates.MaterializeDir = test.value
			default:
				t.Fatalf("unknown certificate field %q", test.field)
			}

			err := cfg.Validate()
			if test.reject {
				if err == nil {
					t.Fatalf("Validate accepted %s=%q", test.field, test.value)
				}
				if !strings.Contains(err.Error(), "control.certificates."+test.field) {
					t.Fatalf("Validate error = %v, want control.certificates.%s", err, test.field)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate rejected %s=%q: %v", test.field, test.value, err)
			}
		})
	}
}

func TestStrictConfigLoadCertificatePaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		certYAML  string
		wantError string
	}{
		{
			name:     "empty defaults",
			certYAML: "    master_key_file: \"\"\n    materialize_dir: \"\"\n",
		},
		{
			name:     "absolute clean paths",
			certYAML: "    master_key_file: /etc/waf/cert-master.key\n    materialize_dir: /var/lib/waf/artifacts/certs\n",
		},
		{
			name:      "relative master key file",
			certYAML:  "    master_key_file: etc/waf/cert-master.key\n",
			wantError: "control.certificates.master_key_file must be an absolute path",
		},
		{
			name:      "root master key file",
			certYAML:  "    master_key_file: /\n",
			wantError: "control.certificates.master_key_file must be a clean non-root path",
		},
		{
			name:      "unclean master key file",
			certYAML:  "    master_key_file: /etc/waf/../cert-master.key\n",
			wantError: "control.certificates.master_key_file must be a clean non-root path",
		},
		{
			name:      "relative materialize dir",
			certYAML:  "    materialize_dir: certs\n",
			wantError: "control.certificates.materialize_dir must be an absolute path",
		},
		{
			name:      "root materialize dir",
			certYAML:  "    materialize_dir: /\n",
			wantError: "control.certificates.materialize_dir must be a clean non-root path",
		},
		{
			name:      "unknown certificate field",
			certYAML:  "    master_key: /etc/waf/cert-master.key\n",
			wantError: "field master_key not found",
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "waf.yaml")
			content := "control:\n" +
				"  listen: 127.0.0.1:8443\n" +
				"  database: /tmp/control.db\n" +
				"  certificates:\n" +
				test.certYAML +
				"deployer:\n" +
				"  socket: /run/waf/deployer.sock\n" +
				"logd:\n" +
				"  socket: /run/waf/events.sock\n"
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write temp config: %v", err)
			}

			cfg, err := config.Load(path)
			if test.wantError != "" {
				if err == nil {
					t.Fatal("config.Load accepted invalid certificate config")
				}
				if !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("config.Load error = %v, want substring %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("config.Load: %v", err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("config.Validate: %v", err)
			}
		})
	}
}

func TestCertificatePathValidationDoesNotOpenMasterKey(t *testing.T) {
	t.Parallel()

	keyPath := filepath.Join(t.TempDir(), "cert-master.key")
	cfg := config.Default()
	cfg.Control.Certificates.MasterKeyFile = keyPath
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected missing absolute clean path %q: %v", keyPath, err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("config validation unexpectedly accessed master key path %q: %v", keyPath, err)
	}
}
