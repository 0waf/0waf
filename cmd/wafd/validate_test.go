package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/auth"
	"github.com/0waf/0waf/internal/config"
)

func writeValidateConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "waf.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestValidateCommandValidConfigJSONShapeAndReadOnly(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	database := filepath.Join(dir, "control.db")
	deployerSocket := filepath.Join(dir, "deployer.sock")
	artifactsRoot := filepath.Join(dir, "artifacts")
	masterKeyFile := filepath.Join(dir, "master.key")
	logdSocket := filepath.Join(dir, "events.sock")
	eventDatabase := filepath.Join(dir, "events.db")
	archiveDir := filepath.Join(dir, "archive")

	path := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  database: "`+database+`"
  certificates:
    master_key_file: "`+masterKeyFile+`"
deployer:
  socket: "`+deployerSocket+`"
  artifacts_root: "`+artifactsRoot+`"
  allowed_uids: [1000, 1001]
  allowed_gids: [2000]
logd:
  socket: "`+logdSocket+`"
  event_database: "`+eventDatabase+`"
  archive_dir: "`+archiveDir+`"
  retention_days: 7
`)

	var stdout, stderr bytes.Buffer
	if err := run([]string{"validate", "--config", path}, &stdout, &stderr); err != nil {
		t.Fatalf("run validate: %v", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty", stderr.String())
	}

	raw := stdout.Bytes()
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("stdout = %q, want trailing newline", raw)
	}
	if bytes.Count(raw, []byte("\n")) != 1 {
		t.Fatalf("stdout = %q, want a single JSON line", raw)
	}
	var decoded validateSummary
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode summary: %v\n%s", err, raw)
	}
	if !decoded.Valid ||
		decoded.Control.Listen != "127.0.0.1:19443" ||
		decoded.Control.Database != database ||
		decoded.Control.AuthEnabled ||
		!decoded.Control.CertificatesConfigured ||
		decoded.Deployer.Socket != deployerSocket ||
		decoded.Deployer.ArtifactsRoot != artifactsRoot ||
		len(decoded.Deployer.AllowedUIDs) != 2 ||
		decoded.Deployer.AllowedUIDs[0] != 1000 ||
		decoded.Deployer.AllowedUIDs[1] != 1001 ||
		len(decoded.Deployer.AllowedGIDs) != 1 ||
		decoded.Deployer.AllowedGIDs[0] != 2000 ||
		decoded.Logd.Socket != logdSocket ||
		decoded.Logd.EventDatabase != eventDatabase ||
		decoded.Logd.ArchiveDir != archiveDir ||
		decoded.Logd.RetentionDays != 7 ||
		decoded.Syslog.Enabled ||
		!decoded.Syslog.EventsEnabled ||
		decoded.Syslog.AuditEnabled ||
		decoded.Syslog.OpsEnabled ||
		decoded.Syslog.TLSConfigured ||
		decoded.Syslog.TLSInsecureSkipVerify {
		t.Fatalf("summary = %+v", decoded)
	}
	if strings.Contains(string(raw), masterKeyFile) ||
		strings.Contains(string(raw), "master_key") ||
		strings.Contains(string(raw), "password") {
		t.Fatalf("summary leaked sensitive config fields: %s", raw)
	}

	for _, path := range []string{
		database,
		deployerSocket,
		artifactsRoot,
		masterKeyFile,
		logdSocket,
		eventDatabase,
		archiveDir,
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("wafd validate wrote or touched %s: %v", path, err)
		}
	}
}

func TestValidateCommandSyslogSummaryOmitsTLSMaterial(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  database: "`+filepath.Join(dir, "control.db")+`"
deployer:
  socket: "`+filepath.Join(dir, "deployer.sock")+`"
logd:
  socket: "`+filepath.Join(dir, "events.sock")+`"
  forward_socket: "`+filepath.Join(dir, "forward.sock")+`"
  control_socket: "`+filepath.Join(dir, "control.sock")+`"
syslog:
  enabled: true
  transport: tls
  address: "[::1]:6514"
  facility: local1
  hostname: waf-node
  queue_capacity: 64
  queue_max_bytes: 1048576
  max_message_bytes: 8192
  timeout: 2s
  sources:
    events: false
    audit: true
    ops:
      enabled: true
      min_level: debug
      wafd: false
      nginx: false
      entrypoint: false
      nginx_log_file: /etc/waf/nginx/error.log
  tls:
    server_name: siem.example
    ca_file: /run/secrets/syslog-ca.pem
    client_cert_file: /run/secrets/syslog-client.crt
    client_key_file: /run/secrets/syslog-client.key
    insecure_skip_verify: true
`)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"validate", "--config", path}, &stdout, &stderr); err != nil {
		t.Fatalf("run validate: %v", err)
	}
	var summary validateSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if !summary.Syslog.Enabled ||
		summary.Syslog.Transport != "tls" ||
		summary.Syslog.Address != "[::1]:6514" ||
		summary.Syslog.Facility != "local1" ||
		summary.Syslog.Hostname != "waf-node" ||
		summary.Syslog.EventsEnabled ||
		!summary.Syslog.AuditEnabled ||
		!summary.Syslog.OpsEnabled ||
		summary.Syslog.OpsMinLevel != "debug" ||
		summary.Syslog.OpsWAFD ||
		summary.Syslog.OpsNginx ||
		summary.Syslog.OpsEntrypoint ||
		!summary.Syslog.TLSConfigured ||
		!summary.Syslog.TLSInsecureSkipVerify {
		t.Fatalf("syslog summary = %+v", summary.Syslog)
	}
	if summary.Logd.ForwardSocket != filepath.Join(dir, "forward.sock") ||
		summary.Logd.ControlSocket != filepath.Join(dir, "control.sock") {
		t.Fatalf("logd socket summary = %+v", summary.Logd)
	}
	for _, secret := range []string{
		"/run/secrets/syslog-ca.pem",
		"/run/secrets/syslog-client.crt",
		"/run/secrets/syslog-client.key",
	} {
		if strings.Contains(stdout.String(), secret) {
			t.Fatalf("validate summary leaked TLS path %s: %s", secret, stdout.String())
		}
	}
}

func TestValidateCommandEmptyAllowedListsAreArrays(t *testing.T) {
	t.Parallel()

	path := writeValidateConfig(t, "{}\n")
	var stdout, stderr bytes.Buffer
	if err := runValidate([]string{"--config", path}, &stdout, &stderr); err != nil {
		t.Fatalf("runValidate: %v", err)
	}
	if !strings.Contains(stdout.String(), `"allowed_uids":[]`) ||
		!strings.Contains(stdout.String(), `"allowed_gids":[]`) {
		t.Fatalf("summary = %s, want empty arrays for allowed_uids/allowed_gids", stdout.String())
	}
}

func TestValidateCommandErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	missingPath := filepath.Join(dir, "missing.yaml")
	invalidPath := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  database: `+filepath.Join(dir, "control.db")+`
deployer:
  socket: relative.sock
logd:
  socket: `+filepath.Join(dir, "events.sock")+`
`)
	unknownFieldPath := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  unknown_field: true
`)

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "missing flag",
			args:    []string{"validate"},
			wantErr: "--config is required",
		},
		{
			name:    "empty flag",
			args:    []string{"validate", "--config", ""},
			wantErr: "--config is required",
		},
		{
			name:    "missing file",
			args:    []string{"validate", "--config", missingPath},
			wantErr: "open config",
		},
		{
			name:    "invalid config",
			args:    []string{"validate", "--config", invalidPath},
			wantErr: "deployer.socket must be an absolute path",
		},
		{
			name:    "unknown config field",
			args:    []string{"validate", "--config", unknownFieldPath},
			wantErr: "unknown_field",
		},
		{
			name:    "unknown flag",
			args:    []string{"validate", "--config", invalidPath, "--bogus"},
			wantErr: "flag provided but not defined",
		},
		{
			name:    "unexpected argument",
			args:    []string{"validate", "--config", invalidPath, "extra"},
			wantErr: "unexpected arguments",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			err := run(test.args, &stdout, &stderr)
			if err == nil {
				t.Fatal("run succeeded, want error")
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, test.wantErr)
			}
			if stdout.Len() != 0 {
				t.Fatalf("stdout = %q, want empty on failure", stdout.String())
			}
		})
	}
}

func TestValidateCommandAuthBootstrapErrorPath(t *testing.T) {
	t.Setenv(config.AdminPasswordEnv, "")

	path := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  database: /tmp/wafd-validate-auth.db
  auth:
    enabled: true
deployer:
  socket: /tmp/wafd-validate-deployer.sock
logd:
  socket: /tmp/wafd-validate-events.sock
`)

	var stdout, stderr bytes.Buffer
	err := run([]string{"validate", "--config", path}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), config.AdminPasswordEnv) {
		t.Fatalf("run error = %v, want %s bootstrap error", err, config.AdminPasswordEnv)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty on bootstrap error", stdout.String())
	}

	const bootstrapPassword = "validate-bootstrap-secret"
	t.Setenv(config.AdminPasswordEnv, bootstrapPassword)
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"validate", "--config", path}, &stdout, &stderr); err != nil {
		t.Fatalf("run validate with bootstrap env: %v", err)
	}
	var summary validateSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v\n%s", err, stdout.Bytes())
	}
	if !summary.Valid || !summary.Control.AuthEnabled {
		t.Fatalf("summary = %+v", summary)
	}
	if strings.Contains(stdout.String(), bootstrapPassword) ||
		strings.Contains(stdout.String(), "password_hash") {
		t.Fatalf("summary leaked auth bootstrap secret: %s", stdout.String())
	}

	hash, err := auth.HashPassword("configured-password", auth.Params{
		Memory:     1024,
		Time:       1,
		Threads:    1,
		SaltLength: 16,
		KeyLength:  32,
	})
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	t.Setenv(config.AdminPasswordEnv, "")
	configuredPath := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  auth:
    enabled: true
    password_hash: "`+hash+`"
deployer:
  socket: /tmp/wafd-validate-configured.sock
logd:
  socket: /tmp/wafd-validate-configured-events.sock
`)
	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"validate", "--config", configuredPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run validate with configured hash: %v", err)
	}
	if strings.Contains(stdout.String(), hash) || strings.Contains(stdout.String(), "password_hash") {
		t.Fatalf("summary leaked configured password hash: %s", stdout.String())
	}

	invalidHashPath := writeValidateConfig(t, `
control:
  listen: 127.0.0.1:19443
  auth:
    enabled: true
    password_hash: "not-a-valid-argon2-hash"
deployer:
  socket: /tmp/wafd-validate-invalid-hash.sock
logd:
  socket: /tmp/wafd-validate-invalid-hash-events.sock
`)
	stdout.Reset()
	stderr.Reset()
	err = run([]string{"validate", "--config", invalidHashPath}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "password_hash") {
		t.Fatalf("invalid hash error = %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want empty for invalid hash", stdout.String())
	}
}

func TestValidateCommandOutputIsSingleJSONObject(t *testing.T) {
	t.Parallel()

	path := writeValidateConfig(t, "{}\n")
	var stdout, stderr bytes.Buffer
	if err := runValidate([]string{"--config", path}, &stdout, &stderr); err != nil {
		t.Fatalf("runValidate: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(stdout.Bytes()))
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode summary: %v", err)
	}
	if value["valid"] != true {
		t.Fatalf("valid = %#v, want true", value["valid"])
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout has trailing JSON content: %v", err)
	}
}
