package config

import (
	"strings"
	"testing"
)

func TestSyslogDefaultsAndYAMLDefaults(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.Syslog.Enabled ||
		cfg.Syslog.Transport != "" ||
		cfg.Syslog.Address != "" ||
		cfg.Syslog.Facility != "local0" ||
		cfg.Syslog.MaxMessageBytes != 33792 ||
		cfg.Syslog.Timeout != "5s" ||
		cfg.Syslog.QueueCapacity != 2048 ||
		cfg.Syslog.QueueMaxBytes != 8<<20 {
		t.Fatalf("unexpected syslog defaults: %+v", cfg.Syslog)
	}
	if !cfg.Syslog.Sources.Events ||
		cfg.Syslog.Sources.Audit ||
		cfg.Syslog.Sources.Ops.Enabled ||
		!cfg.Syslog.Sources.Ops.WAFD ||
		!cfg.Syslog.Sources.Ops.Nginx ||
		!cfg.Syslog.Sources.Ops.Entrypoint ||
		cfg.Syslog.Sources.Ops.MinLevel != "info" ||
		cfg.Syslog.Sources.Ops.NginxLogFile != "/etc/waf/nginx/error.log" ||
		cfg.Syslog.TLS.InsecureSkipVerify {
		t.Fatalf("unexpected syslog source defaults: %+v", cfg.Syslog.Sources)
	}

	decoded, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:8443
  database: /tmp/control.db
deployer:
  socket: /tmp/deployer.sock
  artifacts_root: /tmp/artifacts
logd:
  socket: /tmp/events.sock
  forward_socket: /tmp/forward.sock
  control_socket: /tmp/control.sock
syslog:
  enabled: true
  transport: tcp
  address: siem.example:514
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !decoded.Syslog.Sources.Events ||
		decoded.Syslog.Sources.Audit ||
		decoded.Syslog.Sources.Ops.Enabled {
		t.Fatalf("omitted source switches did not keep defaults: %+v", decoded.Syslog.Sources)
	}
}

func TestSyslogValidation(t *testing.T) {
	t.Parallel()

	valid := DefaultSyslogConfig()
	valid.Enabled = true
	valid.Transport = "tcp"
	valid.Address = "siem.example:514"
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid tcp config rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*SyslogConfig)
		want   string
	}{
		{
			name:   "missing transport",
			mutate: func(c *SyslogConfig) { c.Transport = "" },
			want:   "transport is required",
		},
		{
			name:   "missing address",
			mutate: func(c *SyslogConfig) { c.Address = "" },
			want:   "address is required",
		},
		{
			name:   "bad transport",
			mutate: func(c *SyslogConfig) { c.Transport = "http" },
			want:   "transport must be",
		},
		{
			name:   "address missing port",
			mutate: func(c *SyslogConfig) { c.Address = "siem.example" },
			want:   "host:port",
		},
		{
			name:   "bad port",
			mutate: func(c *SyslogConfig) { c.Address = "siem.example:99999" },
			want:   "port must be",
		},
		{
			name:   "bad facility",
			mutate: func(c *SyslogConfig) { c.Facility = "custom" },
			want:   "facility",
		},
		{
			name:   "bad hostname",
			mutate: func(c *SyslogConfig) { c.Hostname = "bad host" },
			want:   "hostname",
		},
		{
			name:   "message too small",
			mutate: func(c *SyslogConfig) { c.MaxMessageBytes = 100 },
			want:   "max_message_bytes",
		},
		{
			name: "udp too large",
			mutate: func(c *SyslogConfig) {
				c.Transport = "udp"
				c.MaxMessageBytes = 65535
			},
			want: "udp",
		},
		{
			name: "bad timeout",
			mutate: func(c *SyslogConfig) {
				c.Timeout = "2m"
			},
			want: "timeout",
		},
		{
			name: "bad queue",
			mutate: func(c *SyslogConfig) {
				c.QueueCapacity = 0
			},
			want: "queue_capacity",
		},
		{
			name: "queue max too small",
			mutate: func(c *SyslogConfig) {
				c.QueueMaxBytes = 1024
			},
			want: "queue_max_bytes",
		},
		{
			name: "bad ops level",
			mutate: func(c *SyslogConfig) {
				c.Sources.Ops.MinLevel = "trace"
			},
			want: "min_level",
		},
		{
			name: "tls field without tls transport",
			mutate: func(c *SyslogConfig) {
				c.TLS.CAFile = "/tmp/ca.pem"
			},
			want: "require syslog.transport=tls",
		},
		{
			name: "insecure skip without tls",
			mutate: func(c *SyslogConfig) {
				c.TLS.InsecureSkipVerify = true
			},
			want: "require syslog.transport=tls",
		},
		{
			name: "tls client cert without key",
			mutate: func(c *SyslogConfig) {
				c.Transport = "tls"
				c.TLS.ClientCertFile = "/tmp/client.crt"
			},
			want: "must be set together",
		},
		{
			name: "tls relative ca path",
			mutate: func(c *SyslogConfig) {
				c.Transport = "tls"
				c.TLS.CAFile = "ca.pem"
			},
			want: "absolute path",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := valid
			test.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate error = %v, want substring %q", err, test.want)
			}
		})
	}

	tlsCfg := valid
	tlsCfg.Transport = "tls"
	tlsCfg.Address = "[::1]:6514"
	tlsCfg.TLS.InsecureSkipVerify = true
	if err := tlsCfg.Validate(); err != nil {
		t.Fatalf("TLS config with insecure skip rejected: %v", err)
	}
	normalized, err := NormalizeSyslogAddress("127.0.0.1:6514")
	if err != nil || normalized != "127.0.0.1:6514" {
		t.Fatalf("NormalizeSyslogAddress = %q, %v", normalized, err)
	}
}
