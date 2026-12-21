package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/domain"
)

const (
	// DefaultSyslogFacility is the RFC 5424 facility used when omitted.
	DefaultSyslogFacility = "local0"
	// DefaultSyslogMaxMessageBytes covers one 32 KiB event plus envelope/header.
	DefaultSyslogMaxMessageBytes = 33792
	// DefaultSyslogTimeout bounds dial, TLS handshake, and writes.
	DefaultSyslogTimeout = "5s"
	// DefaultSyslogQueueCapacity is the per-lane message bound.
	DefaultSyslogQueueCapacity = 2048
	// DefaultSyslogQueueMaxBytes is the per-lane byte bound.
	DefaultSyslogQueueMaxBytes = int64(8 << 20)
	// DefaultSyslogOpsMinLevel is the default operational log level filter.
	DefaultSyslogOpsMinLevel = "info"
	// DefaultSyslogNginxLogFile is the container NGINX error log path.
	DefaultSyslogNginxLogFile = "/etc/waf/nginx/error.log"
	// DefaultSyslogForwardSocket is the internal audit/ops ingest socket.
	DefaultSyslogForwardSocket = "/run/waf-log/forward.sock"
	// DefaultSyslogControlSocket is the local logd status/apply socket.
	DefaultSyslogControlSocket = "/run/waf-log/control.sock"

	MinSyslogMaxMessageBytes = 512
	MaxSyslogMaxMessageBytes = 65535
	MaxSyslogUDPMessageBytes = 65507
	MinSyslogQueueCapacity   = 1
	MaxSyslogQueueCapacity   = 65536
	MinSyslogQueueMaxBytes   = int64(64 << 10)
	MaxSyslogQueueMaxBytes   = int64(256 << 20)
	MinSyslogTimeout         = 100 * time.Millisecond
	MaxSyslogTimeout         = 30 * time.Second
	maxSyslogHostnameBytes   = 255
)

var syslogFacilities = map[string]int{
	"kern":     0,
	"user":     1,
	"mail":     2,
	"daemon":   3,
	"auth":     4,
	"syslog":   5,
	"lpr":      6,
	"news":     7,
	"uucp":     8,
	"cron":     9,
	"authpriv": 10,
	"ftp":      11,
	"local0":   16,
	"local1":   17,
	"local2":   18,
	"local3":   19,
	"local4":   20,
	"local5":   21,
	"local6":   22,
	"local7":   23,
}

var syslogOpsLevels = map[string]int{
	"debug": 0,
	"info":  1,
	"warn":  2,
	"error": 3,
}

// SyslogConfig configures remote syslog forwarding from wafd logd.
type SyslogConfig struct {
	Enabled         bool                `yaml:"enabled" json:"enabled"`
	Transport       string              `yaml:"transport" json:"transport"`
	Address         string              `yaml:"address" json:"address"`
	Facility        string              `yaml:"facility" json:"facility"`
	Hostname        string              `yaml:"hostname" json:"hostname"`
	MaxMessageBytes int                 `yaml:"max_message_bytes" json:"max_message_bytes"`
	Timeout         string              `yaml:"timeout" json:"timeout"`
	QueueCapacity   int                 `yaml:"queue_capacity" json:"queue_capacity"`
	QueueMaxBytes   int64               `yaml:"queue_max_bytes" json:"queue_max_bytes"`
	Sources         SyslogSourcesConfig `yaml:"sources" json:"sources"`
	TLS             SyslogTLSConfig     `yaml:"tls" json:"tls"`
}

// SyslogSourcesConfig controls which log classes are forwarded.
type SyslogSourcesConfig struct {
	Events bool            `yaml:"events" json:"events"`
	Audit  bool            `yaml:"audit" json:"audit"`
	Ops    SyslogOpsConfig `yaml:"ops" json:"ops"`
}

// SyslogOpsConfig controls operational log forwarding and its sub-sources.
type SyslogOpsConfig struct {
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	MinLevel     string `yaml:"min_level" json:"min_level"`
	WAFD         bool   `yaml:"wafd" json:"wafd"`
	Nginx        bool   `yaml:"nginx" json:"nginx"`
	Entrypoint   bool   `yaml:"entrypoint" json:"entrypoint"`
	NginxLogFile string `yaml:"nginx_log_file" json:"nginx_log_file"`
}

// SyslogTLSConfig configures outbound TLS for the syslog transport.
type SyslogTLSConfig struct {
	ServerName         string `yaml:"server_name" json:"server_name"`
	CAFile             string `yaml:"ca_file" json:"ca_file"`
	ClientCertFile     string `yaml:"client_cert_file" json:"client_cert_file"`
	ClientKeyFile      string `yaml:"client_key_file" json:"client_key_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify" json:"insecure_skip_verify"`
}

// DefaultSyslogConfig returns the default syslog configuration: disabled until
// a target is configured, with only WAF security events enabled once syslog
// itself is enabled.
func DefaultSyslogConfig() SyslogConfig {
	return SyslogConfig{
		Enabled:         false,
		Transport:       "",
		Address:         "",
		Facility:        DefaultSyslogFacility,
		Hostname:        "",
		MaxMessageBytes: DefaultSyslogMaxMessageBytes,
		Timeout:         DefaultSyslogTimeout,
		QueueCapacity:   DefaultSyslogQueueCapacity,
		QueueMaxBytes:   DefaultSyslogQueueMaxBytes,
		Sources: SyslogSourcesConfig{
			Events: true,
			Audit:  false,
			Ops: SyslogOpsConfig{
				Enabled:      false,
				MinLevel:     DefaultSyslogOpsMinLevel,
				WAFD:         true,
				Nginx:        true,
				Entrypoint:   true,
				NginxLogFile: DefaultSyslogNginxLogFile,
			},
		},
		TLS: SyslogTLSConfig{},
	}
}

// SyslogFacilityNumber maps an RFC 5424 facility name to its numeric code.
func SyslogFacilityNumber(name string) (int, bool) {
	value, ok := syslogFacilities[name]
	return value, ok
}

// SyslogOpsLevelRank maps an operational level to a monotonic filter rank.
func SyslogOpsLevelRank(level string) (int, bool) {
	rank, ok := syslogOpsLevels[level]
	return rank, ok
}

// TimeoutDuration parses the configured operational timeout.
func (c SyslogConfig) TimeoutDuration() (time.Duration, error) {
	value := strings.TrimSpace(c.Timeout)
	if value == "" {
		return 0, errors.New("syslog.timeout must not be empty")
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("syslog.timeout must be a Go duration: %w", err)
	}
	if duration < MinSyslogTimeout || duration > MaxSyslogTimeout {
		return 0, fmt.Errorf(
			"syslog.timeout must be between %s and %s",
			MinSyslogTimeout,
			MaxSyslogTimeout,
		)
	}
	return duration, nil
}

// Validate checks the complete syslog configuration without touching files or
// the network.
func (c SyslogConfig) Validate() error {
	if c.Transport != "" {
		switch c.Transport {
		case "udp", "tcp", "tls":
		default:
			return fmt.Errorf("syslog.transport must be udp, tcp, or tls")
		}
	}
	if c.Enabled {
		if c.Transport == "" {
			return errors.New("syslog.transport is required when syslog.enabled is true")
		}
		if c.Address == "" {
			return errors.New("syslog.address is required when syslog.enabled is true")
		}
	}
	if c.Address != "" {
		if _, err := NormalizeSyslogAddress(c.Address); err != nil {
			return fmt.Errorf("syslog.address: %w", err)
		}
	}
	if _, ok := SyslogFacilityNumber(c.Facility); !ok {
		return errors.New("syslog.facility must be a standard RFC 5424 facility name")
	}
	if err := validateSyslogHostname(c.Hostname); err != nil {
		return err
	}
	if c.MaxMessageBytes < MinSyslogMaxMessageBytes ||
		c.MaxMessageBytes > MaxSyslogMaxMessageBytes {
		return fmt.Errorf(
			"syslog.max_message_bytes must be between %d and %d",
			MinSyslogMaxMessageBytes,
			MaxSyslogMaxMessageBytes,
		)
	}
	if c.Transport == "udp" && c.MaxMessageBytes > MaxSyslogUDPMessageBytes {
		return fmt.Errorf(
			"syslog.max_message_bytes must not exceed %d for udp",
			MaxSyslogUDPMessageBytes,
		)
	}
	if _, err := c.TimeoutDuration(); err != nil {
		return err
	}
	if c.QueueCapacity < MinSyslogQueueCapacity ||
		c.QueueCapacity > MaxSyslogQueueCapacity {
		return fmt.Errorf(
			"syslog.queue_capacity must be between %d and %d",
			MinSyslogQueueCapacity,
			MaxSyslogQueueCapacity,
		)
	}
	if c.QueueMaxBytes < MinSyslogQueueMaxBytes ||
		c.QueueMaxBytes > MaxSyslogQueueMaxBytes {
		return fmt.Errorf(
			"syslog.queue_max_bytes must be between %d and %d",
			MinSyslogQueueMaxBytes,
			MaxSyslogQueueMaxBytes,
		)
	}
	if c.QueueMaxBytes < int64(c.MaxMessageBytes) {
		return errors.New("syslog.queue_max_bytes must be at least syslog.max_message_bytes")
	}
	if _, ok := SyslogOpsLevelRank(c.Sources.Ops.MinLevel); !ok {
		return errors.New("syslog.sources.ops.min_level must be debug, info, warn, or error")
	}
	if c.Sources.Ops.NginxLogFile != "" {
		if err := validateOptionalAbsoluteCleanPath(
			"syslog.sources.ops.nginx_log_file",
			c.Sources.Ops.NginxLogFile,
		); err != nil {
			return err
		}
	}
	if c.Sources.Ops.Enabled && c.Sources.Ops.Nginx && c.Sources.Ops.NginxLogFile == "" {
		return errors.New(
			"syslog.sources.ops.nginx_log_file is required when ops.nginx is enabled",
		)
	}
	if err := c.TLS.Validate(c.Transport); err != nil {
		return err
	}
	return nil
}

// Validate checks TLS fields and transport consistency.
func (t SyslogTLSConfig) Validate(transport string) error {
	hasTLSField := t.ServerName != "" ||
		t.CAFile != "" ||
		t.ClientCertFile != "" ||
		t.ClientKeyFile != "" ||
		t.InsecureSkipVerify
	if hasTLSField && transport != "tls" {
		return errors.New("syslog.tls fields require syslog.transport=tls")
	}
	if t.ServerName != "" {
		if _, err := domain.NormalizeHost(t.ServerName); err != nil {
			return fmt.Errorf("syslog.tls.server_name: %w", err)
		}
	}
	for field, value := range map[string]string{
		"syslog.tls.ca_file":          t.CAFile,
		"syslog.tls.client_cert_file": t.ClientCertFile,
		"syslog.tls.client_key_file":  t.ClientKeyFile,
	} {
		if err := validateOptionalAbsoluteCleanPath(field, value); err != nil {
			return err
		}
	}
	if (t.ClientCertFile == "") != (t.ClientKeyFile == "") {
		return errors.New(
			"syslog.tls.client_cert_file and syslog.tls.client_key_file must be set together",
		)
	}
	return nil
}

// NormalizeSyslogAddress validates a host:port target with an explicit port
// and returns its canonical form.
func NormalizeSyslogAddress(value string) (string, error) {
	if strings.TrimSpace(value) != value || value == "" {
		return "", errors.New("must be a host:port address")
	}
	if strings.ContainsAny(value, "\"'\\;{}#$") {
		return "", errors.New("contains unsupported characters")
	}
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", fmt.Errorf("must use host:port syntax: %w", err)
	}
	if host == "" {
		return "", errors.New("host must not be empty")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("port must be an integer between 1 and 65535")
	}
	normalizedHost, err := domain.NormalizeHost(host)
	if err != nil {
		return "", fmt.Errorf("host: %w", err)
	}
	if strings.HasPrefix(normalizedHost, "[") {
		return normalizedHost + ":" + strconv.Itoa(port), nil
	}
	return net.JoinHostPort(normalizedHost, strconv.Itoa(port)), nil
}

func validateSyslogHostname(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxSyslogHostnameBytes {
		return fmt.Errorf(
			"syslog.hostname must not exceed %d bytes",
			maxSyslogHostnameBytes,
		)
	}
	if !utf8.ValidString(value) {
		return errors.New("syslog.hostname must be valid UTF-8")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return errors.New("syslog.hostname must contain printable ASCII without whitespace")
		}
	}
	return nil
}
