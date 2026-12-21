package syslogfwd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/config"
)

const maxTLSMaterialBytes = 1 << 20

type transportRuntime struct {
	cfg       config.SyslogConfig
	header    headerConfig
	address   string
	timeout   time.Duration
	tlsConfig *tls.Config
}

// ValidateRuntimeConfig validates static config and loads TLS material when
// forwarding is enabled. It does not open any network connection.
func ValidateRuntimeConfig(cfg config.SyslogConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	_, err := resolveTransport(cfg)
	return err
}

func resolveTransport(cfg config.SyslogConfig) (transportRuntime, error) {
	header, err := resolveHeader(cfg)
	if err != nil {
		return transportRuntime{}, err
	}
	timeout, err := cfg.TimeoutDuration()
	if err != nil {
		return transportRuntime{}, err
	}
	address := cfg.Address
	if address != "" {
		address, err = config.NormalizeSyslogAddress(address)
		if err != nil {
			return transportRuntime{}, fmt.Errorf("syslog.address: %w", err)
		}
	}
	rt := transportRuntime{
		cfg:     cfg,
		header:  header,
		address: address,
		timeout: timeout,
	}
	if !cfg.Enabled || cfg.Transport != "tls" {
		return rt, nil
	}
	tlsConfig, err := buildTLSConfig(cfg, address)
	if err != nil {
		return transportRuntime{}, err
	}
	rt.tlsConfig = tlsConfig
	return rt, nil
}

func buildTLSConfig(
	cfg config.SyslogConfig,
	address string,
) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("derive syslog TLS server name: %w", err)
	}
	serverName := cfg.TLS.ServerName
	if serverName == "" {
		serverName = host
	} else {
		serverName = unbracketHost(serverName)
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: cfg.TLS.InsecureSkipVerify,
	}
	if cfg.TLS.CAFile != "" {
		pemBytes, err := readTLSFile(cfg.TLS.CAFile, false)
		if err != nil {
			return nil, fmt.Errorf("syslog.tls.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("syslog.tls.ca_file contains no usable CA certificates")
		}
		tlsConfig.RootCAs = pool
	}
	if cfg.TLS.ClientCertFile != "" {
		if _, err := readTLSFile(cfg.TLS.ClientCertFile, false); err != nil {
			return nil, fmt.Errorf("syslog.tls.client_cert_file: %w", err)
		}
		if _, err := readTLSFile(cfg.TLS.ClientKeyFile, true); err != nil {
			return nil, fmt.Errorf("syslog.tls.client_key_file: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(
			cfg.TLS.ClientCertFile,
			cfg.TLS.ClientKeyFile,
		)
		if err != nil {
			return nil, fmt.Errorf("load syslog TLS client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	return tlsConfig, nil
}

func unbracketHost(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return host
}

func readTLSFile(path string, secret bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("TLS file must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("TLS file must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > maxTLSMaterialBytes {
		return nil, fmt.Errorf(
			"TLS file size must be between 1 and %d bytes",
			maxTLSMaterialBytes,
		)
	}
	if secret {
		mode := info.Mode().Perm()
		if mode&^os.FileMode(0o640) != 0 || mode&0o400 == 0 {
			return nil, errors.New(
				"TLS private key permissions must be at most 0640 and owner-readable",
			)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func dialSyslog(ctx context.Context, rt transportRuntime) (net.Conn, error) {
	if rt.address == "" {
		return nil, errors.New("syslog address is not configured")
	}
	dialer := &net.Dialer{Timeout: rt.timeout}
	switch rt.cfg.Transport {
	case "udp", "tcp":
		return dialer.DialContext(ctx, rt.cfg.Transport, rt.address)
	case "tls":
		conn, err := dialer.DialContext(ctx, "tcp", rt.address)
		if err != nil {
			return nil, err
		}
		if rt.tlsConfig == nil {
			_ = conn.Close()
			return nil, errors.New("syslog TLS configuration is unavailable")
		}
		handshakeCtx, cancel := context.WithTimeout(ctx, rt.timeout)
		defer cancel()
		if deadline, ok := handshakeCtx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		tlsConn := tls.Client(conn, rt.tlsConfig.Clone())
		if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS handshake: %w", err)
		}
		_ = conn.SetDeadline(time.Time{})
		return tlsConn, nil
	default:
		return nil, fmt.Errorf("unsupported syslog transport %q", rt.cfg.Transport)
	}
}

func writeSyslogMessage(
	conn net.Conn,
	transport string,
	message []byte,
	timeout time.Duration,
) error {
	if timeout <= 0 {
		timeout = 100 * time.Millisecond
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	wire := message
	if transport == "tcp" || transport == "tls" {
		wire = make([]byte, len(message)+1)
		copy(wire, message)
		wire[len(message)] = '\n'
	}
	written := 0
	for written < len(wire) {
		n, err := conn.Write(wire[written:])
		if err != nil {
			return err
		}
		if n <= 0 {
			return errors.New("short syslog write")
		}
		written += n
	}
	return nil
}

func writeTimeoutFor(
	rt transportRuntime,
	ctx context.Context,
) time.Duration {
	timeout := rt.timeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	return timeout
}

func sanitizePathForLog(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}
