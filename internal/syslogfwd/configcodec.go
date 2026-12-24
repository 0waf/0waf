package syslogfwd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/pkg/jsonstrict"
)

// DecodeConfig strictly decodes a complete SyslogConfig JSON object, applying
// shared defaults for omitted fields and enforcing static validation.
func DecodeConfig(data []byte) (config.SyslogConfig, error) {
	cfg := config.DefaultSyslogConfig()
	if err := jsonstrict.Decode(data, &cfg); err != nil {
		return config.SyslogConfig{}, fmt.Errorf("decode syslog config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return config.SyslogConfig{}, err
	}
	return cfg, nil
}

// EncodeConfig validates and returns deterministic canonical config JSON and
// its SHA-256 hex digest.
func EncodeConfig(cfg config.SyslogConfig) ([]byte, string, error) {
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return nil, "", fmt.Errorf("encode syslog config: %w", err)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// ConfigSHA256 returns the canonical configuration digest.
func ConfigSHA256(cfg config.SyslogConfig) string {
	data, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
