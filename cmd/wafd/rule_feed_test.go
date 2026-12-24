package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/config"
)

func clearRuleFeedEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		config.RuleFeedURLEnv,
		config.RuleFeedTokenEnv,
		config.RuleFeedPublicKeyEnv,
		config.RuleFeedPublicKeysEnv,
		config.RuleFeedKeyIDEnv,
		config.RuleFeedIntervalEnv,
		config.RuleFeedAllowInsecureEnv,
	} {
		t.Setenv(name, "")
	}
}

func testPublicKeyHex(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return hex.EncodeToString(pub)
}

func TestBuildRuleFeedOptionsDefaultsAndEnvOverrides(t *testing.T) {
	clearRuleFeedEnv(t)
	options, err := buildRuleFeedOptions(config.Default())
	if err != nil {
		t.Fatalf("buildRuleFeedOptions defaults: %v", err)
	}
	if options.DefaultURL != config.DefaultRuleFeedURL || len(options.PublicKeys) != 0 ||
		options.Interval != 24*time.Hour || !options.ScheduleEnabled ||
		options.AllowInsecure || options.BootstrapToken != "" {
		t.Fatalf("default rule feed options = %+v", options)
	}

	keyHex := testPublicKeyHex(t)
	secondKeyHex := testPublicKeyHex(t)
	t.Setenv(config.RuleFeedURLEnv, "https://rules.example.com/api/v1/feed/latest")
	t.Setenv(config.RuleFeedPublicKeyEnv, keyHex)
	t.Setenv(config.RuleFeedKeyIDEnv, "prod-v2")
	t.Setenv(config.RuleFeedIntervalEnv, "2h")
	t.Setenv(config.RuleFeedAllowInsecureEnv, "false")
	t.Setenv(config.RuleFeedTokenEnv, "wrm_live_env_token_4321")
	t.Setenv(config.RuleFeedPublicKeysEnv, "prod-v1="+secondKeyHex)

	options, err = buildRuleFeedOptions(config.Default())
	if err != nil {
		t.Fatalf("buildRuleFeedOptions env: %v", err)
	}
	if options.DefaultURL != "https://rules.example.com/api/v1/feed/latest" ||
		options.Interval != 2*time.Hour || !options.ScheduleEnabled ||
		options.AllowInsecure ||
		len(options.PublicKeys) != 2 ||
		len(options.PublicKeys["prod-v2"]) != ed25519.PublicKeySize ||
		len(options.PublicKeys["prod-v1"]) != ed25519.PublicKeySize ||
		options.BootstrapToken != "wrm_live_env_token_4321" {
		t.Fatalf("env rule feed options = %+v", options)
	}

	t.Setenv(config.RuleFeedIntervalEnv, "off")
	options, err = buildRuleFeedOptions(config.Default())
	if err != nil {
		t.Fatalf("buildRuleFeedOptions off: %v", err)
	}
	if options.Interval != 0 || options.ScheduleEnabled {
		t.Fatalf("disabled interval options = %+v", options)
	}

	t.Setenv(config.RuleFeedAllowInsecureEnv, "true")
	t.Setenv(config.RuleFeedURLEnv, "http://127.0.0.1:19090/feed")
	if _, err := buildRuleFeedOptions(config.Default()); err != nil {
		t.Fatalf("loopback HTTP with allow-insecure rejected: %v", err)
	}
}

func TestBuildRuleFeedOptionsRejectsInvalidValues(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "http public URL",
			env: map[string]string{
				config.RuleFeedURLEnv:           "http://rules.example.com/feed",
				config.RuleFeedAllowInsecureEnv: "true",
			},
			want: "URL",
		},
		{
			name: "invalid interval",
			env:  map[string]string{config.RuleFeedIntervalEnv: "soon"},
			want: "interval",
		},
		{
			name: "too short interval",
			env:  map[string]string{config.RuleFeedIntervalEnv: "10ms"},
			want: "interval",
		},
		{
			name: "too long interval",
			env:  map[string]string{config.RuleFeedIntervalEnv: "200h"},
			want: "interval",
		},
		{
			name: "invalid public key",
			env:  map[string]string{config.RuleFeedPublicKeyEnv: "not-a-public-key"},
			want: "public key",
		},
		{
			name: "invalid boolean",
			env:  map[string]string{config.RuleFeedAllowInsecureEnv: "sometimes"},
			want: config.RuleFeedAllowInsecureEnv,
		},
		{
			name: "invalid multi key entry",
			env:  map[string]string{config.RuleFeedPublicKeysEnv: "missing-separator"},
			want: config.RuleFeedPublicKeysEnv,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			clearRuleFeedEnv(t)
			for key, value := range tc.env {
				t.Setenv(key, value)
			}
			_, err := buildRuleFeedOptions(config.Default())
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("buildRuleFeedOptions error = %v, want substring %q", err, tc.want)
			}
			if spec := tc.env[config.RuleFeedPublicKeyEnv]; spec != "" && strings.Contains(err.Error(), spec) {
				t.Fatalf("error leaked public key material: %v", err)
			}
		})
	}
}

func TestBuildRuleFeedOptionsConfigFileValues(t *testing.T) {
	clearRuleFeedEnv(t)
	cfg := config.Default()
	keyHex := testPublicKeyHex(t)
	cfg.Control.RuleFeed.URL = "https://config.example.com/feed"
	cfg.Control.RuleFeed.PublicKey = keyHex
	cfg.Control.RuleFeed.KeyID = "config-key"
	cfg.Control.RuleFeed.Interval = "3h"
	cfg.Control.RuleFeed.AllowInsecure = false
	options, err := buildRuleFeedOptions(cfg)
	if err != nil {
		t.Fatalf("buildRuleFeedOptions config: %v", err)
	}
	if options.DefaultURL != "https://config.example.com/feed" ||
		options.Interval != 3*time.Hour || len(options.PublicKeys) != 1 ||
		len(options.PublicKeys["config-key"]) != ed25519.PublicKeySize {
		t.Fatalf("config rule feed options = %+v", options)
	}
}
