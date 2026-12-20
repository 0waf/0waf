package config

import (
	"strings"
	"testing"
)

func TestRuleFeedConfigDefaultsAndDecode(t *testing.T) {
	t.Parallel()
	cfg := Default()
	if cfg.Control.RuleFeed.URL != "" ||
		cfg.Control.RuleFeed.PublicKey != "" ||
		cfg.Control.RuleFeed.KeyID != "" ||
		cfg.Control.RuleFeed.Interval != "24h" ||
		cfg.Control.RuleFeed.AllowInsecure {
		t.Fatalf("rule feed defaults = %+v", cfg.Control.RuleFeed)
	}
	decoded, err := decode(strings.NewReader(`
control:
  listen: 127.0.0.1:18443
  database: /tmp/control.db
  rule_feed:
    url: https://rules.example.com/api/v1/feed/latest
    public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    key_id: prod-v1
    interval: 1h
    allow_insecure: true
deployer:
  socket: /tmp/deployer.sock
logd:
  socket: /tmp/events.sock
`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := decoded.Control.RuleFeed
	if got.URL != "https://rules.example.com/api/v1/feed/latest" ||
		got.PublicKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ||
		got.KeyID != "prod-v1" || got.Interval != "1h" ||
		!got.AllowInsecure {
		t.Fatalf("decoded rule feed = %+v", got)
	}
}

func TestRuleFeedConfigValidation(t *testing.T) {
	t.Parallel()
	valid := []string{"24h", "1h", "168h", "off", "disabled", "0"}
	for _, interval := range valid {
		cfg := Default()
		cfg.Control.RuleFeed.Interval = interval
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate interval %q: %v", interval, err)
		}
	}
	invalid := []string{"nope", "-1h", "0.1s", "24x"}
	for _, interval := range invalid {
		cfg := Default()
		cfg.Control.RuleFeed.Interval = interval
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate accepted invalid interval %q", interval)
		}
	}
	cfg := Default()
	cfg.Control.RuleFeed.KeyID = "bad key"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted key_id with whitespace")
	}
	cfg = Default()
	cfg.Control.RuleFeed.KeyID = strings.Repeat("k", 129)
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted overlong key_id")
	}
	cfg = Default()
	cfg.Control.RuleFeed.URL = "https://" + strings.Repeat("a", 4090)
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted overlong rule feed URL")
	}
}
