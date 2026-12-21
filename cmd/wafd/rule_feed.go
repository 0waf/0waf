package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/0waf/0waf/internal/api"
	"github.com/0waf/0waf/internal/config"
	"github.com/0waf/0waf/internal/rulefeed"
)

const (
	defaultRuleFeedInterval = 24 * time.Hour
	minRuleFeedInterval     = time.Second
	maxRuleFeedInterval     = 7 * 24 * time.Hour
)

// buildRuleFeedOptions resolves the online rule feed configuration from the
// shared config file, environment overrides, and optional build-time defaults:
//
//	URL:             control.rule_feed.url / WAF_RULE_FEED_URL / built-in default
//	public key:      control.rule_feed.public_key / WAF_RULE_FEED_PUBLIC_KEY
//	additional keys: WAF_RULE_FEED_PUBLIC_KEYS="v1=<key>,v2=<key>"
//	key id:          control.rule_feed.key_id / WAF_RULE_FEED_KEY_ID
//	interval:        control.rule_feed.interval / WAF_RULE_FEED_INTERVAL (24h or off)
//	allow-insecure:  control.rule_feed.allow_insecure / WAF_RULE_FEED_ALLOW_INSECURE
//	bootstrap token: WAF_RULE_FEED_TOKEN (encrypted once into SQLite; never logged)
//
// Environment values override the config file. When no public key is
// configured or injected at build time, the online feed stays unavailable and
// verification fails closed with a clear error instead of skipping signatures.
func buildRuleFeedOptions(cfg config.Config) (api.RuleFeedOptions, error) {
	ruleCfg := cfg.Control.RuleFeed
	allowInsecure := ruleCfg.AllowInsecure
	if raw, ok := os.LookupEnv(config.RuleFeedAllowInsecureEnv); ok && strings.TrimSpace(raw) != "" {
		parsed, err := parseRuleFeedBool(raw)
		if err != nil {
			return api.RuleFeedOptions{}, fmt.Errorf("%s: %w", config.RuleFeedAllowInsecureEnv, err)
		}
		allowInsecure = parsed
	}

	defaultURL := strings.TrimSpace(ruleCfg.URL)
	if defaultURL == "" {
		defaultURL = config.DefaultRuleFeedURL
	}
	if raw, ok := os.LookupEnv(config.RuleFeedURLEnv); ok && strings.TrimSpace(raw) != "" {
		defaultURL = strings.TrimSpace(raw)
	}
	if defaultURL != "" {
		normalized, err := rulefeed.ValidateFeedURL(defaultURL, allowInsecure)
		if err != nil {
			return api.RuleFeedOptions{}, fmt.Errorf("rule feed URL: %w", err)
		}
		defaultURL = normalized
	}

	intervalValue := strings.TrimSpace(ruleCfg.Interval)
	if intervalValue == "" {
		intervalValue = defaultRuleFeedInterval.String()
	}
	if raw, ok := os.LookupEnv(config.RuleFeedIntervalEnv); ok && strings.TrimSpace(raw) != "" {
		intervalValue = strings.TrimSpace(raw)
	}
	interval, scheduleEnabled, err := parseRuleFeedInterval(intervalValue)
	if err != nil {
		return api.RuleFeedOptions{}, fmt.Errorf("%s: %w", config.RuleFeedIntervalEnv, err)
	}

	buildKeyID, buildKeySpec := rulefeed.BuildDefaultPublicKey()
	keyID := strings.TrimSpace(buildKeyID)
	if keyID == "" {
		keyID = "v1"
	}
	if strings.TrimSpace(ruleCfg.KeyID) != "" {
		keyID = strings.TrimSpace(ruleCfg.KeyID)
	}
	if raw := strings.TrimSpace(os.Getenv(config.RuleFeedKeyIDEnv)); raw != "" {
		keyID = raw
	}
	publicKeySpec := strings.TrimSpace(buildKeySpec)
	if strings.TrimSpace(ruleCfg.PublicKey) != "" {
		publicKeySpec = strings.TrimSpace(ruleCfg.PublicKey)
	}
	if raw := strings.TrimSpace(os.Getenv(config.RuleFeedPublicKeyEnv)); raw != "" {
		publicKeySpec = raw
	}

	publicKeys := make(map[string]ed25519.PublicKey)
	if publicKeySpec != "" {
		key, err := rulefeed.ParsePublicKey(publicKeySpec)
		if err != nil {
			return api.RuleFeedOptions{}, fmt.Errorf("rule feed public key: %w", err)
		}
		publicKeys[keyID] = key
	}
	if raw := strings.TrimSpace(os.Getenv(config.RuleFeedPublicKeysEnv)); raw != "" {
		for _, entry := range strings.Split(raw, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			parts := strings.SplitN(entry, "=", 2)
			if len(parts) != 2 {
				return api.RuleFeedOptions{}, fmt.Errorf(
					"%s must be a comma-separated list of key_id=public_key entries",
					config.RuleFeedPublicKeysEnv,
				)
			}
			entryKeyID := strings.TrimSpace(parts[0])
			entrySpec := strings.TrimSpace(parts[1])
			if entryKeyID == "" || entrySpec == "" || len(entryKeyID) > 128 {
				return api.RuleFeedOptions{}, fmt.Errorf(
					"%s contains an invalid key_id=public_key entry",
					config.RuleFeedPublicKeysEnv,
				)
			}
			key, err := rulefeed.ParsePublicKey(entrySpec)
			if err != nil {
				return api.RuleFeedOptions{}, fmt.Errorf(
					"rule feed public key %q: %w",
					entryKeyID,
					err,
				)
			}
			publicKeys[entryKeyID] = key
		}
	}

	return api.RuleFeedOptions{
		DefaultURL:      defaultURL,
		PublicKeys:      publicKeys,
		Interval:        interval,
		ScheduleEnabled: scheduleEnabled,
		AllowInsecure:   allowInsecure,
		BootstrapToken:  os.Getenv(config.RuleFeedTokenEnv),
	}, nil
}

func parseRuleFeedBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, errors.New("must be true or false")
	}
}

func parseRuleFeedInterval(raw string) (time.Duration, bool, error) {
	value := strings.TrimSpace(raw)
	switch strings.ToLower(value) {
	case "", "off", "disabled", "false", "0", "0s":
		return 0, false, nil
	}
	interval, err := time.ParseDuration(value)
	if err != nil || interval <= 0 {
		return 0, false, errors.New("interval must be a positive duration (for example 24h) or off")
	}
	if interval < minRuleFeedInterval {
		return 0, false, fmt.Errorf("interval must be at least %s", minRuleFeedInterval)
	}
	if interval > maxRuleFeedInterval {
		return 0, false, fmt.Errorf("interval must not exceed %s", maxRuleFeedInterval)
	}
	return interval, true, nil
}
