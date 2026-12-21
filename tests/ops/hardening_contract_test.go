package ops_test

import (
	"regexp"
	"strings"
	"testing"
)

func TestControlDefaultsAndSupplyChainPins(t *testing.T) {
	t.Parallel()

	entrypoint := readRepositoryFile(t, "docker/entrypoint.sh")
	for _, want := range []string{
		`control_listen="127.0.0.1:$REPLY"`,
		`parse_bool_env WAF_COOKIE_SECURE "${WAF_COOKIE_SECURE:-true}"`,
		`parse_bool_env WAF_CONTROL_ALLOW_INSECURE "${WAF_CONTROL_ALLOW_INSECURE:-false}"`,
		"allow_insecure: %s",
		"WAF_CONTROL_TRUSTED_PROXIES",
		"control_trusted_proxies",
		"WAF_LOG_MAX_DB_BYTES",
		"WAF_LOG_MAX_EVENT_ROWS",
		"WAF_EVENT_DATABASE",
		"WAF_AUDIT_RETENTION_DAYS",
		"WAF_AUDIT_MAX_ROWS",
		"WAF_SYSLOG_ENABLED",
		"WAF_SYSLOG_TRANSPORT",
		"WAF_SYSLOG_ADDRESS",
		"WAF_SYSLOG_SOURCE_EVENTS",
		"WAF_SYSLOG_SOURCE_AUDIT",
		"WAF_SYSLOG_SOURCE_OPS",
		"WAF_SYSLOG_OPS_MIN_LEVEL",
		"WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY",
		"render_syslog_yaml",
		"syslog_forward_ready",
		`readonly LOG_FORWARD_DIR="/run/waf-log"`,
	} {
		requireContains(t, entrypoint, want, "entrypoint")
	}

	compose := readRepositoryFile(t, "compose.yaml")
	for _, want := range []string{
		`WAF_CONTROL_TRUSTED_PROXIES: "${WAF_CONTROL_TRUSTED_PROXIES:-}"`,
		`WAF_CONTROL_ALLOW_INSECURE: "${WAF_CONTROL_ALLOW_INSECURE:-false}"`,
		`WAF_COOKIE_SECURE: "${WAF_COOKIE_SECURE:-true}"`,
		`WAF_AUDIT_MAX_ROWS: "${WAF_AUDIT_MAX_ROWS:-200000}"`,
		`WAF_LOG_MAX_EVENT_ROWS: "${WAF_LOG_MAX_EVENT_ROWS:-200000}"`,
		`WAF_EVENT_DATABASE: "${WAF_EVENT_DATABASE:-}"`,
		`WAF_SYSLOG_ENABLED: "${WAF_SYSLOG_ENABLED:-false}"`,
		`WAF_SYSLOG_TRANSPORT: "${WAF_SYSLOG_TRANSPORT:-}"`,
		`WAF_SYSLOG_ADDRESS: "${WAF_SYSLOG_ADDRESS:-}"`,
		`WAF_SYSLOG_SOURCE_EVENTS: "${WAF_SYSLOG_SOURCE_EVENTS:-true}"`,
		`WAF_SYSLOG_SOURCE_AUDIT: "${WAF_SYSLOG_SOURCE_AUDIT:-false}"`,
		`WAF_SYSLOG_SOURCE_OPS: "${WAF_SYSLOG_SOURCE_OPS:-false}"`,
		`WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY: "${WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY:-false}"`,
	} {
		requireContains(t, compose, want, "compose.yaml")
	}
	if strings.Contains(compose, "WAF_COOKIE_SECURE:-false") {
		t.Fatal("compose.yaml still defaults WAF_COOKIE_SECURE to false")
	}
	if strings.Contains(compose, "WAF_CONTROL_ALLOW_INSECURE:-true") {
		t.Fatal("compose.yaml must not default WAF_CONTROL_ALLOW_INSECURE to true")
	}

	dockerfile := readRepositoryFile(t, "docker/Dockerfile")
	for _, base := range []string{
		"node:24-trixie-slim@sha256:",
		"golang:1.26.12-trixie@sha256:",
		"debian:trixie-slim@sha256:",
	} {
		requireContains(t, dockerfile, base, "docker/Dockerfile")
	}

	usesPattern := regexp.MustCompile(`uses:\s+(\S+)`)
	shaPattern := regexp.MustCompile(`^[0-9a-f]{40}$`)
	for _, path := range []string{
		".github/workflows/ci.yml",
		".github/workflows/release.yml",
	} {
		content := readRepositoryFile(t, path)
		for _, match := range usesPattern.FindAllStringSubmatch(content, -1) {
			ref := match[1]
			at := strings.LastIndexByte(ref, '@')
			if at < 0 || !shaPattern.MatchString(ref[at+1:]) {
				t.Fatalf("%s contains an unpinned GitHub Action: %s", path, ref)
			}
		}
		requireContains(t, content, "govulncheck@v1.11.0", path)
		requireContains(t, content, "--require-govulncheck", path)
	}

	dependencyScript := readRepositoryFile(t, "scripts/check-dependencies.sh")
	requireContains(t, dependencyScript, "FAIL: govulncheck not installed", "check-dependencies.sh")
	requireContains(t, dependencyScript, "--allow-missing-govulncheck", "check-dependencies.sh")
}
