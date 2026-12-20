package wafeval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	rules "github.com/0waf/0waf/pkg/rulecatalog"
)

func sampleRule() rules.CustomRule {
	return rules.CustomRule{
		ID:             "custom.eval",
		Family:         rules.FamilySQLi,
		Confidence:     rules.ConfidenceHigh,
		Matcher:        rules.MatcherRegex,
		Patterns:       []string{`union\s+select`},
		Keys:           []string{},
		Fields:         []rules.Field{rules.FieldQuery},
		Status:         418,
		DefaultEnabled: false,
		DefaultMode:    rules.RuleModeBlock,
	}
}

func fakeWAFEval(t *testing.T, stdout string, exit int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "waf-eval")
	script := fmt.Sprintf(
		"#!/bin/sh\nprintf '%%s\\n' '%s'\nexit %d\n",
		strings.ReplaceAll(stdout, "'", `'\''`),
		exit,
	)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake waf-eval: %v", err)
	}
	return path
}

func TestParseRequestAndBuildTestPack(t *testing.T) {
	t.Parallel()

	parsed, err := ParseRawHTTPRequest(
		"POST /search?q=union%20select HTTP/1.1\r\nHost: example.com\r\n\r\npayload",
	)
	if err != nil {
		t.Fatalf("ParseRawHTTPRequest: %v", err)
	}
	requestFile := string(BuildRequestFile(parsed))
	for _, want := range []string{
		"site_id: rule_test\n",
		"method: POST\n",
		"target: /search?q=union%20select\n",
		"header: Host: example.com\n",
		"\n\npayload",
	} {
		if !strings.Contains(requestFile, want) {
			t.Fatalf("request file missing %q:\n%s", want, requestFile)
		}
	}

	packBytes, err := BuildTestPack(sampleRule(), time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildTestPack: %v", err)
	}
	if !bytes.HasPrefix(packBytes, []byte("WAF_PACK")) {
		t.Fatalf("test pack does not start with WAF_PACK magic")
	}
	if _, err := BuildTestPack(rules.CustomRule{}, time.Now()); err == nil {
		t.Fatal("BuildTestPack accepted an empty rule")
	}
}

func TestValidateRuleAndTestRuleWithFakeWAFEval(t *testing.T) {
	t.Parallel()

	decision := `{"ok":true,"action":"block","status":418,"stage":7,"would_block":1,"internal_error":0,"allowlisted":0,"bypass_mask":0,"rule_id":"custom.eval","family":"sqli","field":"query","confidence":2,"confidence_name":"high","offset":3,"bytes_inspected":20,"bytes_forwarded_before_block":0,"decode_path":["url"]}`
	script := fakeWAFEval(t, decision, 3)
	rule := sampleRule()
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

	if err := ValidateRule(context.Background(), script, rule, now); err != nil {
		t.Fatalf("ValidateRule: %v", err)
	}
	result, err := TestRule(
		context.Background(),
		script,
		rule,
		"GET /?q=union%20select HTTP/1.1\r\nHost: example.com\r\n\r\n",
		now,
	)
	if err != nil {
		t.Fatalf("TestRule: %v", err)
	}
	if !result.Matched || result.RuleID != rule.ID ||
		result.Decision.Action != "block" || result.Decision.Status != 418 {
		t.Fatalf("TestRule result = %+v", result)
	}

	rejecting := fakeWAFEval(t, `{"ok":false,"error":"vendor pattern rejected"}`, 2)
	if err := ValidateRule(context.Background(), rejecting, rule, now); err == nil ||
		!strings.Contains(err.Error(), "vendor pattern rejected") {
		t.Fatalf("ValidateRule error = %v, want engine rejection", err)
	}

	missing := filepath.Join(t.TempDir(), "missing-waf-eval")
	if err := ValidateRule(context.Background(), missing, rule, now); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing binary error = %v, want ErrUnavailable", err)
	}
	if _, err := TestRule(context.Background(), script, rule, "not-http", now); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid request error = %v, want ErrInvalidRequest", err)
	}
}

func realWAFEvalPath(t *testing.T) string {
	t.Helper()

	if dir := strings.TrimSpace(os.Getenv("LIBWAF_TOOLS_DIR")); dir != "" {
		binary := filepath.Join(dir, "waf-eval")
		if err := Available(binary); err != nil {
			t.Fatalf("LIBWAF_TOOLS_DIR waf-eval is unavailable: %v", err)
		}
		return binary
	}

	binary, err := exec.LookPath("waf-eval")
	if err != nil {
		t.Skip("waf-eval not found; set LIBWAF_TOOLS_DIR to the fixed 0waf/libwaf-tools directory")
	}
	if err := Available(binary); err != nil {
		t.Fatalf("waf-eval in PATH is unusable: %v", err)
	}
	return binary
}

func TestRealWAFEvalSingleCustomRule(t *testing.T) {
	t.Parallel()

	binary := realWAFEvalPath(t)
	rule := sampleRule()
	rule.DefaultEnabled = true
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

	if err := ValidateRule(context.Background(), binary, rule, now); err != nil {
		t.Fatalf("ValidateRule real waf-eval: %v", err)
	}
	result, err := TestRule(
		context.Background(),
		binary,
		rule,
		"GET /?q=union%20select HTTP/1.1\r\nHost: example.com\r\n\r\n",
		now,
	)
	if err != nil {
		t.Fatalf("TestRule real waf-eval: %v", err)
	}
	if !result.Matched || result.Decision.RuleID != rule.ID ||
		result.Decision.Action != "block" || result.Decision.Status != 418 ||
		result.Decision.Stage != 7 || result.Decision.Field != "query" {
		t.Fatalf("real waf-eval decision = %+v", result)
	}
	observeRule := rule
	observeRule.DefaultMode = rules.RuleModeObserve
	observed, err := TestRule(
		context.Background(),
		binary,
		observeRule,
		"GET /?q=union%20select HTTP/1.1\r\nHost: example.com\r\n\r\n",
		now,
	)
	if err != nil {
		t.Fatalf("TestRule observe rule: %v", err)
	}
	if !observed.Matched || observed.Decision.RuleID != rule.ID ||
		observed.Decision.Action != "allow" || observed.Decision.Status != 0 {
		t.Fatalf("real waf-eval observe decision = %+v", observed)
	}
	safe, err := TestRule(
		context.Background(),
		binary,
		rule,
		"GET /?q=hello HTTP/1.1\r\nHost: example.com\r\n\r\n",
		now,
	)
	if err != nil {
		t.Fatalf("TestRule safe request: %v", err)
	}
	if safe.Matched {
		t.Fatalf("safe request matched unexpectedly: %+v", safe)
	}
}
