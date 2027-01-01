package feedback

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/logd"
)

func TestBuildExcludesHostAndRedactsEncodedSecrets(t *testing.T) {
	offset := int64(12)
	event := logd.Event{
		EventID:         "evt_private_id",
		RequestID:       "req_private_id",
		SiteID:          "site_private",
		Host:            "internal.example",
		Method:          "GET",
		Path:            "/items?token=legacy-secret",
		TrustedClientIP: "203.0.113.9",
		Action:          "block",
		WouldBlock:      true,
		Status:          403,
		Stage:           "waf_vuln",
		RuleID:          "custom.fp",
		Family:          "sqli",
		Field:           "query",
		Confidence:      "high",
		Hits: []logd.Hit{{
			RuleID:      "custom.fp",
			Family:      "sqli",
			Confidence:  "high",
			Field:       "query",
			Stage:       "waf_vuln",
			Offset:      &offset,
			MatchedText: "Bearer actual-secret and password=body-secret",
		}},
		Request: &logd.Request{
			Host:        "internal.example",
			ClientIP:    "203.0.113.9",
			Method:      "GET",
			Path:        "/items?token=legacy-secret",
			Query:       url.QueryEscape("token=secret-value&q=keep"),
			BodyExcerpt: `"api_key":"secret-value","q":"keep"`,
			BodyBytes:   321,
			Headers: []logd.RequestHeader{
				{Name: "Authorization", Value: "Bearer header-secret"},
				{Name: "Cookie", Value: "sid=session-secret"},
			},
		},
	}
	payload := Build(event, "security@example.com")
	data, digest, err := CanonicalPayload(payload)
	if err != nil {
		t.Fatalf("CanonicalPayload: %v", err)
	}
	if len(digest) != 64 {
		t.Fatalf("digest = %q", digest)
	}
	encoded := string(data)
	for _, forbidden := range []string{
		"internal.example",
		"203.0.113.9",
		"site_private",
		"evt_private_id",
		"req_private_id",
		"legacy-secret",
		"secret-value",
		"actual-secret",
		"body-secret",
		"header-secret",
		"session-secret",
		`"host":`,
		`"headers":`,
	} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("feedback payload leaked %q: %s", forbidden, encoded)
		}
	}
	if payload.Request.Query != "[REDACTED]" {
		t.Fatalf("encoded query = %q, want full redaction", payload.Request.Query)
	}
	if !strings.Contains(payload.Request.BodyExcerpt, `"q":"keep"`) {
		t.Fatalf("ordinary body content was lost: %q", payload.Request.BodyExcerpt)
	}
	if payload.ContactEmail != "security@example.com" {
		t.Fatalf("email = %q", payload.ContactEmail)
	}
}

func TestNewClientRejectsUnsafeEndpointAndTruncatesUTF8(t *testing.T) {
	if _, err := NewClient("http://feedback.example.com/api/v1/feedback", nil, time.Second); err == nil {
		t.Fatal("non-loopback HTTP feedback endpoint was accepted")
	}
	if _, err := NewClient("https://user:password@feedback.example.com/api", nil, time.Second); err == nil {
		t.Fatal("feedback endpoint with credentials was accepted")
	}
	if _, err := NewClient("https://feedback.example.com/api?token=secret", nil, time.Second); err == nil {
		t.Fatal("feedback endpoint with query was accepted")
	}
	value := strings.Repeat("界", 100)
	truncated := truncateUTF8(value, 10)
	if len(truncated) > 10 || !strings.HasPrefix(value, truncated) {
		t.Fatalf("UTF-8 truncation produced invalid prefix of %d bytes", len(truncated))
	}
}

func TestEligibilityRequiresRuleContextAndRejectsAllowlistBypass(t *testing.T) {
	base := logd.Event{Action: "block", RuleID: "r1", Stage: "waf_vuln"}
	if !Eligible(base) {
		t.Fatal("rule event should be eligible")
	}
	allowlist := base
	allowlist.Stage = "allowlist"
	if Eligible(allowlist) {
		t.Fatal("allowlist bypass must not be eligible")
	}
	noRule := logd.Event{Action: "block", Stage: "waf_vuln"}
	if Eligible(noRule) {
		t.Fatal("event without rule context must not be eligible")
	}
}
