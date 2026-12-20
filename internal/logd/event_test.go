package logd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type invalidEventCase struct {
	name    string
	mutate  func(map[string]any)
	wantSub string
}

func runInvalidEventCases(t *testing.T, tests []invalidEventCase) {
	t.Helper()
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			event := eventMap("evt_schema")
			test.mutate(event)
			data, err := json.Marshal(event)
			if err != nil {
				t.Fatalf("marshal event: %v", err)
			}
			_, err = DecodeEvent(data, DecodeOptions{})
			if err == nil || !strings.Contains(err.Error(), test.wantSub) {
				t.Fatalf("error = %v, want substring %q", err, test.wantSub)
			}
		})
	}
}

func TestDecodeEventAcceptsValidSchema(t *testing.T) {
	data, err := json.Marshal(eventMap("evt_schema"))
	if err != nil {
		t.Fatalf("marshal valid event: %v", err)
	}
	if _, err := DecodeEvent(data, DecodeOptions{}); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
}

func TestDecodeEventRejectsInvalidEnvelope(t *testing.T) {
	runInvalidEventCases(t, []invalidEventCase{
		{
			name: "missing event id",
			mutate: func(event map[string]any) {
				delete(event, "event_id")
			},
			wantSub: "event_id is required",
		},
		{
			name: "unsafe event id",
			mutate: func(event map[string]any) {
				event["event_id"] = "../evt"
			},
			wantSub: "event_id contains an unsupported character",
		},
		{
			name: "wrong schema version",
			mutate: func(event map[string]any) {
				event["schema_version"] = 2
			},
			wantSub: "schema_version must be 1",
		},
		{
			name: "bad timestamp",
			mutate: func(event map[string]any) {
				event["ts"] = "yesterday"
			},
			wantSub: "ts must be RFC3339",
		},
		{
			name: "bad action",
			mutate: func(event map[string]any) {
				event["action"] = "delete_database"
			},
			wantSub: "unsupported action",
		},
		{
			name: "legacy observe action",
			mutate: func(event map[string]any) {
				event["action"] = "observe"
			},
			wantSub: "unsupported action",
		},
		{
			name: "bad status",
			mutate: func(event map[string]any) {
				event["status"] = 700
			},
			wantSub: "status must be 0 or between",
		},
		{
			name: "bad confidence",
			mutate: func(event map[string]any) {
				event["confidence"] = "certain"
			},
			wantSub: "unsupported confidence",
		},
		{
			name: "unknown top-level field",
			mutate: func(event map[string]any) {
				event["surprise"] = true
			},
			wantSub: "unknown field",
		},
		{
			name: "removed deployment id",
			mutate: func(event map[string]any) {
				event["deployment_id"] = "dep_legacy"
			},
			wantSub: "unknown field",
		},
		{
			name: "removed request sample",
			mutate: func(event map[string]any) {
				event["request_sample"] = "GET / HTTP/1.1"
			},
			wantSub: "unknown field",
		},
		{
			name: "negative byte counter",
			mutate: func(event map[string]any) {
				event["bytes_inspected"] = -1
			},
			wantSub: "bytes_inspected must be between",
		},
		{
			name: "bad client ip",
			mutate: func(event map[string]any) {
				event["trusted_client_ip"] = "not-an-ip"
			},
			wantSub: "trusted_client_ip must be an IP address",
		},
		{
			name: "client ip zone",
			mutate: func(event map[string]any) {
				event["trusted_client_ip"] = "fe80::1%eth0"
			},
			wantSub: "trusted_client_ip must be an IP address",
		},
	})
}

func TestDecodeEventRejectsInvalidRequestEvidence(t *testing.T) {
	runInvalidEventCases(t, []invalidEventCase{
		{
			name: "unknown request field",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{
					"method":   "GET",
					"surprise": true,
				}
			},
			wantSub: "unknown field",
		},
		{
			name: "unknown request header field",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{
					"headers": []any{map[string]any{
						"name":  "Host",
						"value": "example.test",
						"extra": true,
					}},
				}
			},
			wantSub: "unknown field",
		},
		{
			name: "query exceeds bound",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{
					"query": strings.Repeat("q", MaxRequestQueryBytes+1),
				}
			},
			wantSub: "request.query exceeds",
		},
		{
			name: "too many request headers",
			mutate: func(event map[string]any) {
				headers := make([]any, MaxRequestHeaders+1)
				for i := range headers {
					headers[i] = map[string]any{"name": "X-Test", "value": "v"}
				}
				event["request"] = map[string]any{"headers": headers}
			},
			wantSub: "request.headers must contain at most",
		},
		{
			name: "request headers exceed total bytes",
			mutate: func(event map[string]any) {
				headers := make([]any, 10)
				for i := range headers {
					headers[i] = map[string]any{
						"name":  "X-Test",
						"value": strings.Repeat("v", MaxRequestHeaderValueBytes),
					}
				}
				event["request"] = map[string]any{"headers": headers}
			},
			wantSub: "request.headers exceed",
		},
		{
			name: "invalid request header name",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{
					"headers": []any{map[string]any{
						"name":  "Bad Header",
						"value": "v",
					}},
				}
			},
			wantSub: "request.headers[0].name contains an unsupported character",
		},
		{
			name: "negative content length",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{"content_length": -1}
			},
			wantSub: "request.content_length must be between",
		},
		{
			name: "negative body bytes",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{"body_bytes": -1}
			},
			wantSub: "request.body_bytes must be between",
		},
		{
			name: "body excerpt exceeds bound",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{
					"body_excerpt": strings.Repeat("b", MaxRequestBodyExcerptBytes+1),
				}
			},
			wantSub: "request.body_excerpt exceeds",
		},
		{
			name: "bad request client ip",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{"client_ip": "not-an-ip"}
			},
			wantSub: "request.client_ip must be an IP address",
		},
		{
			name: "bad request country",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{"country": "sg"}
			},
			wantSub: "request.country must be a two-letter uppercase code",
		},
		{
			name: "body truncated must be bool",
			mutate: func(event map[string]any) {
				event["request"] = map[string]any{"body_truncated": "yes"}
			},
			wantSub: "cannot unmarshal",
		},
	})
}

func TestDecodeEventRejectsInvalidHits(t *testing.T) {
	runInvalidEventCases(t, []invalidEventCase{
		{
			name: "unknown hit field",
			mutate: func(event map[string]any) {
				event["hits"] = []any{
					map[string]any{
						"rule_id": "r1",
						"extra":   "not allowed",
					},
				}
			},
			wantSub: "unknown field",
		},
		{
			name: "too many hits",
			mutate: func(event map[string]any) {
				hits := make([]any, MaxHits+1)
				for i := range hits {
					hits[i] = map[string]any{"rule_id": "r"}
				}
				event["hits"] = hits
			},
			wantSub: "hits must contain at most",
		},
		{
			name: "matched text exceeds bound",
			mutate: func(event map[string]any) {
				event["hits"] = []any{map[string]any{
					"rule_id":      "r1",
					"matched_text": strings.Repeat("m", MaxMatchedTextBytes+1),
				}}
			},
			wantSub: "hits[0]: matched_text exceeds",
		},
		{
			name: "negative hit offset",
			mutate: func(event map[string]any) {
				event["hits"] = []any{map[string]any{
					"rule_id": "r1",
					"offset":  -1,
				}}
			},
			wantSub: "hits[0]: offset must be between",
		},
	})
}

func TestDecodeEventRejectsOversizedAndTrailingData(t *testing.T) {
	oversized := bytes.Repeat([]byte{'x'}, MaxEventBytes+1)
	if _, err := DecodeEvent(oversized, DecodeOptions{}); !errors.Is(err, ErrOversized) {
		t.Fatalf("oversized error = %v, want ErrOversized", err)
	}

	data := mustEventJSON(t, testEvent("evt_trailing"))
	if _, err := DecodeEvent(append(data, []byte(` {}`)...), DecodeOptions{}); err == nil {
		t.Fatal("trailing JSON value was accepted")
	}

	if _, err := DecodeEvent(nil, DecodeOptions{}); err == nil {
		t.Fatal("empty event was accepted")
	}

	invalidUTF8 := []byte(`{"schema_version":1,"event_id":"evt_utf8","ts":"2026-12-14T10:00:00Z","site_id":"site_a","action":"allow","decision_reason":"` + "\xff" + `"}`)
	if _, err := DecodeEvent(invalidUTF8, DecodeOptions{}); err == nil ||
		!strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("invalid UTF-8 event error = %v", err)
	}
}

func TestDecodeEventRequestEvidenceAndRedaction(t *testing.T) {
	contentLength := int64(1234)
	offset := int64(42)
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"

	event := testEvent("evt_evidence")
	event.Path = "/legacy?token=PATH_SECRET&x=1"
	event.Hits = []Hit{{
		RuleID:      "sqli.union",
		Family:      "sqli",
		Confidence:  "high",
		Field:       "query",
		Stage:       "waf_common",
		DecodePath:  []string{"url"},
		Offset:      &offset,
		MatchedText: "1 union select password=BODY_PASSWORD Bearer HIT_SECRET " + jwt,
	}}
	event.Request = &Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "POST",
		Host:          "shop.example",
		Path:          "/api/login",
		Query:         "x=1%20union%20select%20x&token=QUERY_SECRET&password=PASS_SECRET&q=keep",
		UserAgent:     "evidence-agent/1",
		Referer:       "https://example.test/ref?token=REF_SECRET&view=1",
		ContentType:   "application/x-www-form-urlencoded",
		ContentLength: &contentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		Headers: []RequestHeader{
			{Name: "Host", Value: "shop.example"},
			{Name: "User-Agent", Value: "evidence-agent/1"},
			{Name: "Accept", Value: "*/*"},
			{Name: "Referer", Value: "https://example.test/ref?token=REF_SECRET&view=1"},
			{Name: "Authorization", Value: "Bearer AUTH_SECRET"},
			{Name: "Cookie", Value: "sid=COOKIE_SECRET"},
			{Name: "X-Api-Key", Value: "API_SECRET"},
			{Name: "X-Auth-Token", Value: "AUTH_TOKEN_SECRET"},
		},
		BodyExcerpt: "user=bob&password=BODY_PASSWORD&q=union%20select&token=BODY_TOKEN&note=" +
			"Authorization: Bearer BODY_BEARER " + pem,
		BodyBytes:     1234,
		BodyTruncated: true,
	}

	data := mustEventJSON(t, event)
	decoded, err := DecodeEvent(data, DecodeOptions{StoreRequestSamples: false})
	if err != nil {
		t.Fatalf("DecodeEvent with samples disabled: %v", err)
	}
	if decoded.Request == nil {
		t.Fatal("request context was dropped")
	}
	req := decoded.Request
	if req.Scheme != "https" || req.HTTPVersion != "1.1" ||
		req.Method != "POST" || req.Host != "shop.example" ||
		req.Path != "/api/login" || req.UserAgent != "evidence-agent/1" ||
		req.ContentType != "application/x-www-form-urlencoded" ||
		req.ContentLength == nil || *req.ContentLength != 1234 ||
		req.ClientIP != "203.0.113.9" || req.Country != "SG" ||
		req.BodyBytes != 1234 || !req.BodyTruncated {
		t.Fatalf("request summary = %+v", req)
	}
	if req.BodyExcerpt != "" {
		t.Fatalf("disabled request body excerpt = %q, want empty", req.BodyExcerpt)
	}
	if strings.Contains(req.Query, "QUERY_SECRET") ||
		strings.Contains(req.Query, "PASS_SECRET") ||
		!strings.Contains(req.Query, "token=[REDACTED]") ||
		!strings.Contains(req.Query, "password=[REDACTED]") ||
		!strings.Contains(req.Query, "x=1%20union%20select%20x") ||
		!strings.Contains(req.Query, "q=keep") {
		t.Fatalf("request query redaction = %q", req.Query)
	}
	if strings.Contains(req.Referer, "REF_SECRET") ||
		!strings.Contains(req.Referer, "token=[REDACTED]") ||
		!strings.Contains(req.Referer, "view=1") {
		t.Fatalf("request referer redaction = %q", req.Referer)
	}

	for _, header := range req.Headers {
		switch strings.ToLower(header.Name) {
		case "authorization", "cookie", "x-api-key", "x-auth-token":
			t.Fatalf("sensitive header was retained: %+v", header)
		}
		if strings.Contains(header.Value, "SECRET") {
			t.Fatalf("header value retained secret: %+v", header)
		}
	}
	if len(req.Headers) != 4 {
		t.Fatalf("safe request headers = %+v, want 4", req.Headers)
	}
	hit := decoded.Hits[0]
	if hit.Offset == nil || *hit.Offset != 42 {
		t.Fatalf("hit offset = %v, want 42", hit.Offset)
	}
	if strings.Contains(hit.MatchedText, "BODY_PASSWORD") ||
		strings.Contains(hit.MatchedText, "HIT_SECRET") ||
		strings.Contains(hit.MatchedText, jwt) ||
		!strings.Contains(hit.MatchedText, "union select") ||
		!strings.Contains(hit.MatchedText, "password=[REDACTED]") ||
		!strings.Contains(hit.MatchedText, "Bearer [REDACTED]") {
		t.Fatalf("hit matched_text redaction = %q", hit.MatchedText)
	}
	if strings.Contains(decoded.Path, "PATH_SECRET") ||
		!strings.Contains(decoded.Path, "token=[REDACTED]") {
		t.Fatalf("legacy path redaction = %q", decoded.Path)
	}

	enabled, err := DecodeEvent(data, DecodeOptions{
		StoreRequestSamples:   true,
		MaxRequestSampleBytes: 64,
	})
	if err != nil {
		t.Fatalf("DecodeEvent with samples enabled: %v", err)
	}
	if enabled.Request == nil {
		t.Fatal("request context missing with samples enabled")
	}
	excerpt := enabled.Request.BodyExcerpt
	if excerpt == "" || len(excerpt) > 64 {
		t.Fatalf("body excerpt length = %d, want 1..64: %q", len(excerpt), excerpt)
	}
	for _, secret := range []string{
		"BODY_PASSWORD", "BODY_TOKEN", "BODY_BEARER", "BEGIN RSA PRIVATE KEY",
	} {
		if strings.Contains(excerpt, secret) {
			t.Fatalf("body excerpt retained %q: %q", secret, excerpt)
		}
	}
	if !enabled.Request.BodyTruncated {
		t.Fatal("sample-policy body truncation was not reflected in body_truncated")
	}
	if !strings.Contains(excerpt, "user=bob") ||
		!strings.Contains(excerpt, "password=[REDACTED]") {
		t.Fatalf("body excerpt lost safe context: %q", excerpt)
	}
}

func TestOldEventsWithoutEvidenceStillDecode(t *testing.T) {
	data := []byte(`{
		"schema_version": 1,
		"event_id": "evt_old",
		"ts": "2026-12-14T10:00:00Z",
		"site_id": "site_a",
		"action": "block",
		"stage": "waf_common",
		"rule_id": "r1",
		"hits": [{"rule_id":"r1","family":"sqli","confidence":"high","field":"query","stage":"waf_common","decode_path":["url"]}]
	}`)
	event, err := DecodeEvent(data, DecodeOptions{})
	if err != nil {
		t.Fatalf("old event decode: %v", err)
	}
	if event.Request != nil {
		t.Fatalf("old event request = %+v, want nil", event.Request)
	}
	if len(event.Hits) != 1 || event.Hits[0].Offset != nil ||
		event.Hits[0].MatchedText != "" {
		t.Fatalf("old event hits = %+v", event.Hits)
	}
}

func TestDecodeEventWorstCaseEvidenceFitsCeiling(t *testing.T) {
	contentLength := int64(8192)
	offset := int64(17)
	event := testEvent("evt_worst_case")
	event.Request = &Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "POST",
		Host:          "shop.example",
		Path:          "/api/login",
		Query:         "x=1&token=[REDACTED]&q=keep",
		UserAgent:     strings.Repeat("a", 128),
		Referer:       "https://example.test/ref",
		ContentType:   "application/json",
		ContentLength: &contentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		BodyExcerpt:   strings.Repeat("b", 1024),
		BodyBytes:     8192,
		BodyTruncated: true,
	}
	for i := 0; i < MaxHits; i++ {
		event.Hits = append(event.Hits, Hit{
			RuleID:      "rule.evidence",
			Family:      "sqli",
			Confidence:  "high",
			Field:       "body",
			Stage:       "waf_common",
			DecodePath:  []string{"url"},
			Offset:      &offset,
			MatchedText: strings.Repeat("c", 180),
		})
	}
	data := mustEventJSON(t, event)
	if len(data) <= 16<<10 || len(data) > MaxEventBytes {
		t.Fatalf("worst-case event size = %d, want between 16 KiB and 32 KiB", len(data))
	}
	decoded, err := DecodeEvent(data, DecodeOptions{StoreRequestSamples: true})
	if err != nil {
		t.Fatalf("worst-case event decode: %v", err)
	}
	if decoded.Request == nil || len(decoded.Hits) != MaxHits ||
		decoded.Hits[63].Offset == nil || *decoded.Hits[63].Offset != 17 ||
		len(decoded.Hits[63].MatchedText) != 180 {
		t.Fatalf("worst-case event evidence was not preserved")
	}
}

func TestDecodeEventRedactionExpansionRemainsBounded(t *testing.T) {
	offset := int64(4)
	contentLength := int64(1024)
	event := testEvent("evt_redaction_expansion")
	event.Request = &Request{
		Scheme:        "https",
		HTTPVersion:   "1.1",
		Method:        "POST",
		Host:          "shop.example",
		Path:          "/" + strings.Repeat("p", 512),
		Query:         strings.Repeat("token=a&", 60),
		UserAgent:     strings.Repeat("token=a&", 16),
		Referer:       strings.Repeat("token=a&", 20),
		ContentType:   "application/json",
		ContentLength: &contentLength,
		ClientIP:      "203.0.113.9",
		Country:       "SG",
		BodyExcerpt:   strings.Repeat("token=a&", 80),
		BodyBytes:     1024,
	}
	for i := 0; i < 8; i++ {
		event.Request.Headers = append(event.Request.Headers, RequestHeader{
			Name:  "X-Safe-Header",
			Value: strings.Repeat("token=a&", 8),
		})
	}
	for i := 0; i < MaxHits; i++ {
		event.Hits = append(event.Hits, Hit{
			RuleID:      "rule.redact",
			Family:      "sqli",
			Confidence:  "high",
			Field:       "query",
			Stage:       "waf_common",
			Offset:      &offset,
			MatchedText: strings.Repeat("token=a&", 16),
		})
	}
	data := mustEventJSON(t, event)
	if len(data) > MaxEventBytes {
		t.Fatalf("input event is already %d bytes, above %d", len(data), MaxEventBytes)
	}
	decoded, err := DecodeEvent(data, DecodeOptions{StoreRequestSamples: true})
	if err != nil {
		t.Fatalf("DecodeEvent: %v", err)
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("marshal decoded event: %v", err)
	}
	if len(encoded) > MaxEventBytes {
		t.Fatalf("redacted event grew to %d bytes, above %d", len(encoded), MaxEventBytes)
	}
	if strings.Contains(string(encoded), "token=a") {
		t.Fatalf("redacted event retained token value: %s", encoded)
	}
	if len(decoded.Request.Query) > MaxRequestQueryBytes ||
		len(decoded.Request.BodyExcerpt) > MaxRequestBodyExcerptBytes ||
		len(decoded.Request.UserAgent) > MaxRequestUserAgentBytes ||
		len(decoded.Request.Referer) > MaxRequestRefererBytes {
		t.Fatalf("redacted request field exceeded schema bound: %+v", decoded.Request)
	}
	for _, hit := range decoded.Hits {
		if len(hit.MatchedText) > MaxMatchedTextBytes {
			t.Fatalf("redacted matched_text length = %d", len(hit.MatchedText))
		}
	}
}

func TestRedactQueryAndSensitiveTextPatterns(t *testing.T) {
	query := RedactQuery("password=hunter2&q=union%20select&api_key=k&x=1&sid=s&q2=keep")
	for _, secret := range []string{"hunter2", "api_key=k", "sid=s"} {
		if strings.Contains(query, secret) {
			t.Fatalf("query redaction retained %q: %q", secret, query)
		}
	}
	for _, keep := range []string{"q=union%20select", "x=1", "q2=keep"} {
		if !strings.Contains(query, keep) {
			t.Fatalf("query redaction lost %q: %q", keep, query)
		}
	}

	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nline1\nline2\n-----END RSA PRIVATE KEY-----"
	text := "Authorization: Bearer header-secret\n" +
		"Basic dXNlcjpwYXNz\n" + jwt + "\n" + pem + "\n" +
		`{"password":"json-secret"}` + " password='single-secret' " +
		"1' union select password from users " +
		"q=union%20select&token=query-secret"
	redacted := RedactSensitiveText(RedactQuerySecrets(text))
	for _, secret := range []string{
		"header-secret", "dXNlcjpwYXNz", jwt, "line1", "line2",
		"json-secret", "single-secret", "query-secret",
	} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("text redaction retained %q: %q", secret, redacted)
		}
	}
	for _, keep := range []string{
		"Authorization: [REDACTED]", "Basic [REDACTED]",
		"1' union select password from users",
		"q=union%20select",
	} {
		if !strings.Contains(redacted, keep) {
			t.Fatalf("text redaction lost %q: %q", keep, redacted)
		}
	}
}

func TestRedactHeaderLinesSupportsHTTPTokenHeaderNames(t *testing.T) {
	redacted := RedactSensitiveText(
		"X-Auth_Token: underscore-secret\n" +
			"X-Custom.Auth~Key: token-secret\n" +
			"X-Normal_Name: keep-visible\n",
	)
	for _, secret := range []string{"underscore-secret", "token-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("header redaction retained %q: %q", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "X-Normal_Name: keep-visible") {
		t.Fatalf("header redaction changed an ordinary header: %q", redacted)
	}
	if !isHTTPHeaderName("X-Auth_Token") {
		t.Fatal("RFC token header name with underscore was rejected")
	}
	if isHTTPHeaderName("Bad Header") {
		t.Fatal("header name with space was accepted")
	}
}

func TestRedactQuotedHeadersUsesSingleSensitiveNameSource(t *testing.T) {
	redacted := RedactSensitiveText(
		`{"X-Custom-Auth":"quoted-secret","X-Normal":"keep","X-Session-Key":"session-secret"}`,
	)
	for _, secret := range []string{"quoted-secret", "session-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("quoted header redaction retained %q: %q", secret, redacted)
		}
	}
	if !strings.Contains(redacted, `"X-Normal":"keep"`) {
		t.Fatalf("quoted header redaction changed an ordinary key: %q", redacted)
	}
}

func TestRequestBodyExcerptPolicyAndRedaction(t *testing.T) {
	event := testEvent("evt_body_excerpt")
	event.Path = "/login?token=abc&user=bob"
	event.Request = &Request{
		Path:  "/login?token=abc&user=bob",
		Query: "token=abc&user=bob",
		BodyExcerpt: "user=bob&password=hunter2&token=abc&note=keep\n" +
			"Cookie: sid=secret-cookie\n" +
			"Authorization: Bearer secret-token\n" +
			"Set-Cookie: session=secret-session; Path=/\n" +
			"X-Trace: keep-me",
	}
	data := mustEventJSON(t, event)

	disabled, err := DecodeEvent(data, DecodeOptions{StoreRequestSamples: false})
	if err != nil {
		t.Fatalf("decode with samples disabled: %v", err)
	}
	if disabled.Request == nil {
		t.Fatal("request context was dropped")
	}
	if disabled.Request.BodyExcerpt != "" {
		t.Fatalf("disabled body excerpt = %q, want empty", disabled.Request.BodyExcerpt)
	}
	if disabled.Path != "/login?token=[REDACTED]&user=bob" {
		t.Fatalf("disabled path = %q", disabled.Path)
	}
	if disabled.Request.Query != "token=[REDACTED]&user=bob" {
		t.Fatalf("disabled request query = %q", disabled.Request.Query)
	}

	enabled, err := DecodeEvent(data, DecodeOptions{
		StoreRequestSamples:   true,
		MaxRequestSampleBytes: 512,
	})
	if err != nil {
		t.Fatalf("decode with samples enabled: %v", err)
	}
	if enabled.Request == nil {
		t.Fatal("request context was dropped with samples enabled")
	}
	excerpt := enabled.Request.BodyExcerpt
	if len(excerpt) > 512 {
		t.Fatalf("body excerpt length = %d, want <= 512", len(excerpt))
	}
	for _, secret := range []string{
		"abc", "hunter2", "secret-cookie", "secret-token", "secret-session",
	} {
		if strings.Contains(excerpt, secret) {
			t.Fatalf("body excerpt retained secret %q: %q", secret, excerpt)
		}
	}
	for _, keep := range []string{
		"user=bob", "note=keep", "X-Trace: keep-me", "Cookie: [REDACTED]",
		"Authorization: [REDACTED]", "Set-Cookie: [REDACTED]",
	} {
		if !strings.Contains(excerpt, keep) {
			t.Fatalf("body excerpt missing %q: %q", keep, excerpt)
		}
	}
}

func TestRequestBodyExcerptIsBounded(t *testing.T) {
	event := testEvent("evt_long_body_excerpt")
	event.Request = &Request{
		BodyExcerpt: strings.Repeat("a", MaxRequestBodyExcerptBytes),
	}
	data := mustEventJSON(t, event)
	if len(data) > MaxEventBytes {
		t.Fatalf("test event is %d bytes, above %d", len(data), MaxEventBytes)
	}

	decoded, err := DecodeEvent(data, DecodeOptions{
		StoreRequestSamples:   true,
		MaxRequestSampleBytes: 1024,
	})
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decoded.Request == nil {
		t.Fatal("request context was dropped")
	}
	if len(decoded.Request.BodyExcerpt) != 1024 {
		t.Fatalf("body excerpt length = %d, want 1024", len(decoded.Request.BodyExcerpt))
	}
	if !decoded.Request.BodyTruncated {
		t.Fatal("truncated body excerpt was not reflected in body_truncated")
	}

	decoded, err = DecodeEvent(data, DecodeOptions{
		StoreRequestSamples:   true,
		MaxRequestSampleBytes: MaxRequestSampleBytes * 4,
	})
	if err != nil {
		t.Fatalf("decode with oversized limit: %v", err)
	}
	if decoded.Request == nil {
		t.Fatal("request context was dropped with oversized limit")
	}
	if len(decoded.Request.BodyExcerpt) != MaxRequestBodyExcerptBytes {
		t.Fatalf("clamped body excerpt length = %d, want %d",
			len(decoded.Request.BodyExcerpt), MaxRequestBodyExcerptBytes)
	}
}

func TestRedactEvidenceTextHandlesJSONAndEncodedQueryKeys(t *testing.T) {
	sample := `{"Cookie":"sid=secret","Authorization":"Bearer token","X":"keep"}` +
		" https://example.test/?to%6Ben=abc&user=bob#frag"
	redacted := RedactEvidenceText(sample)
	for _, secret := range []string{"sid=secret", "Bearer token", "token=abc", "to%6Ben=abc"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted evidence retained %q: %q", secret, redacted)
		}
	}
	for _, keep := range []string{`"X":"keep"`, "user=bob", "#frag", "[REDACTED]"} {
		if !strings.Contains(redacted, keep) {
			t.Fatalf("redacted evidence missing %q: %q", keep, redacted)
		}
	}
}

func eventMap(id string) map[string]any {
	event := testEvent(id)
	return map[string]any{
		"schema_version":    event.SchemaVersion,
		"event_id":          event.EventID,
		"ts":                event.Timestamp,
		"event_type":        event.EventType,
		"request_id":        event.RequestID,
		"site_id":           event.SiteID,
		"policy_revision":   event.PolicyRevision,
		"pack_id":           event.PackID,
		"action":            event.Action,
		"status":            event.Status,
		"stage":             event.Stage,
		"rule_id":           event.RuleID,
		"family":            event.Family,
		"field":             event.Field,
		"confidence":        event.Confidence,
		"bytes_inspected":   event.BytesInspected,
		"body_window_bytes": event.BodyWindowBytes,
		"decision_reason":   event.DecisionReason,
	}
}
