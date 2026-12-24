package siteconfig_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/siteconfig"
)

func TestParseRequestHeadersAndClientMaxBodySize(t *testing.T) {
	t.Parallel()

	const baseJSON = `{
	  "host": "shop.example",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`
	base, err := siteconfig.Parse([]byte(baseJSON))
	if err != nil {
		t.Fatalf("Parse base: %v", err)
	}
	if base.RequestHeaders != nil || base.ClientMaxBodySize != nil {
		t.Fatalf("omitted options were set: %+v", base)
	}
	baseCanonical, err := base.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON base: %v", err)
	}
	for _, forbidden := range []string{`"request_headers"`, `"client_max_body_size"`} {
		if bytes.Contains(baseCanonical, []byte(forbidden)) {
			t.Fatalf("base canonical JSON unexpectedly contains %s: %s", forbidden, baseCanonical)
		}
	}

	const explicitJSON = `{
	  "host": "shop.example",
	  "request_headers": [
	    {"name": " X-Custom ", "value": " $remote_addr "},
	    {"name": "X-Empty", "value": ""}
	  ],
	  "client_max_body_size": 0,
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`
	explicit, err := siteconfig.Parse([]byte(explicitJSON))
	if err != nil {
		t.Fatalf("Parse explicit options: %v", err)
	}
	if explicit.RequestHeaders == nil || len(*explicit.RequestHeaders) != 2 {
		t.Fatalf("request_headers = %+v", explicit.RequestHeaders)
	}
	if (*explicit.RequestHeaders)[0] != (domain.RequestHeader{
		Name: "X-Custom", Value: "$remote_addr",
	}) {
		t.Fatalf("normalized header = %+v", (*explicit.RequestHeaders)[0])
	}
	if explicit.ClientMaxBodySize == nil || *explicit.ClientMaxBodySize != 0 {
		t.Fatalf("client_max_body_size = %v", explicit.ClientMaxBodySize)
	}
	canonical, err := explicit.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON explicit: %v", err)
	}
	for _, want := range []string{
		`"request_headers":[{"name":"X-Custom","value":"$remote_addr"},{"name":"X-Empty","value":""}]`,
		`"client_max_body_size":0`,
	} {
		if !bytes.Contains(canonical, []byte(want)) {
			t.Fatalf("canonical JSON missing %s: %s", want, canonical)
		}
	}
	roundTrip, err := siteconfig.Parse(canonical)
	if err != nil {
		t.Fatalf("Parse canonical: %v", err)
	}
	roundCanonical, err := roundTrip.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON roundtrip: %v", err)
	}
	if !bytes.Equal(canonical, roundCanonical) {
		t.Fatalf("canonical JSON changed on roundtrip:\n%s\n%s", canonical, roundCanonical)
	}

	const emptyJSON = `{
	  "host": "shop.example",
	  "request_headers": [],
	  "client_max_body_size": 1073741824,
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`
	empty, err := siteconfig.Parse([]byte(emptyJSON))
	if err != nil {
		t.Fatalf("Parse explicit empty headers: %v", err)
	}
	if empty.RequestHeaders == nil || len(*empty.RequestHeaders) != 0 {
		t.Fatalf("explicit empty request_headers = %#v", empty.RequestHeaders)
	}
	if empty.ClientMaxBodySize == nil || *empty.ClientMaxBodySize != domain.MaxClientMaxBodySizeBytes {
		t.Fatalf("max client_max_body_size = %v", empty.ClientMaxBodySize)
	}
	emptyCanonical, err := empty.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON empty: %v", err)
	}
	if !bytes.Contains(emptyCanonical, []byte(`"request_headers":[]`)) {
		t.Fatalf("explicit empty request headers were not encoded: %s", emptyCanonical)
	}
}

func TestParseRejectsInvalidRequestHeadersAndClientMaxBodySize(t *testing.T) {
	t.Parallel()

	build := func(headers, bodySize string) string {
		return fmt.Sprintf(`{
		  "host": "shop.example",
		  "request_headers": %s,
		  "client_max_body_size": %s,
		  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
		}`, headers, bodySize)
	}
	tooMany := make([]string, 0, domain.MaxRequestHeaders+1)
	for i := 0; i < domain.MaxRequestHeaders+1; i++ {
		tooMany = append(tooMany, fmt.Sprintf(`{"name":"X-H%d","value":"v"}`, i))
	}
	tooManyJSON := "[" + strings.Join(tooMany, ",") + "]"

	tests := []struct {
		name    string
		headers string
		size    string
		want    string
	}{
		{
			name:    "reserved host",
			headers: `[{"name":"Host","value":"evil.example"}]`,
			size:    "0",
			want:    "reserved",
		},
		{
			name:    "duplicate case insensitive",
			headers: `[{"name":"X-Test","value":"a"},{"name":"x-test","value":"b"}]`,
			size:    "0",
			want:    "duplicate",
		},
		{
			name:    "invalid name",
			headers: `[{"name":"Bad Header","value":"x"}]`,
			size:    "0",
			want:    "valid HTTP header name",
		},
		{
			name:    "control byte in value",
			headers: `[{"name":"X-Test","value":"line1\nline2"}]`,
			size:    "0",
			want:    "control characters",
		},
		{
			name:    "too many headers",
			headers: tooManyJSON,
			size:    "0",
			want:    "at most",
		},
		{
			name:    "negative body size",
			headers: `[]`,
			size:    "-1",
			want:    "client_max_body_size",
		},
		{
			name:    "too large body size",
			headers: `[]`,
			size:    fmt.Sprintf("%d", domain.MaxClientMaxBodySizeBytes+1),
			want:    "client_max_body_size",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := siteconfig.Parse([]byte(build(test.headers, test.size)))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Parse error = %v, want substring %q", err, test.want)
			}
		})
	}
}
