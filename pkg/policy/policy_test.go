package policy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCustomRuleReferenceIDBounds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		length  int
		wantErr bool
	}{
		{name: "rule limit", length: MaxRuleIDBytes},
		{name: "between limits", length: MaxRuleIDBytes + 1},
		{name: "custom rule limit", length: MaxCustomRuleIDBytes},
		{name: "above custom rule limit", length: MaxCustomRuleIDBytes + 1, wantErr: true},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ruleID := strings.Repeat("r", test.length)
			raw := fmt.Sprintf(
				`{"waf":{"vuln":{"custom_rules":[{"rule_id":%q,"enabled":true,"mode":"block"}]}}}`,
				ruleID,
			)
			_, err := Parse([]byte(raw))
			if test.wantErr && err == nil {
				t.Fatalf("Parse accepted %d-byte custom rule reference", test.length)
			}
			if !test.wantErr && err != nil {
				t.Fatalf("Parse rejected %d-byte custom rule reference: %v", test.length, err)
			}
		})
	}
}

const defaultCanonicalJSON = `{"schema_version":1,"mode":"observe","fail_mode":"open","allowlist":{"enabled":false,"rules":[]},"http":{"enabled":false,"allowed_methods":["GET","HEAD","POST"],"max_url_bytes":8192,"max_header_count":100,"max_header_bytes":65536,"max_body_bytes":16777216,"max_upload_bytes":16777216,"allowed_content_types":[]},"exceptions":{"enabled":false,"rules":[]},"geo":{"enabled":false,"mode":"block","countries":[],"unknown":"allow"},"cc":{"enabled":false,"rules":[]},"waf":{"common":{"enabled":true,"block_level":"medium","family_overrides":{}},"vuln":{"enabled":true,"family_overrides":{},"rule_overrides":{}},"body":{"mode":"stream","window_bytes":65536,"overlap_bytes":4096,"stream_limit":16777216,"stream_forward":false,"overflow":"block"}}}`

const defaultSHA256 = "2eeb6ba226855fa5ad1eebb0ae92ff5a2d29d7bf2c614bed7b19cd8108601b17"

func TestDefaultsAndCanonicalHash(t *testing.T) {
	t.Parallel()

	doc := Default()
	if doc.SchemaVersion != 1 ||
		doc.Mode != ModeObserve ||
		doc.FailMode != FailModeOpen ||
		doc.Allowlist.Enabled ||
		doc.Allowlist.Rules == nil ||
		len(doc.Allowlist.Rules) != 0 ||
		doc.HTTP.Enabled ||
		doc.HTTP.AllowedMethods == nil ||
		doc.HTTP.MaxURLBytes != DefaultHTTPMaxURLBytes ||
		doc.HTTP.MaxHeaderCount != DefaultHTTPMaxHeaderCount ||
		doc.HTTP.MaxHeaderBytes != DefaultHTTPMaxHeaderBytes ||
		doc.HTTP.MaxBodyBytes != DefaultHTTPMaxBodyBytes ||
		doc.HTTP.MaxUploadBytes != DefaultHTTPMaxUploadBytes ||
		doc.HTTP.AllowedContentTypes == nil ||
		doc.Exceptions.Enabled ||
		doc.Exceptions.Rules == nil ||
		len(doc.Exceptions.Rules) != 0 ||
		!doc.WAF.Common.Enabled ||
		doc.WAF.Common.BlockLevel != BlockLevelMedium ||
		doc.WAF.Common.FamilyOverrides == nil ||
		!doc.WAF.Vuln.Enabled ||
		doc.WAF.Vuln.FamilyOverrides == nil ||
		doc.WAF.Vuln.RuleOverrides == nil ||
		doc.WAF.Body.Mode != BodyModeStream ||
		doc.WAF.Body.WindowBytes != 65536 ||
		doc.WAF.Body.OverlapBytes != 4096 ||
		doc.WAF.Body.StreamLimit != 16777216 ||
		doc.WAF.Body.StreamForward ||
		doc.WAF.Body.Overflow != OverflowBlock {
		t.Fatalf("Default() = %+v", doc)
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if string(canonical) != defaultCanonicalJSON {
		t.Fatalf("canonical JSON =\n%s\nwant\n%s", canonical, defaultCanonicalJSON)
	}

	hash, err := doc.SHA256()
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	if hash != defaultSHA256 {
		t.Fatalf("SHA256 = %s, want %s", hash, defaultSHA256)
	}
}

func TestParseEmptyObjectUsesDefaults(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !reflect.DeepEqual(doc, Default()) {
		t.Fatalf("Parse({}) = %+v, want %+v", doc, Default())
	}
}

func TestParseFullDocumentAndCanonicalStability(t *testing.T) {
	t.Parallel()

	first := `{
		"schema_version": 1,
		"mode": "enforce",
		"fail_mode": "closed",
		"waf": {
			"common": {"enabled": false, "block_level": "low", "family_overrides": {"xss": false, "sqli": true}},
			"vuln": {
				"enabled": true,
				"family_overrides": {"scanner": false},
				"rule_overrides": {"vendor.z": true, "vendor.a": false}
			},
			"body": {
				"mode": "stream",
				"window_bytes": 131072,
				"overlap_bytes": 8192,
				"stream_limit": 33554432,
				"stream_forward": true,
				"overflow": "observe"
			}
		}
	}`
	second := `{"waf":{"body":{"overflow":"observe","stream_forward":true,"stream_limit":33554432,"overlap_bytes":8192,"window_bytes":131072,"mode":"stream"},"vuln":{"rule_overrides":{"vendor.a":false,"vendor.z":true},"family_overrides":{"scanner":false},"enabled":true},"common":{"family_overrides":{"xss":false,"sqli":true},"block_level":"low","enabled":false}},"fail_mode":"closed","mode":"enforce","schema_version":1}`

	docA, err := Parse([]byte(first))
	if err != nil {
		t.Fatalf("Parse first: %v", err)
	}
	docB, err := Parse([]byte(second))
	if err != nil {
		t.Fatalf("Parse second: %v", err)
	}
	canonicalA, err := docA.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON first: %v", err)
	}
	canonicalB, err := docB.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON second: %v", err)
	}
	if string(canonicalA) != string(canonicalB) {
		t.Fatalf("canonical documents differ:\n%s\n%s", canonicalA, canonicalB)
	}
	if !strings.Contains(string(canonicalA), `"rule_overrides":{"vendor.a":false,"vendor.z":true}`) {
		t.Fatalf("rule override keys are not sorted: %s", canonicalA)
	}
	if !strings.Contains(string(canonicalA), `"family_overrides":{"sqli":true,"xss":false}`) {
		t.Fatalf("common family override keys are not sorted: %s", canonicalA)
	}

	hashA, err := docA.SHA256()
	if err != nil {
		t.Fatalf("SHA256 first: %v", err)
	}
	hashB, err := docB.SHA256()
	if err != nil {
		t.Fatalf("SHA256 second: %v", err)
	}
	if hashA != hashB {
		t.Fatalf("hashes differ: %s != %s", hashA, hashB)
	}
}

func TestCanonicalDoesNotEscapeHTML(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{"waf":{"vuln":{"rule_overrides":{"vendor.<x>":true}}}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !strings.Contains(string(canonical), `"vendor.<x>":true`) {
		t.Fatalf("canonical JSON escaped HTML: %s", canonical)
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	tests := []string{
		`{"extra":true}`,
		`{"waf":{"extra":true}}`,
		`{"waf":{"common":{"extra":true}}}`,
		`{"waf":{"vuln":{"extra":true}}}`,
		`{"waf":{"body":{"extra":true}}}`,
		`{"allowlist":{"extra":true}}`,
		`{"allowlist":{"rules":[{"id":"r1","extra":true}]}}`,
		`{"allowlist":{"rules":[{"id":"r1","path":{"type":"any","extra":true}}]}}`,
		`{"http":{"extra":true}}`,
		`{"exceptions":{"extra":true}}`,
		`{"exceptions":{"rules":[{"id":"exc","extra":true}]}}`,
		`{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common","extra":true}}]}}`,
		`{"exceptions":{"rules":[{"id":"exc","path":{"type":"any","extra":true}}]}}`,
	}
	for _, input := range tests {
		input := input
		t.Run(input, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(input))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("Parse(%s) error = %v, want unknown field", input, err)
			}
		})
	}
}

func TestParseValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "schema version", input: `{"schema_version":2}`, want: "schema_version must be 1"},
		{name: "mode", input: `{"mode":"detect"}`, want: "mode must be observe or enforce"},
		{name: "fail mode", input: `{"fail_mode":"maybe"}`, want: "fail_mode must be open or closed"},
		{name: "block level", input: `{"waf":{"common":{"block_level":"none"}}}`, want: "block_level must be high, medium, or low"},
		{name: "body mode", input: `{"waf":{"body":{"mode":"full"}}}`, want: "mode must be header_only, stream, or buffer"},
		{name: "window minimum", input: `{"waf":{"body":{"window_bytes":4096}}}`, want: "window_bytes must be between"},
		{name: "window maximum", input: `{"waf":{"body":{"window_bytes":2097152}}}`, want: "window_bytes must be between"},
		{name: "overlap minimum", input: `{"waf":{"body":{"overlap_bytes":0}}}`, want: "overlap_bytes must be at least"},
		{name: "overlap equals window", input: `{"waf":{"body":{"overlap_bytes":65536}}}`, want: "overlap_bytes must be less than"},
		{name: "overlap exceeds window", input: `{"waf":{"body":{"window_bytes":8192,"overlap_bytes":8192}}}`, want: "overlap_bytes must be less than"},
		{name: "stream limit zero", input: `{"waf":{"body":{"stream_limit":0}}}`, want: "stream_limit must be between"},
		{name: "stream limit negative", input: `{"waf":{"body":{"stream_limit":-1}}}`, want: "stream_limit must be between"},
		{name: "stream limit maximum", input: `{"waf":{"body":{"stream_limit":1073741825}}}`, want: "stream_limit must be between"},
		{name: "stream forward with buffer", input: `{"waf":{"body":{"mode":"buffer","stream_forward":true}}}`, want: "stream_forward is only supported"},
		{name: "stream forward with header only", input: `{"waf":{"body":{"mode":"header_only","stream_forward":true}}}`, want: "stream_forward is only supported"},
		{name: "overflow", input: `{"waf":{"body":{"overflow":"drop"}}}`, want: "overflow must be block, observe, or allow"},
		{name: "empty rule id", input: `{"waf":{"vuln":{"rule_overrides":{"":true}}}}`, want: "rule IDs must not be empty"},
		{name: "long rule id", input: `{"waf":{"vuln":{"rule_overrides":{"` + strings.Repeat("r", MaxRuleIDBytes+1) + `":true}}}}`, want: "exceeds"},
		{name: "empty common family id", input: `{"waf":{"common":{"family_overrides":{"":false}}}}`, want: "family IDs must not be empty"},
		{name: "empty vuln family id", input: `{"waf":{"vuln":{"family_overrides":{"":false}}}}`, want: "family IDs must not be empty"},
		{name: "allowlist empty id", input: `{"allowlist":{"rules":[{"id":"","cidr":"192.0.2.1"}]}}`, want: "id must not be empty"},
		{name: "allowlist bad cidr", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"not-an-ip"}]}}`, want: "invalid IP"},
		{name: "allowlist non canonical cidr", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1/24"}]}}`, want: "canonical network"},
		{name: "allowlist zone cidr", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"fe80::1%eth0"}]}}`, want: "zones are not supported"},
		{name: "allowlist duplicate id", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1"},{"id":"r1","cidr":"192.0.2.2"}]}}`, want: "duplicate rule id"},
		{name: "allowlist path type", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","path":{"type":"regex","value":"/.*"}}]}}`, want: "any, exact, or prefix"},
		{name: "allowlist exact path slash", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","path":{"type":"exact","value":"static"}}]}}`, want: "must start with '/'"},
		{name: "allowlist any path value", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","path":{"type":"any","value":"/"}}]}}`, want: "any path must not have a value"},
		{name: "allowlist lowercase method", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","methods":["get"]}]}}`, want: "uppercase standard HTTP method"},
		{name: "allowlist bad expiry", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","expires_at":"2026-12-14"}]}}`, want: "RFC3339"},
		{name: "allowlist bypass bits", input: `{"allowlist":{"rules":[{"id":"r1","cidr":"192.0.2.1","bypass_mask":64}]}}`, want: "unsupported bits"},
		{name: "http lowercase method", input: `{"http":{"allowed_methods":["get"]}}`, want: "uppercase standard HTTP method"},
		{name: "http url zero", input: `{"http":{"max_url_bytes":0}}`, want: "max_url_bytes must be between"},
		{name: "http header count zero", input: `{"http":{"max_header_count":0}}`, want: "max_header_count must be between"},
		{name: "http header relation", input: `{"http":{"max_header_count":100,"max_header_bytes":99}}`, want: "max_header_bytes must be greater than or equal"},
		{name: "http url header relation", input: `{"http":{"max_url_bytes":65537,"max_header_count":100,"max_header_bytes":65536}}`, want: "max_url_bytes must be less than or equal"},
		{name: "http body negative", input: `{"http":{"max_body_bytes":-1}}`, want: "max_body_bytes must be between"},
		{name: "http body zero", input: `{"http":{"max_body_bytes":0}}`, want: "max_body_bytes must be between"},
		{name: "http upload relation", input: `{"http":{"max_body_bytes":1024,"max_upload_bytes":2048}}`, want: "max_upload_bytes must be less than or equal"},
		{name: "http content type", input: `{"http":{"allowed_content_types":["text"]}}`, want: "not a valid media type"},
		{name: "http wildcard content type", input: `{"http":{"allowed_content_types":["text/*"]}}`, want: "concrete type/subtype"},
		{name: "exception empty id", input: `{"exceptions":{"rules":[{"id":"","target":{"kind":"family","value":"common"}}]}}`, want: "id must not be empty"},
		{name: "exception duplicate id", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"}},{"id":"exc","target":{"kind":"rule_id","value":"phase1.x"}}]}}`, want: "duplicate rule id"},
		{name: "exception missing target", input: `{"exceptions":{"rules":[{"id":"exc"}]}}`, want: "target: kind"},
		{name: "exception target kind", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"path","value":"/x"}}]}}`, want: "must be rule_id or family"},
		{name: "exception empty target", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":""}}]}}`, want: "target: value must not be empty"},
		{name: "exception long target", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"rule_id","value":"` + strings.Repeat("r", MaxExceptionTargetBytes+1) + `"}}]}}`, want: "exceeds"},
		{name: "exception path type", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"path":{"type":"regex","value":"/.*"}}]}}`, want: "any, exact, or prefix"},
		{name: "exception exact path slash", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"path":{"type":"exact","value":"static"}}]}}`, want: "must start with '/'"},
		{name: "exception any path value", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"path":{"type":"any","value":"/"}}]}}`, want: "any path must not have a value"},
		{name: "exception query path", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"path":{"type":"exact","value":"/health?x=1"}}]}}`, want: "query or fragment"},
		{name: "exception bad cidr", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"cidrs":["not-an-ip"]}]}}`, want: "invalid IP"},
		{name: "exception non canonical cidr", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"cidrs":["192.0.2.1/24"]}]}}`, want: "canonical network"},
		{name: "exception lowercase method", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"methods":["get"]}]}}`, want: "uppercase standard HTTP method"},
		{name: "exception bad expiry", input: `{"exceptions":{"rules":[{"id":"exc","target":{"kind":"family","value":"common"},"expires_at":"2026-12-14"}]}}`, want: "RFC3339"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tt.input))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse(%s) error = %v, want substring %q", tt.input, err, tt.want)
			}
		})
	}
}

func TestParseRejectsMalformedJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{name: "empty", input: nil, want: "must not be empty"},
		{name: "null", input: []byte(`null`), want: "must be a JSON object"},
		{name: "trailing value", input: []byte(`{} {}`), want: "multiple JSON values"},
		{name: "bad syntax", input: []byte(`{"mode":`), want: "decode policy JSON"},
		{name: "invalid utf8", input: []byte{'{', '"', 'm', 'o', 'd', 'e', '"', ':', '"', 0xff, '"', '}'}, want: "not valid UTF-8"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Parse error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestValidateAcceptsStreamForwardWithStream(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{"waf":{"body":{"stream_forward":true}}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.WAF.Body.StreamForward || doc.WAF.Body.Mode != BodyModeStream {
		t.Fatalf("decoded body = %+v", doc.WAF.Body)
	}
}

func TestAllowlistNormalizationAndMethodMask(t *testing.T) {
	t.Parallel()

	input := `{
		"allowlist": {
			"enabled": true,
			"rules": [
				{
					"id": "rule_b",
					"cidr": "2001:DB8::/32",
					"path": {"type": "prefix", "value": "/static"},
					"methods": ["HEAD", "GET", "GET"],
					"expires_at": "2099-01-02T03:04:05+08:00",
					"bypass_mask": 5,
					"enabled": true
				},
				{
					"id": "rule_a",
					"cidr": "192.0.2.1",
					"path": {"type": "any"},
					"methods": [],
					"expires_at": null,
					"bypass_mask": 0
				}
			]
		}
	}`
	doc, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.Allowlist.Enabled || len(doc.Allowlist.Rules) != 2 {
		t.Fatalf("allowlist = %+v", doc.Allowlist)
	}
	if doc.Allowlist.Rules[0].ID != "rule_a" || doc.Allowlist.Rules[1].ID != "rule_b" {
		t.Fatalf("rule order = %q, %q", doc.Allowlist.Rules[0].ID, doc.Allowlist.Rules[1].ID)
	}
	ruleA := doc.Allowlist.Rules[0]
	if ruleA.CIDR != "192.0.2.1" || ruleA.Path.Type != PathAny ||
		ruleA.Path.Value != "" || !ruleA.Enabled || ruleA.Expired {
		t.Fatalf("rule_a = %+v", ruleA)
	}
	ruleB := doc.Allowlist.Rules[1]
	if ruleB.CIDR != "2001:db8::/32" ||
		ruleB.Path.Type != PathPrefix ||
		ruleB.Path.Value != "/static" ||
		ruleB.ExpiresAt == nil ||
		*ruleB.ExpiresAt != "2099-01-01T19:04:05Z" ||
		ruleB.BypassMask != BypassGeo|BypassHTTP {
		t.Fatalf("rule_b = %+v", ruleB)
	}
	if !reflect.DeepEqual(ruleB.Methods, []string{"GET", "HEAD"}) {
		t.Fatalf("rule_b methods = %v", ruleB.Methods)
	}
	mask, err := MethodMask(ruleB.Methods)
	if err != nil {
		t.Fatalf("MethodMask: %v", err)
	}
	if mask != MethodMaskGET|MethodMaskHEAD {
		t.Fatalf("method mask = 0x%x", mask)
	}
}

func TestAllowlistRejectsFlatAliases(t *testing.T) {
	t.Parallel()

	for _, field := range []string{"path_type", "path_kind", "path_value", "bypass"} {
		input := `{"allowlist":{"rules":[{"id":"rule_a","cidr":"198.51.100.7/32","path":{"type":"any"},"` +
			`"` + field + `":"x","bypass_mask":0}]}}`
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("field %q: expected unknown-field error", field)
		}
	}
}

func TestParseRejectsComputedExpiredMarkers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "allowlist",
			input: `{"allowlist":{"rules":[{"expired":true}]}}`,
		},
		{
			name:  "exceptions",
			input: `{"exceptions":{"rules":[{"expired":true}]}}`,
		},
		{
			name:  "cc",
			input: `{"cc":{"rules":[{"expired":true}]}}`,
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tt.input))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("Parse(%s) error = %v, want unknown field", tt.input, err)
			}
		})
	}
}

func TestAllowlistExpiryMarkerAndCanonicalExclusion(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{
		"allowlist": {
			"enabled": true,
			"rules": [
				{"id": "expired", "cidr": "192.0.2.1", "expires_at": "2020-01-01T00:00:00Z"},
				{"id": "active", "cidr": "192.0.2.2", "expires_at": "2099-01-01T00:00:00Z"}
			]
		}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var expired, active AllowlistRule
	for _, rule := range doc.Allowlist.Rules {
		switch rule.ID {
		case "expired":
			expired = rule
		case "active":
			active = rule
		}
	}
	if !expired.Expired || active.Expired {
		t.Fatalf("expiry markers = %v, %v", expired.Expired, active.Expired)
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if strings.Contains(string(canonical), `"expired":`) {
		t.Fatalf("canonical JSON contains computed expired marker: %s", canonical)
	}
	if !strings.Contains(string(canonical), `"expires_at":"2020-01-01T00:00:00Z"`) {
		t.Fatalf("canonical JSON lost expires_at: %s", canonical)
	}

	refreshed := doc.RefreshExpiry(time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, rule := range refreshed.Allowlist.Rules {
		if rule.Expired {
			t.Fatalf("expiry marker at 2019 for rule %q is set", rule.ID)
		}
	}
}

func TestHTTPNormalization(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{
		"http": {
			"allowed_methods": ["HEAD", "GET", "GET"],
			"allowed_content_types": ["Application/JSON; charset=utf-8", "text/plain"],
			"max_url_bytes": 4096,
			"max_header_count": 50,
			"max_header_bytes": 32768,
			"max_body_bytes": 1048576,
			"max_upload_bytes": 1048576
		}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.HTTP.Enabled {
		t.Fatal("http is enabled by default")
	}
	if !reflect.DeepEqual(doc.HTTP.AllowedMethods, []string{"GET", "HEAD"}) {
		t.Fatalf("methods = %v", doc.HTTP.AllowedMethods)
	}
	if !reflect.DeepEqual(doc.HTTP.AllowedContentTypes, []string{"application/json", "text/plain"}) {
		t.Fatalf("content types = %v", doc.HTTP.AllowedContentTypes)
	}
}

func TestExceptionsNormalizationCanonicalAndHash(t *testing.T) {
	t.Parallel()

	input := `{
		"exceptions": {
			"enabled": true,
			"rules": [
				{
					"id": "exc_b",
					"target": {"kind": "rule_id", "value": "sqli.union"},
					"path": {"type": "prefix", "value": "/api/search"},
					"methods": ["POST", "GET", "GET"],
					"cidrs": ["2001:DB8::/32", "192.0.2.0/24", "192.0.2.0/24"],
					"expires_at": "2099-01-02T03:04:05+08:00",
					"enabled": true
				},
				{
					"id": "exc_a",
					"target": {"kind": "family", "value": "common"},
					"path": {"type": "any"},
					"methods": [],
					"cidrs": ["10.0.0.0/8"]
				}
			]
		}
	}`
	doc, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !doc.Exceptions.Enabled || len(doc.Exceptions.Rules) != 2 {
		t.Fatalf("exceptions = %+v", doc.Exceptions)
	}
	ruleA := doc.Exceptions.Rules[0]
	if ruleA.ID != "exc_a" ||
		ruleA.Target != (ExceptionTarget{Kind: ExceptionTargetFamily, Value: "common"}) ||
		ruleA.Path != (PathSelector{Type: PathAny}) ||
		!ruleA.Enabled ||
		ruleA.Expired ||
		!reflect.DeepEqual(ruleA.Methods, []string{}) ||
		!reflect.DeepEqual(ruleA.CIDRs, []string{"10.0.0.0/8"}) {
		t.Fatalf("exc_a = %+v", ruleA)
	}
	ruleB := doc.Exceptions.Rules[1]
	if ruleB.ID != "exc_b" ||
		ruleB.Target != (ExceptionTarget{Kind: ExceptionTargetRuleID, Value: "sqli.union"}) ||
		ruleB.Path != (PathSelector{Type: PathPrefix, Value: "/api/search"}) ||
		!reflect.DeepEqual(ruleB.Methods, []string{"GET", "POST"}) ||
		!reflect.DeepEqual(ruleB.CIDRs, []string{"192.0.2.0/24", "2001:db8::/32"}) ||
		ruleB.ExpiresAt == nil ||
		*ruleB.ExpiresAt != "2099-01-01T19:04:05Z" ||
		!ruleB.Enabled ||
		ruleB.Expired {
		t.Fatalf("exc_b = %+v", ruleB)
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !strings.Contains(string(canonical), `"exceptions":{"enabled":true,"rules":[{"id":"exc_a"`) {
		t.Fatalf("canonical exceptions are not normalized: %s", canonical)
	}
	if !strings.Contains(string(canonical), `"cidrs":["192.0.2.0/24","2001:db8::/32"]`) {
		t.Fatalf("canonical CIDRs are not normalized: %s", canonical)
	}
	if strings.Contains(string(canonical), `"expired":`) {
		t.Fatalf("canonical JSON contains computed expired marker: %s", canonical)
	}

	hashA, err := doc.SHA256()
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	changed := doc
	changed.Exceptions.Rules = append([]ExceptionRule(nil), doc.Exceptions.Rules...)
	changed.Exceptions.Rules[0].Target.Value = "vuln"
	hashB, err := changed.SHA256()
	if err != nil {
		t.Fatalf("SHA256 changed: %v", err)
	}
	if hashA == hashB {
		t.Fatal("exception target change did not change the policy hash")
	}
}

func TestExceptionsExpiryMarkers(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{
		"exceptions": {
			"enabled": true,
			"rules": [
				{"id": "expired", "target": {"kind": "family", "value": "common"}, "expires_at": "2020-01-01T00:00:00Z"},
				{"id": "active", "target": {"kind": "rule_id", "value": "phase1.x"}, "expires_at": "2099-01-01T00:00:00Z"}
			]
		}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var expired, active ExceptionRule
	for _, rule := range doc.Exceptions.Rules {
		switch rule.ID {
		case "expired":
			expired = rule
		case "active":
			active = rule
		}
	}
	if !expired.Expired || active.Expired {
		t.Fatalf("expiry markers = %v, %v", expired.Expired, active.Expired)
	}

	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if strings.Contains(string(canonical), `"expired":`) {
		t.Fatalf("canonical JSON contains computed expired marker: %s", canonical)
	}

	refreshed := doc.RefreshExpiry(time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, rule := range refreshed.Exceptions.Rules {
		if rule.Expired {
			t.Fatalf("expiry marker at 2019 for rule %q is set", rule.ID)
		}
	}
}

func TestExceptionsBounds(t *testing.T) {
	t.Parallel()

	doc := Default()
	doc.Exceptions.Rules = make([]ExceptionRule, MaxExceptionRules+1)
	if _, err := doc.Normalize(); err == nil || !strings.Contains(err.Error(), "more than 4096 entries") {
		t.Fatalf("rule count error = %v", err)
	}

	doc = Default()
	doc.Exceptions.Rules = []ExceptionRule{{
		ID:      "exc",
		Target:  ExceptionTarget{Kind: ExceptionTargetFamily, Value: "common"},
		Path:    PathSelector{Type: PathAny},
		CIDRs:   make([]string, MaxExceptionCIDRs+1),
		Enabled: true,
	}}
	if _, err := doc.Normalize(); err == nil || !strings.Contains(err.Error(), "maximum is 64") {
		t.Fatalf("CIDR count error = %v", err)
	}
}
