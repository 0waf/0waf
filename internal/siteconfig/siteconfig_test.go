package siteconfig_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/siteconfig"
)

const validConfigJSON = `{
  "policy": {
    "mode": "enforce",
    "fail_mode": "closed",
    "waf": {
      "common": {"block_level": "high", "family_overrides": {"sqli": false}},
      "vuln": {"enabled": true, "rule_overrides": {"vendor.a": false}}
    }
  },
  "listener_ids": ["listener_web", "listener_tls"],
  "host": "Example.COM.",
  "certificate_id": "cert_01jtest",
  "upstream": {
    "servers": [
      {"address": "127.0.0.1:9001", "enabled": false},
      {"address": "127.0.0.1:9000"}
    ]
  }
}`

func TestParseAppliesDefaultsAndCanonicalizes(t *testing.T) {
	t.Parallel()
	doc, err := siteconfig.Parse([]byte(validConfigJSON))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if doc.Policy.Mode != "enforce" || doc.Policy.FailMode != "closed" {
		t.Fatalf("policy mode/fail_mode = %q/%q", doc.Policy.Mode, doc.Policy.FailMode)
	}
	if doc.Policy.WAF.Common.Enabled != true ||
		doc.Policy.WAF.Body.Mode != "stream" {
		t.Fatalf("policy defaults were not applied: %+v", doc.Policy)
	}
	if len(doc.ListenerIDs) != 2 ||
		doc.ListenerIDs[0] != "listener_tls" ||
		doc.ListenerIDs[1] != "listener_web" {
		t.Fatalf("sorted listener IDs = %v", doc.ListenerIDs)
	}
	if doc.Host != "example.com" || doc.CertificateID != "cert_01jtest" {
		t.Fatalf("host/certificate = %q/%q", doc.Host, doc.CertificateID)
	}
	pool := doc.Upstream
	if pool.Algorithm != "round_robin" || len(pool.Servers) != 2 {
		t.Fatalf("upstream = %+v", pool)
	}
	if pool.Servers[0].Address != "127.0.0.1:9000" ||
		pool.Servers[0].Weight != 100 ||
		!pool.Servers[0].Enabled {
		t.Fatalf("sorted/default server = %+v", pool.Servers[0])
	}
	if pool.Servers[1].Enabled {
		t.Fatalf("disabled server became enabled: %+v", pool.Servers[1])
	}

	reordered := `{
	  "upstream": {
	    "servers": [{"address":"127.0.0.1:9000"},{"enabled":false,"address":"127.0.0.1:9001"}],
	    "algorithm": "round_robin"
	  },
	  "certificate_id": "cert_01jtest",
	  "host": "example.com",
	  "listener_ids": ["listener_web", "listener_tls"],
	  "policy": {"waf":{"common":{"family_overrides":{"sqli":false},"block_level":"high"},"vuln":{"rule_overrides":{"vendor.a":false},"enabled":true}},"fail_mode":"closed","mode":"enforce"}
	}`
	other, err := siteconfig.Parse([]byte(reordered))
	if err != nil {
		t.Fatalf("Parse reordered: %v", err)
	}
	a, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	b, err := other.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON reordered: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("canonical JSON differs:\n%s\n%s", a, b)
	}
	ha, err := doc.SHA256()
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	hb, err := other.SHA256()
	if err != nil {
		t.Fatalf("SHA256 other: %v", err)
	}
	if ha != hb || len(ha) != 64 {
		t.Fatalf("hash = %q / %q", ha, hb)
	}
	if bytes.Contains(a, []byte(`"expired"`)) {
		t.Fatalf("canonical JSON contains expiry marker: %s", a)
	}
}

func TestBlockPageOverrideCanonicalAndHash(t *testing.T) {
	t.Parallel()

	base, err := siteconfig.Parse([]byte(validConfigJSON))
	if err != nil {
		t.Fatalf("Parse base: %v", err)
	}
	baseCanonical, err := base.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON base: %v", err)
	}
	if bytes.Contains(baseCanonical, []byte(`"block_page"`)) {
		t.Fatalf("inherit block_page was encoded: %s", baseCanonical)
	}

	withInherit, err := siteconfig.Parse([]byte(`{
		"listener_ids": ["listener_web", "listener_tls"],
		"host": "Example.COM.",
		"certificate_id": "cert_01jtest",
		"policy": {
			"mode": "enforce",
			"fail_mode": "closed",
			"waf": {
				"common": {"block_level": "high", "family_overrides": {"sqli": false}},
				"vuln": {"enabled": true, "rule_overrides": {"vendor.a": false}}
			}
		},
		"upstream": {
			"servers": [
				{"address": "127.0.0.1:9001", "enabled": false},
				{"address": "127.0.0.1:9000"}
			]
		},
		"block_page": {"mode": "inherit", "pages": {}}
	}`))
	if err != nil {
		t.Fatalf("Parse inherit: %v", err)
	}
	inheritCanonical, err := withInherit.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON inherit: %v", err)
	}
	if !bytes.Equal(baseCanonical, inheritCanonical) {
		t.Fatalf("inherit canonical differs:\n%s\n%s", baseCanonical, inheritCanonical)
	}

	custom, err := siteconfig.Parse([]byte(`{
		"listener_ids": ["listener_web", "listener_tls"],
		"host": "Example.COM.",
		"certificate_id": "cert_01jtest",
		"policy": {
			"mode": "enforce",
			"fail_mode": "closed",
			"waf": {
				"common": {"block_level": "high", "family_overrides": {"sqli": false}},
				"vuln": {"enabled": true, "rule_overrides": {"vendor.a": false}}
			}
		},
		"upstream": {
			"servers": [
				{"address": "127.0.0.1:9001", "enabled": false},
				{"address": "127.0.0.1:9000"}
			]
		},
		"block_page": {
			"mode": "custom",
			"pages": {"default": {"html": "  <h1>site blocked</h1>\r\n "}}
		}
	}`))
	if err != nil {
		t.Fatalf("Parse custom: %v", err)
	}
	if custom.BlockPage == nil ||
		custom.BlockPage.Pages["default"].HTML != "<h1>site blocked</h1>" {
		t.Fatalf("custom block page = %+v", custom.BlockPage)
	}
	customCanonical, err := custom.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON custom: %v", err)
	}
	if !bytes.Contains(customCanonical, []byte(`"block_page":{"mode":"custom","pages":{"default":{"html":"<h1>site blocked</h1>"}}}`)) {
		t.Fatalf("custom canonical missing block_page: %s", customCanonical)
	}
	baseHash, err := base.SHA256()
	if err != nil {
		t.Fatalf("base SHA256: %v", err)
	}
	customHash, err := custom.SHA256()
	if err != nil {
		t.Fatalf("custom SHA256: %v", err)
	}
	if baseHash == customHash {
		t.Fatal("block_page override did not change the site config hash")
	}
	roundTrip, err := siteconfig.Parse(customCanonical)
	if err != nil {
		t.Fatalf("Parse custom canonical: %v", err)
	}
	roundTripHash, err := roundTrip.SHA256()
	if err != nil || roundTripHash != customHash {
		t.Fatalf("custom canonical roundtrip hash = %q, %v; want %q", roundTripHash, err, customHash)
	}
}

func TestParseRejectsInvalidDocuments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{
			name: "duplicate listeners",
			edit: func(doc map[string]any) {
				doc["listener_ids"] = []any{"listener_web", "listener_web"}
			},
			want: "duplicate listener id",
		},
		{
			name: "missing host",
			edit: func(doc map[string]any) { delete(doc, "host") },
			want: "host: must not be empty",
		},
		{
			name: "bad host",
			edit: func(doc map[string]any) { doc["host"] = "*.example.com" },
			want: "host:",
		},
		{
			name: "unknown field",
			edit: func(doc map[string]any) { doc["routes"] = []any{} },
			want: "unknown field",
		},
		{
			name: "missing upstream",
			edit: func(doc map[string]any) { delete(doc, "upstream") },
			want: "at least one upstream server",
		},
		{
			name: "all servers disabled",
			edit: func(doc map[string]any) {
				upstream := doc["upstream"].(map[string]any)
				servers := upstream["servers"].([]any)
				for _, server := range servers {
					server.(map[string]any)["enabled"] = false
				}
			},
			want: "enabled upstream",
		},
		{
			name: "bad weight",
			edit: func(doc map[string]any) {
				upstream := doc["upstream"].(map[string]any)
				servers := upstream["servers"].([]any)
				servers[0].(map[string]any)["weight"] = 0.5
			},
			want: "decode site config",
		},
		{
			name: "explicit zero weight",
			edit: func(doc map[string]any) {
				upstream := doc["upstream"].(map[string]any)
				servers := upstream["servers"].([]any)
				servers[0].(map[string]any)["weight"] = 0
			},
			want: "weight: must be between 1 and",
		},
		{
			name: "negative weight",
			edit: func(doc map[string]any) {
				upstream := doc["upstream"].(map[string]any)
				servers := upstream["servers"].([]any)
				servers[0].(map[string]any)["weight"] = -1
			},
			want: "weight: must be between 1 and",
		},
		{
			name: "hash without key",
			edit: func(doc map[string]any) {
				doc["upstream"].(map[string]any)["algorithm"] = "hash"
			},
			want: "hash_key",
		},
		{
			name: "unbalanced custom config braces",
			edit: func(doc map[string]any) {
				doc["custom_config"] = "location /x { return 200; "
			},
			want: "custom_config: unbalanced braces",
		},
		{
			name: "unterminated custom config quote",
			edit: func(doc map[string]any) {
				doc["custom_config"] = `add_header X-Test "value always;`
			},
			want: "custom_config: unterminated quote",
		},
		{
			name: "custom config control byte",
			edit: func(doc map[string]any) {
				doc["custom_config"] = "add_header X-Test 1\x00;"
			},
			want: "custom_config: contains control byte",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var raw map[string]any
			if err := json.Unmarshal([]byte(validConfigJSON), &raw); err != nil {
				t.Fatalf("unmarshal fixture: %v", err)
			}
			tc.edit(raw)
			data, err := json.Marshal(raw)
			if err != nil {
				t.Fatalf("marshal fixture: %v", err)
			}
			_, err = siteconfig.Parse(data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestParseNormalizesUpstreamHost(t *testing.T) {
	t.Parallel()

	const withDefaultJSON = `{
	  "host": "Shop.Example.",
	  "upstream": {
	    "servers": [{"address": "127.0.0.1:9000"}]
	  }
	}`
	doc, err := siteconfig.Parse([]byte(withDefaultJSON))
	if err != nil {
		t.Fatalf("Parse default upstream host: %v", err)
	}
	if doc.UpstreamHost != "" {
		t.Fatalf("default upstream host = %q, want empty", doc.UpstreamHost)
	}
	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON default: %v", err)
	}
	if bytes.Contains(canonical, []byte(`"upstream_host"`)) {
		t.Fatalf("empty upstream host was encoded: %s", canonical)
	}

	const overrideJSON = `{
	  "host": "shop.example",
	  "upstream_host": "Origin.EXAMPLE.:8443",
	  "upstream": {
	    "servers": [{"address": "127.0.0.1:9000"}]
	  }
	}`
	override, err := siteconfig.Parse([]byte(overrideJSON))
	if err != nil {
		t.Fatalf("Parse upstream host override: %v", err)
	}
	if override.UpstreamHost != "origin.example:8443" {
		t.Fatalf("upstream host = %q, want origin.example:8443", override.UpstreamHost)
	}
	overrideCanonical, err := override.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON override: %v", err)
	}
	if !bytes.Contains(overrideCanonical, []byte(`"upstream_host":"origin.example:8443"`)) {
		t.Fatalf("canonical JSON missing upstream host: %s", overrideCanonical)
	}
}

func TestParseRejectsInvalidUpstreamHost(t *testing.T) {
	t.Parallel()

	for _, value := range []string{
		"bad host",
		"http://example.com",
		"example.com:0",
		"*.example.com",
		"example.com;evil",
	} {
		input := `{
		  "host": "shop.example",
		  "upstream_host": "` + value + `",
		  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
		}`
		_, err := siteconfig.Parse([]byte(input))
		if err == nil || !strings.Contains(err.Error(), "upstream_host:") {
			t.Fatalf("Parse upstream_host %q error = %v, want upstream_host error", value, err)
		}
	}
}

func TestParseNormalizesCustomConfig(t *testing.T) {
	t.Parallel()

	doc, err := siteconfig.Parse([]byte(`{
	  "host": "shop.example",
	  "custom_config": "  # custom\r\nadd_header X-Test 1 always;\r\nlocation /health { return 200; }\r\n",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := "# custom\nadd_header X-Test 1 always;\nlocation /health { return 200; }"
	if doc.CustomConfig != want {
		t.Fatalf("custom_config = %q, want %q", doc.CustomConfig, want)
	}
	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal want: %v", err)
	}
	if !bytes.Contains(canonical, append([]byte(`"custom_config":`), encoded...)) {
		t.Fatalf("canonical JSON missing normalized custom_config: %s", canonical)
	}

	without, err := siteconfig.Parse([]byte(`{
	  "host": "shop.example",
	  "custom_config": "  \n\t",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`))
	if err != nil {
		t.Fatalf("Parse blank custom config: %v", err)
	}
	withoutCanonical, err := without.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON blank: %v", err)
	}
	if bytes.Contains(withoutCanonical, []byte(`"custom_config"`)) {
		t.Fatalf("blank custom_config was encoded: %s", withoutCanonical)
	}
}

func TestParseAllowsUnboundSiteWithoutListeners(t *testing.T) {
	t.Parallel()

	const unboundJSON = `{
	  "listener_ids": [],
	  "host": "pending.example",
	  "upstream": {
	    "servers": [{"address": "127.0.0.1:9000"}]
	  },
	  "policy": {"mode": "observe", "fail_mode": "open"}
	}`
	doc, err := siteconfig.Parse([]byte(unboundJSON))
	if err != nil {
		t.Fatalf("Parse unbound site: %v", err)
	}
	if doc.ListenerIDs == nil || len(doc.ListenerIDs) != 0 {
		t.Fatalf("listener IDs = %#v, want non-nil empty slice", doc.ListenerIDs)
	}
	canonical, err := doc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !bytes.Contains(canonical, []byte(`"listener_ids":[]`)) {
		t.Fatalf("canonical JSON does not encode empty listener_ids as []: %s", canonical)
	}
}

func TestParseUpstreamHTTPSOptions(t *testing.T) {
	t.Parallel()

	legacyDoc, err := siteconfig.Parse([]byte(`{
	  "host": "shop.example",
	  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
	}`))
	if err != nil {
		t.Fatalf("Parse legacy HTTP upstream: %v", err)
	}
	if legacyDoc.Upstream.Protocol != "http" ||
		!*legacyDoc.Upstream.ProxySSLServerName ||
		!*legacyDoc.Upstream.ProxySSLVerify ||
		legacyDoc.Upstream.ProxySSLName != "" {
		t.Fatalf("HTTP upstream defaults = %+v", legacyDoc.Upstream)
	}
	legacyCanonical, err := legacyDoc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON legacy: %v", err)
	}
	for _, forbidden := range []string{`"protocol"`, `"proxy_ssl_server_name"`, `"proxy_ssl_verify"`, `"proxy_ssl_name"`} {
		if bytes.Contains(legacyCanonical, []byte(forbidden)) {
			t.Fatalf("HTTP default canonical JSON contains %s: %s", forbidden, legacyCanonical)
		}
	}

	httpsDoc, err := siteconfig.Parse([]byte(`{
	  "host": "shop.example",
	  "upstream": {
	    "protocol": "https",
	    "proxy_ssl_server_name": false,
	    "proxy_ssl_verify": false,
	    "proxy_ssl_name": "Origin.Example.",
	    "servers": [{"address": "127.0.0.1:9443"}]
	  }
	}`))
	if err != nil {
		t.Fatalf("Parse HTTPS upstream: %v", err)
	}
	if httpsDoc.Upstream.Protocol != "https" ||
		*httpsDoc.Upstream.ProxySSLServerName ||
		*httpsDoc.Upstream.ProxySSLVerify ||
		httpsDoc.Upstream.ProxySSLName != "origin.example" {
		t.Fatalf("HTTPS upstream options = %+v", httpsDoc.Upstream)
	}
	httpsCanonical, err := httpsDoc.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON HTTPS: %v", err)
	}
	for _, want := range []string{
		`"protocol":"https"`,
		`"proxy_ssl_server_name":false`,
		`"proxy_ssl_verify":false`,
		`"proxy_ssl_name":"origin.example"`,
	} {
		if !bytes.Contains(httpsCanonical, []byte(want)) {
			t.Fatalf("HTTPS canonical JSON missing %s: %s", want, httpsCanonical)
		}
	}
	roundTrip, err := siteconfig.Parse(httpsCanonical)
	if err != nil {
		t.Fatalf("Parse HTTPS canonical: %v", err)
	}
	roundTripCanonical, err := roundTrip.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON HTTPS round trip: %v", err)
	}
	if !bytes.Equal(httpsCanonical, roundTripCanonical) {
		t.Fatalf("HTTPS canonical JSON changed on round trip:\n%s\n%s", httpsCanonical, roundTripCanonical)
	}

	defaultHTTPS, err := siteconfig.Parse([]byte(`{
	  "host": "shop.example",
	  "upstream": {
	    "protocol": "https",
	    "servers": [{"address": "127.0.0.1:9443"}]
	  }
	}`))
	if err != nil {
		t.Fatalf("Parse default HTTPS upstream: %v", err)
	}
	if !*defaultHTTPS.Upstream.ProxySSLServerName || !*defaultHTTPS.Upstream.ProxySSLVerify {
		t.Fatalf("HTTPS SSL defaults were not true: %+v", defaultHTTPS.Upstream)
	}

	for _, test := range []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "invalid protocol",
			input: `{"host":"shop.example","upstream":{"protocol":"ftp","servers":[{"address":"127.0.0.1:9000"}]}}`,
			want:  "protocol:",
		},
		{
			name:  "ssl name with port",
			input: `{"host":"shop.example","upstream":{"protocol":"https","proxy_ssl_name":"origin.example:443","servers":[{"address":"127.0.0.1:9443"}]}}`,
			want:  "proxy_ssl_name:",
		},
		{
			name:  "ssl name variable",
			input: `{"host":"shop.example","upstream":{"protocol":"https","proxy_ssl_name":"$host","servers":[{"address":"127.0.0.1:9443"}]}}`,
			want:  "proxy_ssl_name:",
		},
		{
			name:  "ssl options on http",
			input: `{"host":"shop.example","upstream":{"protocol":"http","proxy_ssl_verify":false,"servers":[{"address":"127.0.0.1:9000"}]}}`,
			want:  "proxy_ssl_verify:",
		},
		{
			name:  "ssl name on http",
			input: `{"host":"shop.example","upstream":{"protocol":"http","proxy_ssl_name":"origin.example","servers":[{"address":"127.0.0.1:9000"}]}}`,
			want:  "proxy_ssl_name:",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, err := siteconfig.Parse([]byte(test.input))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Parse error = %v, want substring %q", err, test.want)
			}
		})
	}
}
