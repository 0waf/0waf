package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/domain"
)

func TestSiteRequestHeadersAndClientMaxBodySizeApply(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)
	configJSON := `{
	  "schema_version": 1,
	  "listener_ids": ["listener_web"],
	  "host": "options.example",
	  "request_headers": [
	    {"name": "X-Real-IP", "value": "$remote_addr"},
	    {"name": "X-Custom", "value": "hello world"}
	  ],
	  "client_max_body_size": 0,
	  "upstream": {
	    "algorithm": "round_robin",
	    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
	  }
	}`
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "options.example", configJSON),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeJSON[siteResponse](t, body)
	if created.RequestHeaders == nil || len(*created.RequestHeaders) != 2 {
		t.Fatalf("created request_headers = %+v", created.RequestHeaders)
	}
	if created.ClientMaxBodySize == nil || *created.ClientMaxBodySize != 0 {
		t.Fatalf("created client_max_body_size = %v", created.ClientMaxBodySize)
	}
	createdETag := resp.Header.Get("ETag")

	applied := readAppliedConfig(t, env)
	for _, want := range []string{
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Custom \"hello world\";",
		"client_max_body_size 0;",
		"waf_body_stream_limit 16m;",
	} {
		if !strings.Contains(applied, want) {
			t.Fatalf("applied config missing %q:\n%s", want, applied)
		}
	}
	if strings.Contains(applied, "proxy_set_header X-Forwarded-For") {
		t.Fatalf("applied config unexpectedly contains default forwarded header:\n%s", applied)
	}

	// Explicit empty request_headers clears the defaults while 0 remains valid.
	emptyJSON := fmt.Sprintf(`{
	  "schema_version": 1,
	  "listener_ids": ["listener_web"],
	  "host": "options.example",
	  "request_headers": [],
	  "client_max_body_size": 1073741824,
	  "upstream": {
	    "algorithm": "round_robin",
	    "servers": [{"address": "127.0.0.1:9000", "weight": 100, "enabled": true}]
	  }
	}`)
	resp, body = doJSONRequest(
		t,
		http.MethodPut,
		env.ts.URL+"/api/v1/sites/"+created.ID,
		emptyJSON,
		map[string]string{"If-Match": createdETag},
	)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT site = %d, body = %s", resp.StatusCode, body)
	}
	updated := decodeJSON[siteResponse](t, body)
	if updated.RequestHeaders == nil || len(*updated.RequestHeaders) != 0 {
		t.Fatalf("updated request_headers = %#v", updated.RequestHeaders)
	}
	if updated.ClientMaxBodySize == nil || *updated.ClientMaxBodySize != 1073741824 {
		t.Fatalf("updated client_max_body_size = %v", updated.ClientMaxBodySize)
	}
	applied = readAppliedConfig(t, env)
	if strings.Contains(applied, "proxy_set_header X-Real-IP") {
		t.Fatalf("updated config still has X-Real-IP:\n%s", applied)
	}
	if !strings.Contains(applied, "client_max_body_size 1024m;") {
		t.Fatalf("updated config missing client_max_body_size 1024m:\n%s", applied)
	}
}

func TestSiteOmittedOptionsExposeEffectiveDefaults(t *testing.T) {
	t.Parallel()

	env := newTestAPIEnv(t, nil)
	seedTestListener(t, env.st, "listener_web", 18080)
	resp, body := doJSONRequest(
		t,
		http.MethodPost,
		env.ts.URL+"/api/v1/sites",
		siteCreateBody(t, "defaults.example", testSiteConfigJSON("listener_web", "defaults.example", "origin")),
		nil,
	)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
	}
	created := decodeJSON[siteResponse](t, body)
	if created.RequestHeaders == nil || len(*created.RequestHeaders) != 3 {
		t.Fatalf("default request_headers = %+v", created.RequestHeaders)
	}
	if (*created.RequestHeaders)[0].Name != "X-Real-IP" ||
		(*created.RequestHeaders)[1].Name != "X-Forwarded-For" ||
		(*created.RequestHeaders)[2].Name != "X-Forwarded-Proto" {
		t.Fatalf("default request_headers = %+v", *created.RequestHeaders)
	}
	if created.ClientMaxBodySize == nil || *created.ClientMaxBodySize != 16<<20 {
		t.Fatalf("default client_max_body_size = %v", created.ClientMaxBodySize)
	}
	applied := readAppliedConfig(t, env)
	for _, want := range []string{
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		"client_max_body_size 16m;",
	} {
		if !strings.Contains(applied, want) {
			t.Fatalf("default applied config missing %q:\n%s", want, applied)
		}
	}
}

func TestSiteOptionsValidationAtAPI(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		headers string
		size    string
		want    string
	}{
		{
			name:    "reserved header",
			headers: `[{"name":"Connection","value":"close"}]`,
			size:    "0",
			want:    "request_headers",
		},
		{
			name:    "invalid body size",
			headers: `[]`,
			size:    "-1",
			want:    "client_max_body_size",
		},
		{
			name:    "body size over max",
			headers: `[]`,
			size:    fmt.Sprintf("%d", domain.MaxClientMaxBodySizeBytes+1),
			want:    "client_max_body_size",
		},
	}
	for _, test := range cases {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newTestAPIEnv(t, nil)
			configJSON := fmt.Sprintf(`{
			  "listener_ids": [],
			  "host": "invalid-options.example",
			  "request_headers": %s,
			  "client_max_body_size": %s,
			  "upstream": {"servers": [{"address": "127.0.0.1:9000"}]}
			}`, test.headers, test.size)
			resp, body := doJSONRequest(
				t,
				http.MethodPost,
				env.ts.URL+"/api/v1/sites",
				siteCreateBody(t, "invalid-options.example", configJSON),
				nil,
			)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("POST site = %d, body = %s", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), test.want) {
				t.Fatalf("error body %s missing %q", body, test.want)
			}
			if env.deployer.requestCount() != 0 {
				t.Fatalf("invalid options triggered deployer: %d", env.deployer.requestCount())
			}
		})
	}
}
