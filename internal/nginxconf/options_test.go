package nginxconf

import (
	"strings"
	"testing"

	"github.com/0waf/0waf/internal/domain"
)

func TestRenderRequestHeadersAndClientMaxBodySize(t *testing.T) {
	t.Parallel()

	spec := httpSpec()
	spec.Sites = spec.Sites[:1]
	headers := []domain.RequestHeader{
		{Name: "X-Real-IP", Value: "$remote_addr"},
		{Name: "X-Quote", Value: `hello "world"`},
		{Name: "X-Empty", Value: ""},
	}
	spec.Sites[0].RequestHeaders = &headers
	zero := 0
	spec.Sites[0].Body.ClientMaxBodySizeBytes = &zero
	config, err := render(spec)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	text := string(config)
	for _, want := range []string{
		"            proxy_set_header Host $host;\n",
		"            proxy_set_header Upgrade $http_upgrade;\n",
		"            proxy_set_header Connection $waf_connection_upgrade;\n",
		"            proxy_set_header X-Real-IP $remote_addr;\n",
		"            proxy_set_header X-Quote \"hello \\\"world\\\"\";\n",
		"            proxy_set_header X-Empty \"\";\n",
		"            client_max_body_size 0;\n",
		"            waf_body_stream_limit 16m;\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %q:\n%s", want, text)
		}
	}
	for _, unwanted := range []string{
		"proxy_set_header X-Forwarded-For",
		"proxy_set_header X-Forwarded-Proto",
	} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("explicit headers unexpectedly contain %q:\n%s", unwanted, text)
		}
	}

	empty := []domain.RequestHeader{}
	spec.Sites[0].RequestHeaders = &empty
	size := 64 << 20
	spec.Sites[0].Body.ClientMaxBodySizeBytes = &size
	config, err = render(spec)
	if err != nil {
		t.Fatalf("Render empty headers: %v", err)
	}
	text = string(config)
	if strings.Contains(text, "proxy_set_header X-Real-IP") {
		t.Fatalf("explicit empty headers still rendered defaults:\n%s", text)
	}
	for _, want := range []string{
		"            client_max_body_size 64m;\n",
		"            waf_body_stream_limit 16m;\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %q:\n%s", want, text)
		}
	}
}

func TestRenderRejectsInvalidRequestHeadersAndClientMaxBodySize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Spec)
		want   string
	}{
		{
			name: "reserved header",
			mutate: func(spec *Spec) {
				headers := []domain.RequestHeader{{Name: "Host", Value: "evil.example"}}
				spec.Sites[0].RequestHeaders = &headers
			},
			want: "request_headers",
		},
		{
			name: "duplicate header",
			mutate: func(spec *Spec) {
				headers := []domain.RequestHeader{
					{Name: "X-Test", Value: "a"},
					{Name: "x-test", Value: "b"},
				}
				spec.Sites[0].RequestHeaders = &headers
			},
			want: "duplicate",
		},
		{
			name: "negative client max body size",
			mutate: func(spec *Spec) {
				value := -1
				spec.Sites[0].Body.ClientMaxBodySizeBytes = &value
			},
			want: "client_max_body_size_bytes",
		},
		{
			name: "too large client max body size",
			mutate: func(spec *Spec) {
				value := domain.MaxClientMaxBodySizeBytes + 1
				spec.Sites[0].Body.ClientMaxBodySizeBytes = &value
			},
			want: "client_max_body_size_bytes",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			spec := httpSpec()
			test.mutate(&spec)
			if _, err := render(spec); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Render error = %v, want substring %q", err, test.want)
			}
		})
	}
}
