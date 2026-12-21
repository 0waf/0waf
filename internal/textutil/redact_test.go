package textutil

import (
	"strings"
	"testing"
)

func TestRedactURLSecrets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "absolute URL with userinfo query and fragment",
			in:   `Get "https://user:pass@rules.example.com/feed?token=TOP_SECRET&channel=latest#private": dial failed`,
			want: `Get "https://rules.example.com/feed?[REDACTED]": dial failed`,
		},
		{
			name: "absolute URL without query",
			in:   "fetch https://rules.example.com/feed failed",
			want: "fetch https://rules.example.com/feed failed",
		},
		{
			name: "relative query values",
			in:   "request /api/v1/feed?token=SECRET&next=1 failed",
			want: "request /api/v1/feed?token=[REDACTED]&next=[REDACTED] failed",
		},
		{
			name: "URL with trailing punctuation",
			in:   "(see https://rules.example.com/feed?token=SECRET).",
			want: "(see https://rules.example.com/feed?[REDACTED]).",
		},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := RedactURLSecrets(test.in)
			if got != test.want {
				t.Fatalf("RedactURLSecrets(%q) = %q, want %q", test.in, got, test.want)
			}
			if strings.Contains(got, "SECRET") || strings.Contains(got, "pass") {
				t.Fatalf("redacted output still contains secret material: %q", got)
			}
		})
	}
}
