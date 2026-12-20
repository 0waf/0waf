package id

import (
	"regexp"
	"testing"
)

func TestNewSiteID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		prefix string
		newID  func() (string, error)
	}{
		{name: "site", prefix: "site_", newID: NewSiteID},
		{name: "listener", prefix: "listener_", newID: NewListenerID},
		{name: "certificate", prefix: "cert_", newID: NewCertificateID},
		{name: "ban", prefix: "ban_", newID: NewBanID},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			pattern := regexp.MustCompile(
				`^` + regexp.QuoteMeta(test.prefix) +
					`[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
			)
			seen := make(map[string]struct{}, 32)
			for range 32 {
				got, err := test.newID()
				if err != nil {
					t.Fatalf("%s: %v", test.name, err)
				}
				if !pattern.MatchString(got) {
					t.Fatalf("%s ID = %q, want a typed UUIDv7", test.name, got)
				}
				if _, ok := seen[got]; ok {
					t.Fatalf("%s ID returned duplicate %q", test.name, got)
				}
				seen[got] = struct{}{}
			}
		})
	}
}
