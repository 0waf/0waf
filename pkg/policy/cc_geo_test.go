package policy

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGeoCCDefaults(t *testing.T) {
	t.Parallel()

	doc := Default()
	if doc.Geo.Enabled ||
		doc.Geo.Mode != GeoModeBlock ||
		doc.Geo.Countries == nil ||
		len(doc.Geo.Countries) != 0 ||
		doc.Geo.Unknown != GeoUnknownAllow {
		t.Fatalf("DefaultGeo() = %+v", doc.Geo)
	}
	if doc.CC.Enabled || doc.CC.Rules == nil || len(doc.CC.Rules) != 0 {
		t.Fatalf("DefaultCC() = %+v", doc.CC)
	}
}

func TestGeoCCNormalizationCanonicalAndHash(t *testing.T) {
	t.Parallel()

	first := `{
		"geo": {
			"enabled": true,
			"mode": "observe",
			"countries": ["US", "DE", "US"],
			"unknown": "block"
		},
		"cc": {
			"enabled": true,
			"rules": [
				{
					"id": "cc_b",
					"path": {"type": "prefix", "value": "/api"},
					"key": "ip+path",
					"threshold": 100,
					"window_seconds": 60,
					"action": "observe",
					"status": 429,
					"expires_at": "2099-01-02T03:04:05+08:00"
				},
				{
					"id": "cc_a",
					"path": {"type": "any"},
					"key": "ip",
					"threshold": 1,
					"window_seconds": 1,
					"action": "block",
					"status": 400,
					"enabled": true
				}
			]
		}
	}`
	second := `{
		"cc": {
			"rules": [
				{
					"enabled": true,
					"status": 400,
					"action": "block",
					"window_seconds": 1,
					"threshold": 1,
					"key": "ip",
					"path": {"type": "any"},
					"id": "cc_a"
				},
				{
					"expires_at": "2099-01-01T19:04:05Z",
					"status": 429,
					"action": "observe",
					"window_seconds": 60,
					"threshold": 100,
					"key": "ip+path",
					"path": {"value": "/api", "type": "prefix"},
					"id": "cc_b",
					"enabled": true
				}
			],
			"enabled": true
		},
		"geo": {
			"unknown": "block",
			"countries": ["DE", "US"],
			"mode": "observe",
			"enabled": true
		}
	}`

	docA, err := Parse([]byte(first))
	if err != nil {
		t.Fatalf("Parse first: %v", err)
	}
	docB, err := Parse([]byte(second))
	if err != nil {
		t.Fatalf("Parse second: %v", err)
	}
	if !reflect.DeepEqual(docA.Geo, docB.Geo) {
		t.Fatalf("geo differs: %+v vs %+v", docA.Geo, docB.Geo)
	}
	if !reflect.DeepEqual(docA.CC, docB.CC) {
		t.Fatalf("cc differs: %+v vs %+v", docA.CC, docB.CC)
	}

	if !reflect.DeepEqual(docA.Geo.Countries, []string{"DE", "US"}) {
		t.Fatalf("countries = %v", docA.Geo.Countries)
	}
	if docA.CC.Rules[0].ID != "cc_a" || docA.CC.Rules[1].ID != "cc_b" {
		t.Fatalf("cc rule order = %q, %q", docA.CC.Rules[0].ID, docA.CC.Rules[1].ID)
	}
	ruleA := docA.CC.Rules[0]
	if ruleA.Path != (PathSelector{Type: PathAny}) ||
		ruleA.Key != CCKeyIP ||
		ruleA.ExpiresAt != nil ||
		!ruleA.Enabled ||
		ruleA.Expired {
		t.Fatalf("cc_a = %+v", ruleA)
	}
	ruleB := docA.CC.Rules[1]
	if ruleB.Path != (PathSelector{Type: PathPrefix, Value: "/api"}) ||
		ruleB.Key != CCKeyIPPath ||
		ruleB.ExpiresAt == nil ||
		*ruleB.ExpiresAt != "2099-01-01T19:04:05Z" ||
		!ruleB.Enabled {
		t.Fatalf("cc_b = %+v", ruleB)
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
	for _, want := range []string{
		`"geo":{"enabled":true,"mode":"observe","countries":["DE","US"],"unknown":"block"}`,
		`"cc":{"enabled":true,"rules":[{"id":"cc_a","path":{"type":"any"},"key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400,"expires_at":null,"enabled":true}`,
	} {
		if !strings.Contains(string(canonicalA), want) {
			t.Fatalf("canonical JSON missing %q: %s", want, canonicalA)
		}
	}
	if strings.Contains(string(canonicalA), `"expired":`) {
		t.Fatalf("canonical JSON contains computed expired marker: %s", canonicalA)
	}

	hashA, err := docA.SHA256()
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	hashB, err := docB.SHA256()
	if err != nil {
		t.Fatalf("SHA256: %v", err)
	}
	if hashA != hashB {
		t.Fatalf("hashes differ: %s != %s", hashA, hashB)
	}

	changed := docA
	changed.Geo.Countries = []string{"DE", "US", "JP"}
	changedHash, err := changed.SHA256()
	if err != nil {
		t.Fatalf("changed SHA256: %v", err)
	}
	if changedHash == hashA {
		t.Fatal("country change did not change the policy hash")
	}
}

func TestGeoCCRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	tests := []string{
		`{"geo":{"extra":true}}`,
		`{"geo":{"countries":["US"],"extra":true}}`,
		`{"cc":{"extra":true}}`,
		`{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400,"extra":true}]}}`,
		`{"cc":{"rules":[{"id":"cc","path":{"type":"any","extra":true},"key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`,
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

func TestGeoCCValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "geo mode", input: `{"geo":{"mode":"enforce"}}`, want: "must be block or observe"},
		{name: "geo unknown", input: `{"geo":{"unknown":"deny"}}`, want: "must be allow or block"},
		{name: "geo lowercase", input: `{"geo":{"countries":["us"]}}`, want: "two uppercase ASCII letters"},
		{name: "geo long", input: `{"geo":{"countries":["USA"]}}`, want: "two uppercase ASCII letters"},
		{name: "geo digit", input: `{"geo":{"countries":["U1"]}}`, want: "two uppercase ASCII letters"},
		{name: "geo empty", input: `{"geo":{"countries":[""]}}`, want: "two uppercase ASCII letters"},
		{name: "cc empty id", input: `{"cc":{"rules":[{"id":"","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`, want: "id must not be empty"},
		{name: "cc duplicate id", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400},{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`, want: "duplicate rule id"},
		{name: "cc key", input: `{"cc":{"rules":[{"id":"cc","key":"path","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`, want: "must be ip or ip+path"},
		{name: "cc action", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"drop","status":400}]}}`, want: "must be block or observe"},
		{name: "cc threshold low", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":0,"window_seconds":1,"action":"block","status":400}]}}`, want: "threshold must be between 1 and 1000000"},
		{name: "cc threshold high", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1000001,"window_seconds":1,"action":"block","status":400}]}}`, want: "threshold must be between 1 and 1000000"},
		{name: "cc window low", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":0,"action":"block","status":400}]}}`, want: "window_seconds must be between 1 and 86400"},
		{name: "cc window high", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":86401,"action":"block","status":400}]}}`, want: "window_seconds must be between 1 and 86400"},
		{name: "cc status low", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":399}]}}`, want: "status must be between 400 and 599"},
		{name: "cc status high", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":600}]}}`, want: "status must be between 400 and 599"},
		{name: "cc path type", input: `{"cc":{"rules":[{"id":"cc","path":{"type":"regex","value":"/.*"},"key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`, want: "any, exact, or prefix"},
		{name: "cc path slash", input: `{"cc":{"rules":[{"id":"cc","path":{"type":"prefix","value":"api"},"key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400}]}}`, want: "must start with '/'"},
		{name: "cc expiry", input: `{"cc":{"rules":[{"id":"cc","key":"ip","threshold":1,"window_seconds":1,"action":"block","status":400,"expires_at":"2026-12-14"}]}}`, want: "RFC3339"},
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

func TestGeoCCBounds(t *testing.T) {
	t.Parallel()

	doc := Default()
	doc.CC.Rules = make([]CCRule, MaxCCRules+1)
	if _, err := doc.Normalize(); err == nil || !strings.Contains(err.Error(), "more than 4096 entries") {
		t.Fatalf("cc rule count error = %v", err)
	}

	doc = Default()
	doc.Geo.Countries = make([]string, MaxGeoCountries+1)
	if _, err := doc.Normalize(); err == nil || !strings.Contains(err.Error(), "more than 249 entries") {
		t.Fatalf("geo country count error = %v", err)
	}
}

func TestCCExpiryMarkers(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte(`{
		"cc": {
			"enabled": true,
			"rules": [
				{
					"id": "expired",
					"key": "ip",
					"threshold": 1,
					"window_seconds": 1,
					"action": "block",
					"status": 429,
					"expires_at": "2020-01-01T00:00:00Z"
				},
				{
					"id": "active",
					"key": "ip",
					"threshold": 1,
					"window_seconds": 1,
					"action": "block",
					"status": 429,
					"expires_at": "2099-01-01T00:00:00Z"
				}
			]
		}
	}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var expired, active CCRule
	for _, rule := range doc.CC.Rules {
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
	for _, rule := range refreshed.CC.Rules {
		if rule.Expired {
			t.Fatalf("expiry marker at 2019 for rule %q is set", rule.ID)
		}
	}
}
