package pack

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
)

const goldenCCGeoPolicyJSON = `{
  "sites": [
    {
      "id": "site_b",
      "mode": "enforce",
      "fail_mode": "closed",
      "block_level": "low",
      "policy": {
        "schema_version": 1,
        "mode": "enforce",
        "fail_mode": "closed",
        "http": {"enabled": false},
        "geo": {
          "enabled": true,
          "mode": "observe",
          "countries": ["US", "DE"],
          "unknown": "block"
        },
        "cc": {
          "enabled": true,
          "rules": [
            {
              "id": "cc_disabled",
              "path": {"type": "any"},
              "key": "ip",
              "threshold": 10,
              "window_seconds": 10,
              "action": "block",
              "status": 429,
              "enabled": false
            },
            {
              "id": "cc_b",
              "path": {"type": "prefix", "value": "/api"},
              "key": "ip+path",
              "threshold": 100,
              "window_seconds": 60,
              "action": "observe",
              "status": 429,
              "enabled": true
            },
            {
              "id": "cc_expired",
              "path": {"type": "exact", "value": "/old"},
              "key": "ip",
              "threshold": 5,
              "window_seconds": 1,
              "action": "block",
              "status": 403,
              "expires_at": "2020-01-01T00:00:00Z",
              "enabled": true
            }
          ]
        },
        "waf": {
          "common": {"enabled": true, "block_level": "low"},
          "vuln": {"enabled": false, "rule_overrides": {}},
          "body": {
            "mode": "stream",
            "window_bytes": 65536,
            "overlap_bytes": 4096,
            "stream_limit": 16777216,
            "stream_forward": false,
            "overflow": "block"
          }
        }
      },
      "rules": []
    },
    {
      "id": "site_a",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "policy": {
        "schema_version": 1,
        "mode": "observe",
        "fail_mode": "open",
        "http": {"enabled": false},
        "geo": {
          "enabled": true,
          "mode": "block",
          "countries": ["JP"],
          "unknown": "allow"
        },
        "cc": {
          "enabled": true,
          "rules": [
            {
              "id": "cc_a",
              "path": {"type": "any"},
              "key": "ip",
              "threshold": 1000000,
              "window_seconds": 86400,
              "action": "block",
              "status": 599,
              "enabled": true
            }
          ]
        },
        "waf": {
          "common": {"enabled": true, "block_level": "high"},
          "vuln": {"enabled": false, "rule_overrides": {}},
          "body": {
            "mode": "stream",
            "window_bytes": 65536,
            "overlap_bytes": 4096,
            "stream_limit": 16777216,
            "stream_forward": false,
            "overflow": "block"
          }
        }
      },
      "rules": []
    }
  ]
}`

const goldenCCGeoSectionPayloadHex = "020000000600736974655f6101000000040063635f610000000040420f0080510100005702010000000600736974655f6201000000040063635f620204002f61706901640000003c00000001ad010100000005000000000000002a00000000000000020000000600736974655f61010000010002004a500600736974655f6201010102000200444502005553"

const goldenCCSectionPayloadHex = "020000000600736974655f6101000000040063635f610000000040420f0080510100005702010000000600736974655f6201000000040063635f620204002f61706901640000003c00000001ad0101000000"

const goldenGeoIPSectionPayloadHex = "020000000600736974655f61010000010002004a500600736974655f6201010102000200444502005553"

const goldenCCGeoPayloadHex = "020000000600736974655f6100000001ff3f00000100000000000100001000000000000100000000000000000600736974655f6201010201ff3f00000100000000000100001000000000000100000000000000000200000004000000000000005200000000000000020000000600736974655f6101000000040063635f610000000040420f0080510100005702010000000600736974655f6201000000040063635f620204002f61706901640000003c00000001ad010100000005000000000000002a00000000000000020000000600736974655f61010000010002004a500600736974655f6201010102000200444502005553"

const goldenCCGeoPackHex = "5741465f5041434b0200400000000000f40000000000000006e503026058b8dea4751b0768a4cb908bbe25ec75f2e7d8c274985e783cafdf06e503026058b8de020000000600736974655f6100000001ff3f00000100000000000100001000000000000100000000000000000600736974655f6201010201ff3f00000100000000000100001000000000000100000000000000000200000004000000000000005200000000000000020000000600736974655f6101000000040063635f610000000040420f0080510100005702010000000600736974655f6201000000040063635f620204002f61706901640000003c00000001ad010100000005000000000000002a00000000000000020000000600736974655f61010000010002004a500600736974655f6201010102000200444502005553"

const (
	goldenCCGeoPayloadSHA256 = "06e503026058b8dea4751b0768a4cb908bbe25ec75f2e7d8c274985e783cafdf"
	goldenCCGeoPackSHA256    = "fb2dfbdb10ab126a24dde5778bb1ffa999af60c4d83793b37978c93cac18be5b"
)

type decodedCCRule struct {
	id            string
	pathKind      uint8
	path          string
	keyKind       uint8
	threshold     uint32
	windowSeconds uint32
	action        uint8
	status        uint16
	enabled       uint8
	reserved      [3]byte
}

type decodedCCSite struct {
	siteID string
	rules  []decodedCCRule
}

type decodedGeoIPEntry struct {
	siteID    string
	enabled   uint8
	mode      uint8
	unknown   uint8
	countries []string
}

func TestCompileV2CCGeoGoldenAndOffsets(t *testing.T) {
	t.Parallel()

	source, err := LoadPolicy(strings.NewReader(goldenCCGeoPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	artifact, err := CompileV2At(source, now)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}

	wantPayload, err := hex.DecodeString(goldenCCGeoPayloadHex)
	if err != nil {
		t.Fatalf("decode golden payload: %v", err)
	}
	wantPack, err := hex.DecodeString(goldenCCGeoPackHex)
	if err != nil {
		t.Fatalf("decode golden pack: %v", err)
	}
	if !bytes.Equal(artifact.Payload, wantPayload) {
		t.Fatalf("payload = %x, want %x", artifact.Payload, wantPayload)
	}
	if !bytes.Equal(artifact.Bytes, wantPack) {
		t.Fatalf("pack = %x, want %x", artifact.Bytes, wantPack)
	}
	if got := hex.EncodeToString(artifact.PayloadHash[:]); got != goldenCCGeoPayloadSHA256 {
		t.Fatalf("payload sha256 = %s, want %s", got, goldenCCGeoPayloadSHA256)
	}
	if got := hex.EncodeToString(artifact.PackHash[:]); got != goldenCCGeoPackSHA256 {
		t.Fatalf("pack sha256 = %s, want %s", got, goldenCCGeoPackSHA256)
	}

	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sites) != 2 {
		t.Fatalf("site count = %d, want 2", len(sites))
	}
	if len(sections) != 2 {
		t.Fatalf("section count = %d, want 2", len(sections))
	}
	if sections[0].sectionType != SectionTypeCC || sections[1].sectionType != SectionTypeGeoIP {
		t.Fatalf("section types = %d, %d, want %d, %d",
			sections[0].sectionType, sections[1].sectionType, SectionTypeCC, SectionTypeGeoIP)
	}
	if sections[0].offset != 88 || sections[1].offset != 186 {
		t.Fatalf("section offsets = %d, %d, want 88, 186", sections[0].offset, sections[1].offset)
	}
	if len(sections[0].payload) != 82 || len(sections[1].payload) != 42 {
		t.Fatalf("section payload lengths = %d, %d, want 82, 42",
			len(sections[0].payload), len(sections[1].payload))
	}
	if !bytes.Equal(sections[0].payload, mustHex(t, goldenCCSectionPayloadHex)) {
		t.Fatalf("cc section payload = %x", sections[0].payload)
	}
	if !bytes.Equal(sections[1].payload, mustHex(t, goldenGeoIPSectionPayloadHex)) {
		t.Fatalf("geoip section payload = %x", sections[1].payload)
	}

	ccSites := decodeCCSection(t, sections[0].payload)
	if len(ccSites) != 2 ||
		ccSites[0].siteID != "site_a" ||
		ccSites[1].siteID != "site_b" {
		t.Fatalf("cc sites = %+v", ccSites)
	}
	wantCCA := decodedCCRule{
		id:            "cc_a",
		pathKind:      allowlistPathAny,
		keyKind:       ccKeyIP,
		threshold:     1000000,
		windowSeconds: 86400,
		action:        ccActionBlock,
		status:        599,
		enabled:       1,
	}
	wantCCB := decodedCCRule{
		id:            "cc_b",
		pathKind:      allowlistPathPrefix,
		path:          "/api",
		keyKind:       ccKeyIPPath,
		threshold:     100,
		windowSeconds: 60,
		action:        ccActionObserve,
		status:        429,
		enabled:       1,
	}
	if len(ccSites[0].rules) != 1 || !reflect.DeepEqual(ccSites[0].rules[0], wantCCA) {
		t.Fatalf("site_a cc rules = %+v, want %+v", ccSites[0].rules, wantCCA)
	}
	if len(ccSites[1].rules) != 1 || !reflect.DeepEqual(ccSites[1].rules[0], wantCCB) {
		t.Fatalf("site_b cc rules = %+v, want %+v", ccSites[1].rules, wantCCB)
	}

	geoEntries := decodeGeoIPSection(t, sections[1].payload)
	wantGeoA := decodedGeoIPEntry{
		siteID:    "site_a",
		enabled:   1,
		mode:      geoModeBlock,
		unknown:   geoUnknownAllow,
		countries: []string{"JP"},
	}
	wantGeoB := decodedGeoIPEntry{
		siteID:    "site_b",
		enabled:   1,
		mode:      geoModeObserve,
		unknown:   geoUnknownBlock,
		countries: []string{"DE", "US"},
	}
	if len(geoEntries) != 2 || !reflect.DeepEqual(geoEntries[0], wantGeoA) {
		t.Fatalf("geoip site_a = %+v, want %+v", geoEntries, wantGeoA)
	}
	if !reflect.DeepEqual(geoEntries[1], wantGeoB) {
		t.Fatalf("geoip site_b = %+v, want %+v", geoEntries[1], wantGeoB)
	}

	// Reordering sites, rules, and countries must not change any output byte.
	reordered := source
	reordered.Sites = append([]Site(nil), source.Sites...)
	slices.Reverse(reordered.Sites)
	for i := range reordered.Sites {
		if reordered.Sites[i].Policy == nil {
			continue
		}
		doc := *reordered.Sites[i].Policy
		doc.CC.Rules = append([]sitepolicy.CCRule(nil), doc.CC.Rules...)
		slices.Reverse(doc.CC.Rules)
		doc.Geo.Countries = append([]string(nil), doc.Geo.Countries...)
		slices.Reverse(doc.Geo.Countries)
		reordered.Sites[i].Policy = &doc
	}
	second, err := CompileV2At(reordered, now)
	if err != nil {
		t.Fatalf("CompileV2At reordered: %v", err)
	}
	if !bytes.Equal(artifact.Bytes, second.Bytes) {
		t.Fatal("reordered policy produced different v2 pack bytes")
	}
}

func TestCompileV2SectionOrderIncludesCCGeo(t *testing.T) {
	t.Parallel()

	doc := sitepolicy.Default()
	doc.HTTP.Enabled = true
	doc.Allowlist.Enabled = true
	doc.Allowlist.Rules = []sitepolicy.AllowlistRule{{
		ID:      "rule_a",
		CIDR:    "192.0.2.1",
		Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Methods: []string{"GET"},
		Enabled: true,
	}}
	doc.Exceptions.Enabled = true
	doc.Exceptions.Rules = []sitepolicy.ExceptionRule{{
		ID:      "exc_a",
		Target:  sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetFamily, Value: "common"},
		Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Enabled: true,
	}}
	doc.CC.Enabled = true
	doc.CC.Rules = []sitepolicy.CCRule{{
		ID:            "cc_a",
		Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Key:           sitepolicy.CCKeyIP,
		Threshold:     1,
		WindowSeconds: 1,
		Action:        sitepolicy.CCActionBlock,
		Status:        429,
		Enabled:       true,
	}}
	doc.Geo.Enabled = true
	doc.Geo.Countries = []string{"US"}

	artifact, err := CompileV2At(Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &doc,
	}}}, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	wantTypes := []uint32{
		SectionTypeAllowlistScoped,
		SectionTypeHTTP,
		SectionTypeExceptions,
		SectionTypeCC,
		SectionTypeGeoIP,
	}
	if len(sections) != len(wantTypes) {
		t.Fatalf("section count = %d, want %d", len(sections), len(wantTypes))
	}
	for i, wantType := range wantTypes {
		if sections[i].sectionType != wantType {
			t.Fatalf("section %d type = %d, want %d", i, sections[i].sectionType, wantType)
		}
		if i > 0 {
			wantOffset := sections[i-1].offset + 16 + len(sections[i-1].payload)
			if sections[i].offset != wantOffset {
				t.Fatalf("section %d offset = %d, want %d", i, sections[i].offset, wantOffset)
			}
		}
	}
}

func TestCompileV2OmitsDisabledEmptyAndExpiredCCGeo(t *testing.T) {
	t.Parallel()

	ccRule := sitepolicy.CCRule{
		ID:            "cc_a",
		Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Key:           sitepolicy.CCKeyIP,
		Threshold:     1,
		WindowSeconds: 1,
		Action:        sitepolicy.CCActionBlock,
		Status:        429,
		Enabled:       true,
	}
	tests := []struct {
		name      string
		mutate    func(*sitepolicy.Document)
		wantTypes []uint32
	}{
		{
			name: "cc disabled",
			mutate: func(doc *sitepolicy.Document) {
				doc.CC.Enabled = false
				doc.CC.Rules = []sitepolicy.CCRule{ccRule}
			},
		},
		{
			name: "cc empty",
			mutate: func(doc *sitepolicy.Document) {
				doc.CC.Enabled = true
				doc.CC.Rules = nil
			},
		},
		{
			name: "cc all disabled",
			mutate: func(doc *sitepolicy.Document) {
				rule := ccRule
				rule.Enabled = false
				doc.CC.Enabled = true
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
		},
		{
			name: "cc expired only",
			mutate: func(doc *sitepolicy.Document) {
				expires := "2020-01-01T00:00:00Z"
				rule := ccRule
				rule.ExpiresAt = &expires
				doc.CC.Enabled = true
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
		},
		{
			name: "geo disabled",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = false
				doc.Geo.Countries = []string{"US"}
			},
		},
		{
			name: "geo empty",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = true
				doc.Geo.Countries = nil
			},
		},
		{
			name: "cc only",
			mutate: func(doc *sitepolicy.Document) {
				doc.CC.Enabled = true
				doc.CC.Rules = []sitepolicy.CCRule{ccRule}
				doc.Geo.Enabled = false
				doc.Geo.Countries = []string{"US"}
			},
			wantTypes: []uint32{SectionTypeCC},
		},
		{
			name: "geo only",
			mutate: func(doc *sitepolicy.Document) {
				doc.CC.Enabled = false
				doc.CC.Rules = []sitepolicy.CCRule{ccRule}
				doc.Geo.Enabled = true
				doc.Geo.Countries = []string{"US"}
			},
			wantTypes: []uint32{SectionTypeGeoIP},
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := sitepolicy.Default()
			doc.HTTP.Enabled = false
			tt.mutate(&doc)
			artifact, err := CompileV2At(Policy{Sites: []Site{{
				ID:     "site_a",
				Policy: &doc,
			}}}, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("CompileV2At: %v", err)
			}
			_, sections := decodeV2PayloadSections(t, artifact.Payload)
			if len(sections) != len(tt.wantTypes) {
				t.Fatalf("sections = %+v, want %v", sections, tt.wantTypes)
			}
			for i, wantType := range tt.wantTypes {
				if sections[i].sectionType != wantType {
					t.Fatalf("section %d type = %d, want %d", i, sections[i].sectionType, wantType)
				}
			}
		})
	}
}

func TestCompileV2CCGeoExpiryBoundary(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	atNow := now.Format(time.RFC3339)
	afterNow := now.Add(time.Second).Format(time.RFC3339)
	doc := sitepolicy.Default()
	doc.HTTP.Enabled = false
	doc.CC.Enabled = true
	doc.CC.Rules = []sitepolicy.CCRule{
		{
			ID:            "cc_boundary",
			Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Key:           sitepolicy.CCKeyIP,
			Threshold:     1,
			WindowSeconds: 1,
			Action:        sitepolicy.CCActionBlock,
			Status:        429,
			ExpiresAt:     &atNow,
			Enabled:       true,
		},
		{
			ID:            "cc_active",
			Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Key:           sitepolicy.CCKeyIPPath,
			Threshold:     2,
			WindowSeconds: 2,
			Action:        sitepolicy.CCActionObserve,
			Status:        400,
			ExpiresAt:     &afterNow,
			Enabled:       true,
		},
	}
	artifact, err := CompileV2At(Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &doc,
	}}}, now)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sections) != 1 || sections[0].sectionType != SectionTypeCC {
		t.Fatalf("sections = %+v, want one cc section", sections)
	}
	ccSites := decodeCCSection(t, sections[0].payload)
	if len(ccSites) != 1 || len(ccSites[0].rules) != 1 {
		t.Fatalf("cc sites = %+v, want only cc_active", ccSites)
	}
	if got := ccSites[0].rules[0].id; got != "cc_active" {
		t.Fatalf("cc rule = %q, want cc_active", got)
	}
}

func TestCompileV2RejectsMalformedCCGeo(t *testing.T) {
	t.Parallel()

	baseRule := sitepolicy.CCRule{
		ID:            "cc_a",
		Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Key:           sitepolicy.CCKeyIP,
		Threshold:     1,
		WindowSeconds: 1,
		Action:        sitepolicy.CCActionBlock,
		Status:        429,
		Enabled:       true,
	}
	tests := []struct {
		name   string
		mutate func(*sitepolicy.Document)
		want   string
	}{
		{
			name: "cc duplicate id",
			mutate: func(doc *sitepolicy.Document) {
				doc.CC.Rules = []sitepolicy.CCRule{baseRule, baseRule}
			},
			want: "duplicate rule id",
		},
		{
			name: "cc unknown key",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Key = "path"
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "must be ip or ip+path",
		},
		{
			name: "cc unknown action",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Action = "drop"
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "must be block or observe",
		},
		{
			name: "cc threshold below minimum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Threshold = 0
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "threshold must be between",
		},
		{
			name: "cc threshold above maximum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Threshold = sitepolicy.MaxCCThreshold + 1
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "threshold must be between",
		},
		{
			name: "cc window below minimum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.WindowSeconds = 0
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "window_seconds must be between",
		},
		{
			name: "cc window above maximum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.WindowSeconds = sitepolicy.MaxCCWindowSeconds + 1
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "window_seconds must be between",
		},
		{
			name: "cc status below minimum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Status = 399
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "status must be between",
		},
		{
			name: "cc status above maximum",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Status = 600
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "status must be between",
		},
		{
			name: "cc path type",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Path = sitepolicy.PathSelector{Type: "regex", Value: "/.*"}
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "any, exact, or prefix",
		},
		{
			name: "cc path slash",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Path = sitepolicy.PathSelector{
					Type:  sitepolicy.PathPrefix,
					Value: "api",
				}
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "must start with '/'",
		},
		{
			name: "cc invalid expiry",
			mutate: func(doc *sitepolicy.Document) {
				expires := "2026-12-14"
				rule := baseRule
				rule.ExpiresAt = &expires
				doc.CC.Rules = []sitepolicy.CCRule{rule}
			},
			want: "RFC3339",
		},
		{
			name: "geo mode",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = true
				doc.Geo.Mode = "enforce"
				doc.Geo.Countries = []string{"US"}
			},
			want: "must be block or observe",
		},
		{
			name: "geo unknown",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = true
				doc.Geo.Unknown = "deny"
				doc.Geo.Countries = []string{"US"}
			},
			want: "must be allow or block",
		},
		{
			name: "geo lowercase country",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = true
				doc.Geo.Countries = []string{"us"}
			},
			want: "two uppercase ASCII letters",
		},
		{
			name: "geo long country",
			mutate: func(doc *sitepolicy.Document) {
				doc.Geo.Enabled = true
				doc.Geo.Countries = []string{"USA"}
			},
			want: "two uppercase ASCII letters",
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := sitepolicy.Default()
			doc.HTTP.Enabled = false
			doc.CC.Enabled = true
			tt.mutate(&doc)
			_, err := CompileV2At(Policy{Sites: []Site{{
				ID:     "site_a",
				Policy: &doc,
			}}}, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestCompileV2DisabledCCGeoKeepsExistingGoldens(t *testing.T) {
	t.Parallel()

	source, err := LoadPolicy(strings.NewReader(goldenV2PolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	for i := range source.Sites {
		if source.Sites[i].Policy == nil {
			continue
		}
		doc := *source.Sites[i].Policy
		doc.CC.Enabled = false
		doc.CC.Rules = []sitepolicy.CCRule{{
			ID:            "cc_unused",
			Path:          sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Key:           sitepolicy.CCKeyIP,
			Threshold:     1,
			WindowSeconds: 1,
			Action:        sitepolicy.CCActionBlock,
			Status:        429,
			Enabled:       true,
		}}
		doc.Geo.Enabled = false
		doc.Geo.Countries = []string{"US"}
		source.Sites[i].Policy = &doc
	}

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	v2, err := CompileV2At(source, now)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	if !bytes.Equal(v2.Bytes, mustHex(t, goldenV2PackHex)) {
		t.Fatal("disabled cc/geo changed the existing v2 golden bytes")
	}

}

func decodeCCSection(t *testing.T, payload []byte) []decodedCCSite {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("cc payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	text := func(n int) string { return string(take(n)) }

	siteCount := u32()
	sites := make([]decodedCCSite, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		site := decodedCCSite{
			siteID: text(int(u16())),
		}
		ruleCount := u32()
		site.rules = make([]decodedCCRule, 0, ruleCount)
		for j := uint32(0); j < ruleCount; j++ {
			rule := decodedCCRule{
				id:       text(int(u16())),
				pathKind: u8(),
				path:     text(int(u16())),
				keyKind:  u8(),
			}
			rule.threshold = u32()
			rule.windowSeconds = u32()
			rule.action = u8()
			rule.status = u16()
			rule.enabled = u8()
			copy(rule.reserved[:], take(3))
			for _, reserved := range rule.reserved {
				if reserved != 0 {
					t.Fatalf("cc rule %q reserved bytes = %v", rule.id, rule.reserved)
				}
			}
			site.rules = append(site.rules, rule)
		}
		sites = append(sites, site)
	}
	if pos != len(payload) {
		t.Fatalf("cc payload has %d trailing bytes", len(payload)-pos)
	}
	return sites
}

func decodeGeoIPSection(t *testing.T, payload []byte) []decodedGeoIPEntry {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("geoip payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	text := func(n int) string { return string(take(n)) }

	siteCount := u32()
	entries := make([]decodedGeoIPEntry, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		entry := decodedGeoIPEntry{
			siteID:  text(int(u16())),
			enabled: u8(),
			mode:    u8(),
			unknown: u8(),
		}
		countryCount := u16()
		entry.countries = make([]string, 0, countryCount)
		for j := uint16(0); j < countryCount; j++ {
			entry.countries = append(entry.countries, text(int(u16())))
		}
		entries = append(entries, entry)
	}
	if pos != len(payload) {
		t.Fatalf("geoip payload has %d trailing bytes", len(payload)-pos)
	}
	return entries
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return decoded
}
