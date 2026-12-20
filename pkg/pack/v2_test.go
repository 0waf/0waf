package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sitepolicy "github.com/0waf/0waf/pkg/policy"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const goldenPolicyJSON = `{
  "sites": [
    {
      "id": "site_b",
      "mode": "enforce",
      "fail_mode": "closed",
      "block_level": "low",
      "rules": [
        {"rule_id": "rule_2", "literal": "beta", "status": 418, "stage": 7},
        {"rule_id": "rule_1", "literal": "alpha", "status": 403, "stage": 6}
      ]
    },
    {
      "id": "site_a",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "rules": []
    }
  ]
}`

const goldenV2PolicyJSON = `{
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
        "allowlist": {"enabled": false, "rules": []},
        "http": {"enabled": false},
        "waf": {
          "common": {"enabled": false, "block_level": "low"},
          "vuln": {"enabled": true, "rule_overrides": {}},
          "body": {
            "mode": "stream",
            "window_bytes": 131072,
            "overlap_bytes": 8192,
            "stream_limit": 33554432,
            "stream_forward": true,
            "overflow": "observe"
          }
        }
      },
      "rules": [
        {"rule_id": "rule_2", "literal": "beta", "status": 418, "stage": 7},
        {"rule_id": "rule_1", "literal": "alpha", "status": 403, "stage": 6}
      ]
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
        "allowlist": {"enabled": false, "rules": []},
        "http": {"enabled": false},
        "waf": {
          "common": {"enabled": true, "block_level": "high"},
          "vuln": {"enabled": false, "rule_overrides": {}},
          "body": {
            "mode": "header_only",
            "window_bytes": 8192,
            "overlap_bytes": 1024,
            "stream_limit": 4096,
            "stream_forward": false,
            "overflow": "allow"
          }
        }
      },
      "rules": []
    }
  ]
}`

const goldenV2PayloadHex = "020000000600736974655f6100000001ff3f00000000020000200000000400000010000000000000000000000600736974655f6201010202ff3f00000101010000000200002000000000000200000000020000000500616c70686193010600060072756c655f31040062657461a2010700060072756c655f3200000000"

const goldenV2PackHex = "5741465f5041434b02004000000000007d0000000000000025ed0b6a6ca46f51a6f71daa9fd290f2e4cef91d31ff5d7b68d54cd5843d90aa25ed0b6a6ca46f51020000000600736974655f6100000001ff3f00000000020000200000000400000010000000000000000000000600736974655f6201010202ff3f00000101010000000200002000000000000200000000020000000500616c70686193010600060072756c655f31040062657461a2010700060072756c655f3200000000"

const (
	goldenV2PayloadSHA256 = "25ed0b6a6ca46f51a6f71daa9fd290f2e4cef91d31ff5d7b68d54cd5843d90aa"
	goldenV2PackSHA256    = "a164214372cb3083024606927306a2d97328007818f9033921bcf50168cdefc5"
	goldenV2BuildID       = "25ed0b6a6ca46f51"
)

const goldenSectionsPolicyJSON = `{
  "sites": [
    {
      "id": "site_b",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "policy": {
        "schema_version": 1,
        "mode": "observe",
        "fail_mode": "open",
        "allowlist": {
          "enabled": true,
          "rules": [
            {
              "id": "rule_b",
              "cidr": "2001:db8::/32",
              "path": {"type": "prefix", "value": "/assets"},
              "methods": ["GET", "HEAD"],
              "expires_at": "2099-01-01T00:00:00Z",
              "bypass_mask": 5,
              "enabled": true
            }
          ]
        },
        "http": {"enabled": false},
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
    },
    {
      "id": "site_a",
      "mode": "enforce",
      "fail_mode": "closed",
      "block_level": "medium",
      "policy": {
        "schema_version": 1,
        "mode": "enforce",
        "fail_mode": "closed",
        "allowlist": {
          "enabled": true,
          "rules": [
            {
              "id": "rule_disabled",
              "cidr": "192.0.2.9",
              "path": {"type": "any"},
              "methods": [],
              "expires_at": null,
              "bypass_mask": 4,
              "enabled": false
            },
            {
              "id": "rule_a",
              "cidr": "192.0.2.0/24",
              "path": {"type": "exact", "value": "/health"},
              "methods": ["GET"],
              "expires_at": null,
              "bypass_mask": 0,
              "enabled": true
            },
            {
              "id": "rule_expired",
              "cidr": "192.0.2.10",
              "path": {"type": "any"},
              "methods": [],
              "expires_at": "2020-01-01T00:00:00Z",
              "bypass_mask": 4,
              "enabled": true
            }
          ]
        },
        "http": {
          "enabled": true,
          "allowed_methods": ["POST", "GET", "HEAD"],
          "max_url_bytes": 4096,
          "max_header_count": 32,
          "max_header_bytes": 32768,
          "max_body_bytes": 1048576,
          "max_upload_bytes": 524288,
          "allowed_content_types": ["Text/Plain; charset=utf-8", "application/json"]
        },
        "waf": {
          "common": {"enabled": false, "block_level": "medium"},
          "vuln": {"enabled": true, "rule_overrides": {}},
          "body": {
            "mode": "buffer",
            "window_bytes": 131072,
            "overlap_bytes": 8192,
            "stream_limit": 33554432,
            "stream_forward": false,
            "overflow": "observe"
          }
        }
      },
      "rules": [
        {"rule_id": "rule_1", "literal": "alpha", "status": 403, "stage": 6}
      ]
    }
  ]
}`

const goldenSectionsPayloadHex = "020000000600736974655f6101010102ff3f00000200010000000200002000000000000200000000010000000500616c70686193010600060072756c655f310600736974655f6200000001ff3f0000010000000000010000100000000000010000000000000000020000000800000000000000aa00000000000000030000000600736974655f61060072756c655f610c003139322e302e322e302f32340107002f6865616c7468010000000000000000000000000100000600736974655f62060072756c655f620d00323030313a6462383a3a2f33320207002f617373657473030000008023a5f200000000050100000600736974655f610d0072756c655f64697361626c656409003139322e302e322e390000000000000000000000000000000400000002000000000000004400000000000000010000000600736974655f61001000002000000000800000000010000000080007000000020010006170706c69636174696f6e2f6a736f6e0a00746578742f706c61696e"

const goldenSectionsPackHex = "5741465f5041434b02004000000000007901000000000000225fc7f8cfe77f9299df331574ce487db99d5f40c100c08e0e35828547e0a642225fc7f8cfe77f92020000000600736974655f6101010102ff3f00000200010000000200002000000000000200000000010000000500616c70686193010600060072756c655f310600736974655f6200000001ff3f0000010000000000010000100000000000010000000000000000020000000800000000000000aa00000000000000030000000600736974655f61060072756c655f610c003139322e302e322e302f32340107002f6865616c7468010000000000000000000000000100000600736974655f62060072756c655f620d00323030313a6462383a3a2f33320207002f617373657473030000008023a5f200000000050100000600736974655f610d0072756c655f64697361626c656409003139322e302e322e390000000000000000000000000000000400000002000000000000004400000000000000010000000600736974655f61001000002000000000800000000010000000080007000000020010006170706c69636174696f6e2f6a736f6e0a00746578742f706c61696e"

const (
	goldenSectionsPayloadSHA256 = "225fc7f8cfe77f9299df331574ce487db99d5f40c100c08e0e35828547e0a642"
	goldenSectionsPackSHA256    = "a0ca3695d913979374c50f205cc9413783867521686e0f1072981e6f44afa9fc"
)

const goldenExceptionsPolicyJSON = `{
  "sites": [
    {
      "id": "site_b",
      "mode": "enforce",
      "fail_mode": "closed",
      "block_level": "low",
      "policy": {
        "exceptions": {
          "enabled": true,
          "rules": [
            {
              "id": "exc_b",
              "target": {"kind": "family", "value": "common"},
              "path": {"type": "any"},
              "methods": [],
              "cidrs": [],
              "expires_at": null,
              "enabled": true
            }
          ]
        },
        "http": {"enabled": false},
        "waf": {"vuln": {"enabled": false}}
      },
      "rules": []
    },
    {
      "id": "site_a",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "policy": {
        "exceptions": {
          "enabled": true,
          "rules": [
            {
              "id": "exc_disabled",
              "target": {"kind": "family", "value": "common"},
              "path": {"type": "any"},
              "methods": [],
              "cidrs": [],
              "expires_at": null,
              "enabled": false
            },
            {
              "id": "exc_expired",
              "target": {"kind": "family", "value": "common"},
              "path": {"type": "any"},
              "methods": [],
              "cidrs": [],
              "expires_at": "2020-01-01T00:00:00Z",
              "enabled": true
            },
            {
              "id": "exc_b",
              "target": {"kind": "rule_id", "value": "sqli.union"},
              "path": {"type": "prefix", "value": "/api/search"},
              "methods": ["POST", "GET"],
              "cidrs": ["2001:DB8::/32", "192.0.2.0/24"],
              "expires_at": "2099-01-01T00:00:00Z",
              "enabled": true
            },
            {
              "id": "exc_a",
              "target": {"kind": "family", "value": "vuln"},
              "path": {"type": "exact", "value": "/health"},
              "methods": ["GET"],
              "cidrs": ["10.0.0.0/8"],
              "expires_at": null,
              "enabled": true
            }
          ]
        },
        "http": {"enabled": false},
        "waf": {"vuln": {"enabled": false}}
      },
      "rules": []
    }
  ]
}`

const goldenExceptionsPayloadHex = "020000000600736974655f6100000101ff3f00000100000000000100001000000000000100000000000000000600736974655f6200000101ff3f0000010000000000010000100000000000010000000000000000010000000300000000000000ce00000000000000020000000600736974655f610200000005006578635f6102040076756c6e0107002f6865616c746801000000010000000a0031302e302e302e302f3800000000000000000100000005006578635f62010a0073716c692e756e696f6e020b002f6170692f73656172636805000000020000000c003139322e302e322e302f32340d00323030313a6462383a3a2f33328023a5f200000000010000000600736974655f620100000005006578635f62020600636f6d6d6f6e0000000000000000000000000000000000000001000000"

const goldenExceptionsPackHex = "5741465f5041434b02004000000000003601000000000000fd8d9394069505e4a83f388661bad3504f5b8f556d8d9d28ffff4ac0b5dfe347fd8d9394069505e4020000000600736974655f6100000101ff3f00000100000000000100001000000000000100000000000000000600736974655f6200000101ff3f0000010000000000010000100000000000010000000000000000010000000300000000000000ce00000000000000020000000600736974655f610200000005006578635f6102040076756c6e0107002f6865616c746801000000010000000a0031302e302e302e302f3800000000000000000100000005006578635f62010a0073716c692e756e696f6e020b002f6170692f73656172636805000000020000000c003139322e302e322e302f32340d00323030313a6462383a3a2f33328023a5f200000000010000000600736974655f620100000005006578635f62020600636f6d6d6f6e0000000000000000000000000000000000000001000000"

const goldenExceptionsSectionPayloadHex = "020000000600736974655f610200000005006578635f6102040076756c6e0107002f6865616c746801000000010000000a0031302e302e302e302f3800000000000000000100000005006578635f62010a0073716c692e756e696f6e020b002f6170692f73656172636805000000020000000c003139322e302e322e302f32340d00323030313a6462383a3a2f33328023a5f200000000010000000600736974655f620100000005006578635f62020600636f6d6d6f6e0000000000000000000000000000000000000001000000"

const (
	goldenExceptionsPayloadSHA256 = "fd8d9394069505e4a83f388661bad3504f5b8f556d8d9d28ffff4ac0b5dfe347"
	goldenExceptionsPackSHA256    = "40a06c2c0948de4788eed4ea280ef56efef121b8c4b9a2d0e774e0c52489a4fa"
)

type decodedV2Rule struct {
	literal string
	status  uint16
	stage   uint8
	ruleID  string
}

type decodedV2Site struct {
	id               string
	mode             uint8
	failMode         uint8
	blockLevel       uint8
	flags            uint8
	commonFamilyMask uint32
	bodyMode         uint8
	streamForward    uint8
	overflow         uint8
	reserved         uint8
	windowBytes      uint32
	overlapBytes     uint32
	streamLimit      uint64
	rules            []decodedV2Rule
}

type decodedV2Section struct {
	sectionType uint32
	flags       uint32
	offset      int
	payload     []byte
}

type decodedAllowlistRule struct {
	id         string
	siteID     string
	cidr       string
	pathKind   uint8
	path       string
	methodMask uint32
	expiresAt  uint64
	bypassMask uint8
	enabled    uint8
	reserved   uint16
}

type decodedHTTPEntry struct {
	siteID         string
	maxURLBytes    uint32
	maxHeaderCount uint32
	maxHeaderBytes uint32
	maxBodyBytes   uint32
	maxUploadBytes uint32
	methodMask     uint32
	contentTypes   []string
}

type decodedExceptionRule struct {
	id         string
	targetKind uint8
	target     string
	pathKind   uint8
	path       string
	methodMask uint32
	cidrs      []string
	expiresAt  uint64
	enabled    uint8
	reserved   [3]byte
}

type decodedExceptionSite struct {
	siteID string
	rules  []decodedExceptionRule
}

func TestCompileV2GoldenAndDeterministic(t *testing.T) {
	t.Parallel()

	source, err := LoadPolicy(strings.NewReader(goldenV2PolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	first, err := CompileV2(source)
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}

	wantPack, err := hex.DecodeString(goldenV2PackHex)
	if err != nil {
		t.Fatalf("decode golden v2 pack: %v", err)
	}
	wantPayload, err := hex.DecodeString(goldenV2PayloadHex)
	if err != nil {
		t.Fatalf("decode golden v2 payload: %v", err)
	}
	if !bytes.Equal(first.Bytes, wantPack) {
		t.Fatalf("pack bytes = %x, want %x", first.Bytes, wantPack)
	}
	if !bytes.Equal(first.Payload, wantPayload) {
		t.Fatalf("payload = %x, want %x", first.Payload, wantPayload)
	}
	if first.FormatVersion != FormatVersionV2 {
		t.Fatalf("artifact format version = %d", first.FormatVersion)
	}
	if got := hex.EncodeToString(first.PayloadHash[:]); got != goldenV2PayloadSHA256 {
		t.Fatalf("payload sha256 = %s, want %s", got, goldenV2PayloadSHA256)
	}
	if got := hex.EncodeToString(first.PackHash[:]); got != goldenV2PackSHA256 {
		t.Fatalf("pack sha256 = %s, want %s", got, goldenV2PackSHA256)
	}
	if got := first.BuildIDHex(); got != goldenV2BuildID {
		t.Fatalf("build id = %s, want %s", got, goldenV2BuildID)
	}

	if len(first.Bytes) != HeaderSize+len(first.Payload) {
		t.Fatalf("pack length = %d, want %d", len(first.Bytes), HeaderSize+len(first.Payload))
	}
	if string(first.Bytes[:8]) != Magic {
		t.Fatalf("magic = %q", first.Bytes[:8])
	}
	if got := binary.LittleEndian.Uint16(first.Bytes[8:10]); got != FormatVersionV2 {
		t.Fatalf("format version = %d", got)
	}
	if got := binary.LittleEndian.Uint16(first.Bytes[10:12]); got != HeaderSize {
		t.Fatalf("header size = %d", got)
	}
	if got := binary.LittleEndian.Uint32(first.Bytes[12:16]); got != FlagsNone {
		t.Fatalf("header flags = %d", got)
	}
	if got := binary.LittleEndian.Uint64(first.Bytes[16:24]); got != uint64(len(first.Payload)) {
		t.Fatalf("payload length = %d", got)
	}
	if !bytes.Equal(first.Bytes[24:56], first.PayloadHash[:]) {
		t.Fatal("header payload hash mismatch")
	}
	if !bytes.Equal(first.Bytes[56:64], first.BuildID[:]) {
		t.Fatal("header build id mismatch")
	}

	sites, sectionCount := decodeV2Payload(t, first.Payload)
	if sectionCount != 0 {
		t.Fatalf("section count = %d, want 0", sectionCount)
	}
	if len(sites) != 2 {
		t.Fatalf("site count = %d, want 2", len(sites))
	}
	if sites[0].id != "site_a" || sites[1].id != "site_b" {
		t.Fatalf("site order = %q, %q", sites[0].id, sites[1].id)
	}
	wantA := decodedV2Site{
		id:               "site_a",
		mode:             modeObserve,
		failMode:         failOpen,
		blockLevel:       blockHigh,
		flags:            SiteFlagCommonEnabled,
		commonFamilyMask: ruledata.FamilyMaskAll,
		bodyMode:         BodyModeHeaderOnly,
		streamForward:    0,
		overflow:         BodyOverflowAllow,
		windowBytes:      8192,
		overlapBytes:     1024,
		streamLimit:      4096,
	}
	wantB := decodedV2Site{
		id:               "site_b",
		mode:             modeEnforce,
		failMode:         failClosed,
		blockLevel:       blockLow,
		flags:            SiteFlagVulnEnabled,
		commonFamilyMask: ruledata.FamilyMaskAll,
		bodyMode:         BodyModeStream,
		streamForward:    1,
		overflow:         BodyOverflowObserve,
		windowBytes:      131072,
		overlapBytes:     8192,
		streamLimit:      33554432,
		rules: []decodedV2Rule{
			{literal: "alpha", status: 403, stage: byte(StageWAFCommon), ruleID: "rule_1"},
			{literal: "beta", status: 418, stage: byte(StageWAFVuln), ruleID: "rule_2"},
		},
	}
	if !equalV2Site(sites[0], wantA) {
		t.Fatalf("site_a = %+v, want %+v", sites[0], wantA)
	}
	if !equalV2Site(sites[1], wantB) {
		t.Fatalf("site_b = %+v, want %+v", sites[1], wantB)
	}

	// Semantic reordering must not affect one byte of output.
	reordered := `{"sites":[{"rules":[],"policy":{"allowlist":{"enabled":false,"rules":[]},"http":{"enabled":false},"waf":{"body":{"overflow":"allow","stream_forward":false,"stream_limit":4096,"overlap_bytes":1024,"window_bytes":8192,"mode":"header_only"},"vuln":{"enabled":false,"rule_overrides":{}},"common":{"block_level":"high","enabled":true}},"fail_mode":"open","mode":"observe","schema_version":1},"block_level":"high","fail_mode":"open","mode":"observe","id":"site_a"},` +
		`{"rules":[{"stage":6,"status":403,"literal":"alpha","rule_id":"rule_1"},` +
		`{"stage":7,"status":418,"literal":"beta","rule_id":"rule_2"}],` +
		`"policy":{"schema_version":1,"mode":"enforce","fail_mode":"closed","allowlist":{"enabled":false,"rules":[]},"http":{"enabled":false},"waf":{"common":{"enabled":false,"block_level":"low"},"vuln":{"enabled":true,"rule_overrides":{}},"body":{"mode":"stream","window_bytes":131072,"overlap_bytes":8192,"stream_limit":33554432,"stream_forward":true,"overflow":"observe"}}},` +
		`"block_level":"low","fail_mode":"closed","mode":"enforce","id":"site_b"}]}`
	reorderedPolicy, err := LoadPolicy(strings.NewReader(reordered))
	if err != nil {
		t.Fatalf("LoadPolicy reordered: %v", err)
	}
	second, err := CompileV2(reorderedPolicy)
	if err != nil {
		t.Fatalf("CompileV2 reordered: %v", err)
	}
	if !bytes.Equal(first.Bytes, second.Bytes) {
		t.Fatal("reordered policy produced different v2 pack bytes")
	}

	third, err := CompileV2(source)
	if err != nil {
		t.Fatalf("CompileV2 repeat: %v", err)
	}
	if !bytes.Equal(first.Bytes, third.Bytes) {
		t.Fatal("repeated v2 compile produced different pack bytes")
	}
}

func TestCompileV2SectionsGoldenAndOffsets(t *testing.T) {
	t.Parallel()

	source, err := LoadPolicy(strings.NewReader(goldenSectionsPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	artifact, err := CompileV2At(source, now)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}

	wantPayload, err := hex.DecodeString(goldenSectionsPayloadHex)
	if err != nil {
		t.Fatalf("decode golden payload: %v", err)
	}
	wantPack, err := hex.DecodeString(goldenSectionsPackHex)
	if err != nil {
		t.Fatalf("decode golden pack: %v", err)
	}
	if !bytes.Equal(artifact.Payload, wantPayload) {
		t.Fatalf("payload = %x, want %x", artifact.Payload, wantPayload)
	}
	if !bytes.Equal(artifact.Bytes, wantPack) {
		t.Fatalf("pack = %x, want %x", artifact.Bytes, wantPack)
	}
	if got := hex.EncodeToString(artifact.PayloadHash[:]); got != goldenSectionsPayloadSHA256 {
		t.Fatalf("payload sha256 = %s, want %s", got, goldenSectionsPayloadSHA256)
	}
	if got := hex.EncodeToString(artifact.PackHash[:]); got != goldenSectionsPackSHA256 {
		t.Fatalf("pack sha256 = %s, want %s", got, goldenSectionsPackSHA256)
	}

	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sites) != 2 {
		t.Fatalf("site count = %d", len(sites))
	}
	if len(sections) != 2 {
		t.Fatalf("section count = %d, want 2", len(sections))
	}
	if sections[0].sectionType != SectionTypeAllowlistScoped || sections[1].sectionType != SectionTypeHTTP {
		t.Fatalf("section types = %d, %d", sections[0].sectionType, sections[1].sectionType)
	}
	if sections[0].offset != 107 || sections[1].offset != 293 {
		t.Fatalf("section offsets = %d, %d, want 107, 293", sections[0].offset, sections[1].offset)
	}
	if len(sections[0].payload) != 0xaa || len(sections[1].payload) != 0x44 {
		t.Fatalf("section payload lengths = %d, %d", len(sections[0].payload), len(sections[1].payload))
	}

	rules := decodeAllowlistSection(t, sections[0].payload)
	if len(rules) != 3 {
		t.Fatalf("allowlist rules = %d, want 3", len(rules))
	}
	wantRuleA := decodedAllowlistRule{
		id:         "rule_a",
		siteID:     "site_a",
		cidr:       "192.0.2.0/24",
		pathKind:   allowlistPathExact,
		path:       "/health",
		methodMask: sitepolicy.MethodMaskGET,
		enabled:    1,
	}
	wantRuleB := decodedAllowlistRule{
		id:         "rule_b",
		siteID:     "site_b",
		cidr:       "2001:db8::/32",
		pathKind:   allowlistPathPrefix,
		path:       "/assets",
		methodMask: sitepolicy.MethodMaskGET | sitepolicy.MethodMaskHEAD,
		expiresAt:  uint64(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).Unix()),
		bypassMask: sitepolicy.BypassGeo | sitepolicy.BypassHTTP,
		enabled:    1,
	}
	wantDisabled := decodedAllowlistRule{
		id:         "rule_disabled",
		siteID:     "site_a",
		cidr:       "192.0.2.9",
		pathKind:   allowlistPathAny,
		bypassMask: sitepolicy.BypassHTTP,
		enabled:    0,
	}
	for i, want := range []decodedAllowlistRule{wantRuleA, wantRuleB, wantDisabled} {
		if rules[i] != want {
			t.Fatalf("allowlist rule %d = %+v, want %+v", i, rules[i], want)
		}
	}

	entries := decodeHTTPSection(t, sections[1].payload)
	if len(entries) != 1 {
		t.Fatalf("http entries = %d, want 1", len(entries))
	}
	wantEntry := decodedHTTPEntry{
		siteID:         "site_a",
		maxURLBytes:    4096,
		maxHeaderCount: 32,
		maxHeaderBytes: 32768,
		maxBodyBytes:   1048576,
		maxUploadBytes: 524288,
		methodMask:     sitepolicy.MethodMaskGET | sitepolicy.MethodMaskHEAD | sitepolicy.MethodMaskPOST,
		contentTypes:   []string{"application/json", "text/plain"},
	}
	if !reflect.DeepEqual(entries[0], wantEntry) {
		t.Fatalf("http entry = %+v, want %+v", entries[0], wantEntry)
	}

	// Reordering sites, rules, methods, and Content-Type values must not
	// change any output byte.
	reordered := source
	reordered.Sites = append([]Site(nil), source.Sites...)
	slices.Reverse(reordered.Sites)
	for i := range reordered.Sites {
		if reordered.Sites[i].Policy == nil {
			continue
		}
		doc := *reordered.Sites[i].Policy
		doc.Allowlist.Rules = append([]sitepolicy.AllowlistRule(nil), doc.Allowlist.Rules...)
		slices.Reverse(doc.Allowlist.Rules)
		doc.HTTP.AllowedMethods = append([]string(nil), doc.HTTP.AllowedMethods...)
		slices.Reverse(doc.HTTP.AllowedMethods)
		doc.HTTP.AllowedContentTypes = append([]string(nil), doc.HTTP.AllowedContentTypes...)
		slices.Reverse(doc.HTTP.AllowedContentTypes)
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

func TestCompileV2ExceptionsGoldenAndBoundaries(t *testing.T) {
	t.Parallel()

	source, err := LoadPolicy(strings.NewReader(goldenExceptionsPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	artifact, err := CompileV2At(source, now)
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}

	wantPayload, err := hex.DecodeString(goldenExceptionsPayloadHex)
	if err != nil {
		t.Fatalf("decode golden payload: %v", err)
	}
	wantPack, err := hex.DecodeString(goldenExceptionsPackHex)
	if err != nil {
		t.Fatalf("decode golden pack: %v", err)
	}
	wantSection, err := hex.DecodeString(goldenExceptionsSectionPayloadHex)
	if err != nil {
		t.Fatalf("decode golden section: %v", err)
	}
	if !bytes.Equal(artifact.Payload, wantPayload) {
		t.Fatalf("payload = %x, want %x", artifact.Payload, wantPayload)
	}
	if !bytes.Equal(artifact.Bytes, wantPack) {
		t.Fatalf("pack = %x, want %x", artifact.Bytes, wantPack)
	}
	if got := hex.EncodeToString(artifact.PayloadHash[:]); got != goldenExceptionsPayloadSHA256 {
		t.Fatalf("payload sha256 = %s, want %s", got, goldenExceptionsPayloadSHA256)
	}
	if got := hex.EncodeToString(artifact.PackHash[:]); got != goldenExceptionsPackSHA256 {
		t.Fatalf("pack sha256 = %s, want %s", got, goldenExceptionsPackSHA256)
	}

	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sites) != 2 {
		t.Fatalf("site count = %d", len(sites))
	}
	if len(sections) != 1 {
		t.Fatalf("section count = %d, want 1", len(sections))
	}
	if sections[0].sectionType != SectionTypeExceptions {
		t.Fatalf("section type = %d, want %d", sections[0].sectionType, SectionTypeExceptions)
	}
	if sections[0].flags != 0 {
		t.Fatalf("section flags = %d, want 0", sections[0].flags)
	}
	if sections[0].offset != 88 {
		t.Fatalf("section offset = %d, want 88", sections[0].offset)
	}
	if len(sections[0].payload) != 206 {
		t.Fatalf("section payload length = %d, want 206", len(sections[0].payload))
	}
	if !bytes.Equal(sections[0].payload, wantSection) {
		t.Fatalf("section payload = %x, want %x", sections[0].payload, wantSection)
	}

	exceptions := decodeExceptionsSection(t, sections[0].payload)
	if len(exceptions) != 2 {
		t.Fatalf("exception sites = %d, want 2", len(exceptions))
	}
	if exceptions[0].siteID != "site_a" || exceptions[1].siteID != "site_b" {
		t.Fatalf("exception site order = %q, %q", exceptions[0].siteID, exceptions[1].siteID)
	}
	if len(exceptions[0].rules) != 2 {
		t.Fatalf("site_a exception rules = %d, want 2", len(exceptions[0].rules))
	}
	wantRuleA := decodedExceptionRule{
		id:         "exc_a",
		targetKind: exceptionTargetFamily,
		target:     "vuln",
		pathKind:   exceptionPathExact,
		path:       "/health",
		methodMask: sitepolicy.MethodMaskGET,
		cidrs:      []string{"10.0.0.0/8"},
		enabled:    1,
	}
	wantRuleB := decodedExceptionRule{
		id:         "exc_b",
		targetKind: exceptionTargetRuleID,
		target:     "sqli.union",
		pathKind:   exceptionPathPrefix,
		path:       "/api/search",
		methodMask: sitepolicy.MethodMaskGET | sitepolicy.MethodMaskPOST,
		cidrs:      []string{"192.0.2.0/24", "2001:db8::/32"},
		expiresAt:  uint64(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC).Unix()),
		enabled:    1,
	}
	for i, want := range []decodedExceptionRule{wantRuleA, wantRuleB} {
		if !reflect.DeepEqual(exceptions[0].rules[i], want) {
			t.Fatalf("site_a exception rule %d = %+v, want %+v", i, exceptions[0].rules[i], want)
		}
	}
	wantSiteB := decodedExceptionRule{
		id:         "exc_b",
		targetKind: exceptionTargetFamily,
		target:     "common",
		pathKind:   exceptionPathAny,
		cidrs:      []string{},
		enabled:    1,
	}
	if len(exceptions[1].rules) != 1 || !reflect.DeepEqual(exceptions[1].rules[0], wantSiteB) {
		t.Fatalf("site_b exception rules = %+v, want %+v", exceptions[1].rules, wantSiteB)
	}

	// Reordering sites, exception rules, methods, and CIDRs must not change
	// any output byte.
	reordered := source
	reordered.Sites = append([]Site(nil), source.Sites...)
	slices.Reverse(reordered.Sites)
	for i := range reordered.Sites {
		if reordered.Sites[i].Policy == nil {
			continue
		}
		doc := *reordered.Sites[i].Policy
		doc.Exceptions.Rules = append([]sitepolicy.ExceptionRule(nil), doc.Exceptions.Rules...)
		slices.Reverse(doc.Exceptions.Rules)
		for j := range doc.Exceptions.Rules {
			doc.Exceptions.Rules[j].Methods = append([]string(nil), doc.Exceptions.Rules[j].Methods...)
			slices.Reverse(doc.Exceptions.Rules[j].Methods)
			doc.Exceptions.Rules[j].CIDRs = append([]string(nil), doc.Exceptions.Rules[j].CIDRs...)
			slices.Reverse(doc.Exceptions.Rules[j].CIDRs)
		}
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

func TestCompileV2ExceptionSectionOrderAndOffsets(t *testing.T) {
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
	artifact, err := CompileV2At(Policy{Sites: []Site{{
		ID:     "site_a",
		Policy: &doc,
	}}}, time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("CompileV2At: %v", err)
	}
	_, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sections) != 3 {
		t.Fatalf("section count = %d, want 3", len(sections))
	}
	wantTypes := []uint32{SectionTypeAllowlistScoped, SectionTypeHTTP, SectionTypeExceptions}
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

func TestCompileV2OmitsDisabledEmptyAndExpiredSections(t *testing.T) {
	t.Parallel()

	allowlistRule := sitepolicy.AllowlistRule{
		ID:      "rule_a",
		CIDR:    "192.0.2.1",
		Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Methods: []string{"GET"},
		Enabled: true,
	}
	exceptionRule := sitepolicy.ExceptionRule{
		ID:      "exc_a",
		Target:  sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetFamily, Value: "common"},
		Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Enabled: true,
	}

	tests := []struct {
		name      string
		mutate    func(*sitepolicy.Document)
		now       time.Time
		wantTypes []uint32
	}{
		{
			name: "all disabled",
			mutate: func(doc *sitepolicy.Document) {
				doc.Allowlist.Enabled = false
				doc.Allowlist.Rules = []sitepolicy.AllowlistRule{allowlistRule}
				doc.HTTP.Enabled = false
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "expired only",
			mutate: func(doc *sitepolicy.Document) {
				doc.Allowlist.Enabled = true
				expires := "2020-01-01T00:00:00Z"
				rule := allowlistRule
				rule.ExpiresAt = &expires
				doc.Allowlist.Rules = []sitepolicy.AllowlistRule{rule}
				doc.HTTP.Enabled = false
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "allowlist only",
			mutate: func(doc *sitepolicy.Document) {
				doc.Allowlist.Enabled = true
				doc.Allowlist.Rules = []sitepolicy.AllowlistRule{allowlistRule}
				doc.HTTP.Enabled = false
			},
			now:       time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
			wantTypes: []uint32{SectionTypeAllowlistScoped},
		},
		{
			name: "http only",
			mutate: func(doc *sitepolicy.Document) {
				doc.Allowlist.Enabled = false
				doc.Allowlist.Rules = []sitepolicy.AllowlistRule{allowlistRule}
				doc.HTTP.Enabled = true
			},
			now:       time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
			wantTypes: []uint32{SectionTypeHTTP},
		},
		{
			name: "expiry becomes excluded",
			mutate: func(doc *sitepolicy.Document) {
				doc.Allowlist.Enabled = true
				expires := "2026-12-14T13:00:00Z"
				rule := allowlistRule
				rule.ExpiresAt = &expires
				doc.Allowlist.Rules = []sitepolicy.AllowlistRule{rule}
				doc.HTTP.Enabled = false
			},
			now: time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC),
		},
		{
			name: "exceptions disabled",
			mutate: func(doc *sitepolicy.Document) {
				doc.HTTP.Enabled = false
				doc.Exceptions.Enabled = false
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{exceptionRule}
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "exceptions empty",
			mutate: func(doc *sitepolicy.Document) {
				doc.HTTP.Enabled = false
				doc.Exceptions.Enabled = true
				doc.Exceptions.Rules = nil
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "exceptions all disabled",
			mutate: func(doc *sitepolicy.Document) {
				doc.HTTP.Enabled = false
				doc.Exceptions.Enabled = true
				rule := exceptionRule
				rule.Enabled = false
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "exceptions expired only",
			mutate: func(doc *sitepolicy.Document) {
				doc.HTTP.Enabled = false
				doc.Exceptions.Enabled = true
				expires := "2020-01-01T00:00:00Z"
				rule := exceptionRule
				rule.ExpiresAt = &expires
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
		},
		{
			name: "exceptions only",
			mutate: func(doc *sitepolicy.Document) {
				doc.HTTP.Enabled = false
				doc.Exceptions.Enabled = true
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{exceptionRule}
			},
			now:       time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC),
			wantTypes: []uint32{SectionTypeExceptions},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := sitepolicy.Default()
			tt.mutate(&doc)
			artifact, err := CompileV2At(Policy{Sites: []Site{{
				ID:     "site_a",
				Policy: &doc,
			}}}, tt.now)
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

func TestCompileV2RejectsDuplicateAllowlistRuleAcrossSites(t *testing.T) {
	t.Parallel()

	makeDoc := func(cidr string) *sitepolicy.Document {
		doc := sitepolicy.Default()
		doc.HTTP.Enabled = false
		doc.Allowlist.Enabled = true
		doc.Allowlist.Rules = []sitepolicy.AllowlistRule{{
			ID:      "rule_a",
			CIDR:    cidr,
			Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			Enabled: true,
		}}
		return &doc
	}
	_, err := CompileV2(Policy{Sites: []Site{
		{ID: "site_a", Policy: makeDoc("192.0.2.1")},
		{ID: "site_b", Policy: makeDoc("192.0.2.2")},
	}})
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate allowlist rule error = %v", err)
	}
}

func TestCompileV2ExceptionExpiryBoundaryAndDisabledRules(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	atNow := now.Format(time.RFC3339)
	afterNow := now.Add(time.Second).Format(time.RFC3339)
	doc := sitepolicy.Default()
	doc.HTTP.Enabled = false
	doc.Exceptions.Enabled = true
	doc.Exceptions.Rules = []sitepolicy.ExceptionRule{
		{
			ID:        "exc_boundary",
			Target:    sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetFamily, Value: "common"},
			Path:      sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			ExpiresAt: &atNow,
			Enabled:   true,
		},
		{
			ID:        "exc_disabled",
			Target:    sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetFamily, Value: "common"},
			Path:      sitepolicy.PathSelector{Type: sitepolicy.PathAny},
			ExpiresAt: &afterNow,
			Enabled:   false,
		},
		{
			ID:        "exc_active",
			Target:    sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetRuleID, Value: "phase1.x"},
			Path:      sitepolicy.PathSelector{Type: sitepolicy.PathExact, Value: "/health"},
			Methods:   []string{"GET"},
			ExpiresAt: &afterNow,
			Enabled:   true,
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
	if len(sections) != 1 || sections[0].sectionType != SectionTypeExceptions {
		t.Fatalf("sections = %+v, want one exception section", sections)
	}
	sites := decodeExceptionsSection(t, sections[0].payload)
	if len(sites) != 1 || sites[0].siteID != "site_a" {
		t.Fatalf("exception sites = %+v", sites)
	}
	if len(sites[0].rules) != 1 {
		t.Fatalf("exception rules = %+v, want only exc_active", sites[0].rules)
	}
	rule := sites[0].rules[0]
	if rule.id != "exc_active" ||
		rule.expiresAt != uint64(now.Add(time.Second).Unix()) ||
		rule.methodMask != sitepolicy.MethodMaskGET ||
		rule.enabled != 1 {
		t.Fatalf("exception rule = %+v", rule)
	}
}

func TestCompileV2RejectsMalformedExceptionRules(t *testing.T) {
	t.Parallel()

	baseRule := sitepolicy.ExceptionRule{
		ID:      "exc_a",
		Target:  sitepolicy.ExceptionTarget{Kind: sitepolicy.ExceptionTargetFamily, Value: "common"},
		Path:    sitepolicy.PathSelector{Type: sitepolicy.PathAny},
		Enabled: true,
	}
	tests := []struct {
		name   string
		mutate func(*sitepolicy.Document)
		want   string
	}{
		{
			name: "duplicate id",
			mutate: func(doc *sitepolicy.Document) {
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{baseRule, baseRule}
			},
			want: "duplicate rule id",
		},
		{
			name: "unknown target kind",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Target.Kind = "path"
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "must be rule_id or family",
		},
		{
			name: "empty target value",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Target.Value = ""
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "target: value must not be empty",
		},
		{
			name: "unknown path kind",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Path = sitepolicy.PathSelector{Type: "regex", Value: "/.*"}
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "must be any, exact, or prefix",
		},
		{
			name: "path missing slash",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.Path = sitepolicy.PathSelector{Type: sitepolicy.PathPrefix, Value: "api"}
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "must start with '/'",
		},
		{
			name: "invalid CIDR",
			mutate: func(doc *sitepolicy.Document) {
				rule := baseRule
				rule.CIDRs = []string{"not-an-ip"}
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "invalid IP",
		},
		{
			name: "invalid expiry",
			mutate: func(doc *sitepolicy.Document) {
				expires := "2026-12-14"
				rule := baseRule
				rule.ExpiresAt = &expires
				doc.Exceptions.Rules = []sitepolicy.ExceptionRule{rule}
			},
			want: "RFC3339",
		},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := sitepolicy.Default()
			doc.Exceptions.Enabled = true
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

func TestCompileV2MapsLegacySiteFieldsAndDefaults(t *testing.T) {
	t.Parallel()

	policy, err := LoadPolicy(strings.NewReader(goldenPolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	artifact, err := CompileV2(policy)
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	sites, sections := decodeV2PayloadSections(t, artifact.Payload)
	if len(sections) != 0 {
		t.Fatalf("sections = %+v, want defaults with HTTP limits disabled", sections)
	}
	if len(sites) != 2 {
		t.Fatalf("site count = %d", len(sites))
	}

	// The site mode/fail_mode/block_level fields override the documented
	// defaults, and the default Document Body/vuln policy is emitted for both
	// sites.
	wantA := decodedV2Site{
		id:               "site_a",
		mode:             modeObserve,
		failMode:         failOpen,
		blockLevel:       blockHigh,
		flags:            SiteFlagCommonEnabled | SiteFlagVulnEnabled,
		commonFamilyMask: ruledata.FamilyMaskAll,
		bodyMode:         BodyModeStream,
		streamForward:    0,
		overflow:         BodyOverflowBlock,
		windowBytes:      65536,
		overlapBytes:     4096,
		streamLimit:      16777216,
	}
	wantB := decodedV2Site{
		id:               "site_b",
		mode:             modeEnforce,
		failMode:         failClosed,
		blockLevel:       blockLow,
		flags:            SiteFlagCommonEnabled | SiteFlagVulnEnabled,
		commonFamilyMask: ruledata.FamilyMaskAll,
		bodyMode:         BodyModeStream,
		streamForward:    0,
		overflow:         BodyOverflowBlock,
		windowBytes:      65536,
		overlapBytes:     4096,
		streamLimit:      16777216,
		rules: []decodedV2Rule{
			{literal: "alpha", status: 403, stage: byte(StageWAFCommon), ruleID: "rule_1"},
			{literal: "beta", status: 418, stage: byte(StageWAFVuln), ruleID: "rule_2"},
		},
	}
	if !equalV2Site(sites[0], wantA) {
		t.Fatalf("site_a = %+v, want %+v", sites[0], wantA)
	}
	if !equalV2Site(sites[1], wantB) {
		t.Fatalf("site_b = %+v, want %+v", sites[1], wantB)
	}

}

func TestCompileV2RejectsInvalidBodyPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*sitepolicy.Document)
		want   string
	}{
		{
			name:   "window below minimum",
			mutate: func(doc *sitepolicy.Document) { doc.WAF.Body.WindowBytes = sitepolicy.MinWindowBytes - 1 },
			want:   "window_bytes must be between",
		},
		{
			name:   "window above maximum",
			mutate: func(doc *sitepolicy.Document) { doc.WAF.Body.WindowBytes = sitepolicy.MaxWindowBytes + 1 },
			want:   "window_bytes must be between",
		},
		{
			name:   "overlap below minimum",
			mutate: func(doc *sitepolicy.Document) { doc.WAF.Body.OverlapBytes = sitepolicy.MinOverlapBytes - 1 },
			want:   "overlap_bytes must be at least",
		},
		{
			name:   "overlap equals window",
			mutate: func(doc *sitepolicy.Document) { doc.WAF.Body.OverlapBytes = doc.WAF.Body.WindowBytes },
			want:   "overlap_bytes must be less than",
		},
		{
			name: "stream forward with buffer",
			mutate: func(doc *sitepolicy.Document) {
				doc.WAF.Body.Mode = sitepolicy.BodyModeBuffer
				doc.WAF.Body.StreamForward = true
			},
			want: "stream_forward is only supported",
		},
		{
			name: "stream forward with header only",
			mutate: func(doc *sitepolicy.Document) {
				doc.WAF.Body.Mode = sitepolicy.BodyModeHeaderOnly
				doc.WAF.Body.StreamForward = true
			},
			want: "stream_forward is only supported",
		},
		{
			name:   "stream limit zero",
			mutate: func(doc *sitepolicy.Document) { doc.WAF.Body.StreamLimit = 0 },
			want:   "stream_limit must be between",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := sitepolicy.Default()
			tt.mutate(&doc)
			_, err := CompileV2(Policy{Sites: []Site{{
				ID:     "site_a",
				Rules:  nil,
				Policy: &doc,
			}}})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestCompileV2RejectsUnknownAndNonZeroSections(t *testing.T) {
	t.Parallel()

	for _, input := range []string{
		`{"sections":[{"kind":1}],"sites":[]}`,
		`{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","sections":[{"kind":1}]}]}`,
	} {
		input := input
		t.Run(input, func(t *testing.T) {
			t.Parallel()
			_, err := LoadPolicy(strings.NewReader(input))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("LoadPolicy(%s) error = %v, want unknown field", input, err)
			}
		})
	}

	artifact, err := CompileV2(Policy{})
	if err != nil {
		t.Fatalf("CompileV2 empty: %v", err)
	}
	if want := []byte{0, 0, 0, 0, 0, 0, 0, 0}; !bytes.Equal(artifact.Payload, want) {
		t.Fatalf("empty v2 payload = %x, want %x", artifact.Payload, want)
	}

	policy, err := LoadPolicy(strings.NewReader(goldenV2PolicyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	artifact, err = CompileV2(policy)
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	_, sectionCount := decodeV2Payload(t, artifact.Payload)
	if sectionCount != 0 {
		t.Fatalf("section count = %d, want 0", sectionCount)
	}
	if got := binary.LittleEndian.Uint32(artifact.Payload[len(artifact.Payload)-4:]); got != 0 {
		t.Fatalf("trailing section count = %d, want 0", got)
	}
}

func decodeV2Payload(t *testing.T, payload []byte) ([]decodedV2Site, uint32) {
	t.Helper()
	sites, sections := decodeV2PayloadSections(t, payload)
	return sites, uint32(len(sections))
}

func decodeV2PayloadSections(t *testing.T, payload []byte) ([]decodedV2Site, []decodedV2Section) {
	t.Helper()
	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("v2 payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	u64 := func() uint64 { return binary.LittleEndian.Uint64(take(8)) }
	text := func(n int) string { return string(take(n)) }

	siteCount := u32()
	sites := make([]decodedV2Site, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		site := decodedV2Site{
			id:               text(int(u16())),
			mode:             u8(),
			failMode:         u8(),
			blockLevel:       u8(),
			flags:            u8(),
			commonFamilyMask: u32(),
			bodyMode:         u8(),
			streamForward:    u8(),
			overflow:         u8(),
			reserved:         u8(),
			windowBytes:      u32(),
			overlapBytes:     u32(),
			streamLimit:      u64(),
		}
		ruleCount := u32()
		site.rules = make([]decodedV2Rule, 0, ruleCount)
		for j := uint32(0); j < ruleCount; j++ {
			rule := decodedV2Rule{
				literal: text(int(u16())),
				status:  u16(),
				stage:   u8(),
			}
			if reserved := u8(); reserved != 0 {
				t.Fatalf("rule reserved = %d", reserved)
			}
			rule.ruleID = text(int(u16()))
			site.rules = append(site.rules, rule)
		}
		sites = append(sites, site)
	}
	sectionCount := u32()
	sections := make([]decodedV2Section, 0, sectionCount)
	for i := uint32(0); i < sectionCount; i++ {
		offset := pos
		section := decodedV2Section{
			sectionType: u32(),
			flags:       u32(),
		}
		length := u64()
		if length > uint64(len(payload)-pos) {
			t.Fatalf("v2 section %d length %d exceeds remaining payload %d", i, length, len(payload)-pos)
		}
		section.offset = offset
		section.payload = take(int(length))
		if section.flags != 0 {
			t.Fatalf("v2 section %d flags = %d, want 0", i, section.flags)
		}
		sections = append(sections, section)
	}
	if pos != len(payload) {
		t.Fatalf("v2 payload has %d trailing bytes", len(payload)-pos)
	}
	return sites, sections
}

func decodeAllowlistSection(t *testing.T, payload []byte) []decodedAllowlistRule {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("allowlist payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	u64 := func() uint64 { return binary.LittleEndian.Uint64(take(8)) }
	text := func(n int) string { return string(take(n)) }

	ruleCount := u32()
	rules := make([]decodedAllowlistRule, 0, ruleCount)
	for i := uint32(0); i < ruleCount; i++ {
		rule := decodedAllowlistRule{
			siteID:     text(int(u16())),
			id:         text(int(u16())),
			cidr:       text(int(u16())),
			pathKind:   u8(),
			path:       text(int(u16())),
			methodMask: u32(),
			expiresAt:  u64(),
			bypassMask: u8(),
			enabled:    u8(),
			reserved:   u16(),
		}
		rules = append(rules, rule)
	}
	if pos != len(payload) {
		t.Fatalf("allowlist payload has %d trailing bytes", len(payload)-pos)
	}
	return rules
}

func decodeHTTPSection(t *testing.T, payload []byte) []decodedHTTPEntry {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("http payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	text := func(n int) string { return string(take(n)) }

	entryCount := u32()
	entries := make([]decodedHTTPEntry, 0, entryCount)
	for i := uint32(0); i < entryCount; i++ {
		entry := decodedHTTPEntry{
			siteID:         text(int(u16())),
			maxURLBytes:    u32(),
			maxHeaderCount: u32(),
			maxHeaderBytes: u32(),
			maxBodyBytes:   u32(),
			maxUploadBytes: u32(),
			methodMask:     u32(),
		}
		contentTypeCount := u16()
		entry.contentTypes = make([]string, 0, contentTypeCount)
		for j := uint16(0); j < contentTypeCount; j++ {
			entry.contentTypes = append(entry.contentTypes, text(int(u16())))
		}
		entries = append(entries, entry)
	}
	if pos != len(payload) {
		t.Fatalf("http payload has %d trailing bytes", len(payload)-pos)
	}
	return entries
}

func decodeExceptionsSection(t *testing.T, payload []byte) []decodedExceptionSite {
	t.Helper()

	pos := 0
	take := func(n int) []byte {
		t.Helper()
		if n < 0 || pos+n > len(payload) {
			t.Fatalf("exceptions payload truncated at offset %d reading %d bytes", pos, n)
		}
		out := payload[pos : pos+n]
		pos += n
		return out
	}
	u8 := func() uint8 { return take(1)[0] }
	u16 := func() uint16 { return binary.LittleEndian.Uint16(take(2)) }
	u32 := func() uint32 { return binary.LittleEndian.Uint32(take(4)) }
	u64 := func() uint64 { return binary.LittleEndian.Uint64(take(8)) }
	text := func(n int) string { return string(take(n)) }

	siteCount := u32()
	sites := make([]decodedExceptionSite, 0, siteCount)
	for i := uint32(0); i < siteCount; i++ {
		site := decodedExceptionSite{
			siteID: text(int(u16())),
		}
		ruleCount := u32()
		site.rules = make([]decodedExceptionRule, 0, ruleCount)
		for j := uint32(0); j < ruleCount; j++ {
			rule := decodedExceptionRule{
				id:         text(int(u16())),
				targetKind: u8(),
				target:     text(int(u16())),
				pathKind:   u8(),
				path:       text(int(u16())),
				methodMask: u32(),
			}
			cidrCount := u32()
			rule.cidrs = make([]string, 0, cidrCount)
			for k := uint32(0); k < cidrCount; k++ {
				rule.cidrs = append(rule.cidrs, text(int(u16())))
			}
			rule.expiresAt = u64()
			rule.enabled = u8()
			copy(rule.reserved[:], take(3))
			for _, reserved := range rule.reserved {
				if reserved != 0 {
					t.Fatalf("exception %q reserved bytes = %v", rule.id, rule.reserved)
				}
			}
			site.rules = append(site.rules, rule)
		}
		sites = append(sites, site)
	}
	if pos != len(payload) {
		t.Fatalf("exceptions payload has %d trailing bytes", len(payload)-pos)
	}
	return sites
}

func equalV2Site(a, b decodedV2Site) bool {
	if a.id != b.id || a.mode != b.mode || a.failMode != b.failMode ||
		a.blockLevel != b.blockLevel || a.flags != b.flags ||
		a.commonFamilyMask != b.commonFamilyMask ||
		a.bodyMode != b.bodyMode || a.streamForward != b.streamForward ||
		a.overflow != b.overflow || a.reserved != b.reserved ||
		a.windowBytes != b.windowBytes || a.overlapBytes != b.overlapBytes ||
		a.streamLimit != b.streamLimit || len(a.rules) != len(b.rules) {
		return false
	}
	for i := range a.rules {
		if a.rules[i] != b.rules[i] {
			return false
		}
	}
	return true
}

func TestCompileV2EmptyPolicyHashes(t *testing.T) {
	t.Parallel()

	artifact, err := CompileV2(Policy{})
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	wantPackHash := sha256.Sum256(artifact.Bytes)
	if artifact.PackHash != wantPackHash {
		t.Fatal("pack hash does not match bytes")
	}
	if artifact.FormatVersion != FormatVersionV2 {
		t.Fatalf("format version = %d", artifact.FormatVersion)
	}
}
