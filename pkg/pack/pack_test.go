package pack

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

func TestCompileV2EmptyPolicy(t *testing.T) {
	t.Parallel()

	artifact, err := CompileV2(Policy{})
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	if len(artifact.Payload) != 8 ||
		!bytes.Equal(artifact.Payload, make([]byte, 8)) {
		t.Fatalf("empty payload = %x, want 8 zero bytes", artifact.Payload)
	}
	if artifact.FormatVersion != FormatVersionV2 {
		t.Fatalf("format version = %d, want %d", artifact.FormatVersion, FormatVersionV2)
	}
	if got := binary.LittleEndian.Uint16(artifact.Bytes[8:10]); got != FormatVersionV2 {
		t.Fatalf("header format version = %d", got)
	}
	want := sha256.Sum256(artifact.Bytes)
	if artifact.PackHash != want {
		t.Fatalf("pack hash does not match bytes")
	}
}

func TestCompileV2RejectsMalformedPolicy(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		policy string
		want   string
	}{
		{
			name:   "unknown field",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[],"extra":true}]}`,
			want:   "unknown field",
		},
		{
			name:   "trailing json",
			policy: `{"sites":[]} {}`,
			want:   "multiple JSON values",
		},
		{
			name:   "null policy",
			policy: `null`,
			want:   "must be a JSON object",
		},
		{
			name:   "duplicate site",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high"},{"id":"site_a","mode":"enforce","fail_mode":"closed","block_level":"low"}]}`,
			want:   "duplicate site id",
		},
		{
			name:   "duplicate rule",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a","status":403,"stage":6},{"rule_id":"r1","literal":"b","status":403,"stage":6}]}]}`,
			want:   "duplicate rule id",
		},
		{
			name:   "empty literal",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"","status":403,"stage":6}]}]}`,
			want:   "literal must not be empty",
		},
		{
			name:   "nul literal",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a\u0000b","status":403,"stage":6}]}]}`,
			want:   "must not contain NUL",
		},
		{
			name:   "invalid mode",
			policy: `{"sites":[{"id":"site_a","mode":"detect","fail_mode":"open","block_level":"high"}]}`,
			want:   "must be observe or enforce",
		},
		{
			name:   "invalid fail mode",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"maybe","block_level":"high"}]}`,
			want:   "must be open or closed",
		},
		{
			name:   "invalid block level",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"none"}]}`,
			want:   "must be high, medium, or low",
		},
		{
			name:   "invalid stage",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a","status":403,"stage":5}]}]}`,
			want:   "stage 5",
		},
		{
			name:   "invalid status",
			policy: `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a","status":99,"stage":6}]}]}`,
			want:   "status 99",
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			policy, err := LoadPolicy(strings.NewReader(tt.policy))
			if err == nil {
				_, err = CompileV2(policy)
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestStageNames(t *testing.T) {
	t.Parallel()

	policyJSON := `{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a","status":403,"stage":"waf_common"},{"rule_id":"r2","literal":"b","status":403,"stage":"waf_vuln"}]}]}`
	policy, err := LoadPolicy(strings.NewReader(policyJSON))
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	artifact, err := CompileV2(policy)
	if err != nil {
		t.Fatalf("CompileV2: %v", err)
	}
	if len(artifact.Payload) == 0 {
		t.Fatal("empty payload")
	}
	if policy.Sites[0].Rules[0].Stage != StageWAFCommon || policy.Sites[0].Rules[1].Stage != StageWAFVuln {
		t.Fatalf("decoded stages = %d, %d", policy.Sites[0].Rules[0].Stage, policy.Sites[0].Rules[1].Stage)
	}

	_, err = LoadPolicy(strings.NewReader(`{"sites":[{"id":"site_a","mode":"observe","fail_mode":"open","block_level":"high","rules":[{"rule_id":"r1","literal":"a","status":403,"stage":"other"}]}]}`))
	if err == nil || !strings.Contains(err.Error(), "unknown stage") {
		t.Fatalf("unknown stage error = %v", err)
	}
}
