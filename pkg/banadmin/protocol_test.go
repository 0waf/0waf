package banadmin

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/0waf/0waf/pkg/ban"
)

func TestEncodeManualSectionGolden(t *testing.T) {
	t.Parallel()

	rules := []ban.Rule{
		{
			ID:      "ban_1",
			Scope:   ban.ScopeGlobal,
			CIDR:    "192.0.2.0/24",
			Enabled: true,
		},
	}
	got, err := EncodeManualSection(rules)
	if err != nil {
		t.Fatalf("EncodeManualSection: %v", err)
	}
	wantHex := "" +
		"01000000" + // count
		"01" + "01" + "04" + "18" + // scope global, enabled, IPv4, /24
		"c0000200" + "000000000000000000000000" + // address + padding
		"0000000000000000" + // site hash
		"0000000000000000" + // expires
		"0500" + "0000" + // id length + reserved
		hex.EncodeToString([]byte("ban_1"))
	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Fatalf("manual section hex mismatch:\n got %s\nwant %s", gotHex, wantHex)
	}

	siteID := "site_alpha"
	expires := "2026-12-19T00:00:00Z"
	rules = []ban.Rule{
		{
			ID:        "ban_b",
			Scope:     ban.ScopeSite,
			SiteID:    siteID,
			CIDR:      "::ffff:198.51.100.7",
			Enabled:   false,
			ExpiresAt: &expires,
		},
		{
			ID:      "ban_a",
			Scope:   ban.ScopeGlobal,
			CIDR:    "2001:db8::/32",
			Enabled: true,
		},
	}
	encoded, err := EncodeManualSection(rules)
	if err != nil {
		t.Fatalf("EncodeManualSection(site): %v", err)
	}
	if gotCount := binary.LittleEndian.Uint32(encoded[0:4]); gotCount != 2 {
		t.Fatalf("count = %d, want 2", gotCount)
	}
	// Rules are sorted by ID: ban_a first, then ban_b.
	firstLen := ManualMinBytes + len("ban_a")
	if got := string(encoded[4+40 : 4+firstLen]); got != "ban_a" {
		t.Fatalf("first rule id = %q, want ban_a", got)
	}
	second := encoded[4+firstLen:]
	if second[0] != 0 || second[1] != 0 || second[2] != 4 || second[3] != 32 {
		t.Fatalf("second rule header = %v, want site disabled IPv4 /32", second[:4])
	}
	if !bytes.Equal(second[4:8], []byte{198, 51, 100, 7}) {
		t.Fatalf("second rule IPv4 = %v", second[4:8])
	}
	if got := binary.LittleEndian.Uint64(second[20:28]); got != SiteHash(siteID) {
		t.Fatalf("second rule site hash = %d, want %d", got, SiteHash(siteID))
	}
	if got := binary.LittleEndian.Uint64(second[28:36]); got == 0 {
		t.Fatal("second rule expires_at was not encoded")
	}
}

func TestEncodeManualSectionRejectsInvalidRules(t *testing.T) {
	t.Parallel()

	tooLongID := strings.Repeat("x", 64)
	badExpiry := "tomorrow"
	cases := []struct {
		name  string
		rules []ban.Rule
	}{
		{
			name:  "too many rules",
			rules: make([]ban.Rule, MaxManualRules+1),
		},
		{
			name:  "invalid scope",
			rules: []ban.Rule{{ID: "ban_1", Scope: "any", CIDR: "192.0.2.1"}},
		},
		{
			name:  "invalid cidr",
			rules: []ban.Rule{{ID: "ban_1", Scope: ban.ScopeGlobal, CIDR: "192.0.2.1/24"}},
		},
		{
			name:  "empty id",
			rules: []ban.Rule{{ID: "", Scope: ban.ScopeGlobal, CIDR: "192.0.2.1"}},
		},
		{
			name:  "long id",
			rules: []ban.Rule{{ID: tooLongID, Scope: ban.ScopeGlobal, CIDR: "192.0.2.1"}},
		},
		{
			name: "bad expiry",
			rules: []ban.Rule{{
				ID: "ban_1", Scope: ban.ScopeGlobal, CIDR: "192.0.2.1", ExpiresAt: &badExpiry,
			}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeManualSection(tc.rules); err == nil {
				t.Fatal("EncodeManualSection returned nil error")
			}
		})
	}
}

func TestEncodePolicyGolden(t *testing.T) {
	t.Parallel()

	policy := ban.Policy{
		Enabled:       true,
		Threshold:     2,
		WindowSeconds: 60,
		TiersSeconds:  []int{600, 1200, 1800},
		BanScope:      ban.ScopeGlobal,
	}
	got, err := EncodePolicy(policy)
	if err != nil {
		t.Fatalf("EncodePolicy: %v", err)
	}
	wantHex := "" +
		"01" + "01" + "0000" + // enabled, scope global, reserved
		"02000000" + // threshold
		"3c000000" + // window
		"03000000" + // tiers count
		"00000000" + // reserved
		"58020000" + "b0040000" + "08070000" + // tiers
		"00000000" + "00000000" + "00000000" + "00000000" + "00000000" + // remaining tiers
		"80700000" // day offset 28800
	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Fatalf("policy hex mismatch:\n got %s\nwant %s", gotHex, wantHex)
	}
	if len(got) != PolicyWireBytes {
		t.Fatalf("policy length = %d, want %d", len(got), PolicyWireBytes)
	}
}

func TestEncodePolicyRejectsInvalidPolicy(t *testing.T) {
	t.Parallel()

	if _, err := EncodePolicy(ban.Policy{
		Enabled: true, Threshold: 0, WindowSeconds: 60,
		TiersSeconds: []int{60}, BanScope: ban.ScopeSite,
	}); err == nil {
		t.Fatal("EncodePolicy(threshold=0) = nil error, want error")
	}
	if _, err := EncodePolicy(ban.Policy{
		Enabled: true, Threshold: 1, WindowSeconds: 60,
		TiersSeconds: []int{60}, BanScope: "bad",
	}); err == nil {
		t.Fatal("EncodePolicy(bad scope) = nil error, want error")
	}
}

func TestStateSectionRoundTripAndStrictDecode(t *testing.T) {
	t.Parallel()

	states := []ban.RuntimeState{
		{
			Scope: ban.ScopeSite, SiteID: "site_alpha", IP: "::ffff:192.0.2.1", Family: 4,
			DayKey: "2026-12-19", DailyBanCount: 2, TierIndex: 1,
			BanUntilSec: 300, OffenseWindowStartSec: 100, OffenseCount: 3, LastTriggerSec: 200,
		},
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::1", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0,
			BanUntilSec: 60, OffenseWindowStartSec: 10, OffenseCount: 1, LastTriggerSec: 20,
		},
	}
	section, err := EncodeStateSection(states)
	if err != nil {
		t.Fatalf("EncodeStateSection: %v", err)
	}
	if len(section) != 4+len(states)*StateWireBytes {
		t.Fatalf("section length = %d, want %d", len(section), 4+len(states)*StateWireBytes)
	}

	body := make([]byte, 12, 12+len(section)-4)
	binary.LittleEndian.PutUint32(body[0:4], 7) // next cursor
	binary.LittleEndian.PutUint32(body[4:8], 2) // total
	binary.LittleEndian.PutUint32(body[8:12], 2)
	body = append(body, section[4:]...)
	next, total, entries, err := DecodeSnapshotResponse(body)
	if err != nil {
		t.Fatalf("DecodeSnapshotResponse: %v", err)
	}
	if next != 7 || total != 2 || len(entries) != 2 {
		t.Fatalf("decoded page = next %d total %d entries %d", next, total, len(entries))
	}
	if entries[0].Scope != ban.ScopeSite || entries[0].SiteHash != SiteHash("site_alpha") ||
		entries[0].IP != "192.0.2.1" || entries[0].Family != 4 ||
		entries[0].DailyBanCount != 2 || entries[0].TierIndex != 1 ||
		entries[0].BanUntilSec != 300 || entries[0].OffenseWindowStartSec != 100 ||
		entries[0].OffenseCount != 3 || entries[0].LastTriggerSec != 200 {
		t.Fatalf("decoded site entry = %+v", entries[0])
	}
	if entries[1].Scope != ban.ScopeGlobal || entries[1].SiteHash != 0 ||
		entries[1].IP != "2001:db8::1" || entries[1].Family != 6 {
		t.Fatalf("decoded global entry = %+v", entries[1])
	}
	if dayKey, err := DayKeyToUnixDays("2026-12-19"); err != nil || entries[0].DayKeyDays != dayKey {
		t.Fatalf("entry day key = %d, want %d (err=%v)", entries[0].DayKeyDays, dayKey, err)
	}

	if _, _, _, err := DecodeSnapshotResponse(body[:5]); err == nil {
		t.Fatal("truncated response accepted")
	}
	extra := append(append([]byte(nil), body...), 0)
	if _, _, _, err := DecodeSnapshotResponse(extra); err == nil {
		t.Fatal("trailing response byte accepted")
	}
	badCount := append([]byte(nil), body...)
	binary.LittleEndian.PutUint32(badCount[8:12], 3)
	if _, _, _, err := DecodeSnapshotResponse(badCount); err == nil {
		t.Fatal("wrong entry count accepted")
	}

	raw := append([]byte(nil), section[4:4+StateWireBytes]...)
	mutations := []struct {
		name   string
		mutate func([]byte)
	}{
		{"reserved header", func(b []byte) { b[2] = 1 }},
		{"reserved tail", func(b []byte) { b[44] = 1 }},
		{"invalid scope", func(b []byte) { b[0] = 2 }},
		{"invalid family", func(b []byte) { b[1] = 5 }},
		{"ipv4 padding", func(b []byte) { b[27] = 1 }},
		{"global with site hash", func(b []byte) { b[0] = 1 }},
		{"tier out of range", func(b []byte) { b[36] = MaxTiers }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			mutated := append([]byte(nil), raw...)
			tc.mutate(mutated)
			if _, err := decodeRuntimeEntry(mutated); err == nil {
				t.Fatal("decodeRuntimeEntry accepted mutated entry")
			}
		})
	}
	if _, err := decodeRuntimeEntry(raw[:StateWireBytes-1]); err == nil {
		t.Fatal("decodeRuntimeEntry accepted truncated entry")
	}
}

func TestEncodeStateSectionRejectsInvalidStates(t *testing.T) {
	t.Parallel()

	cases := []ban.RuntimeState{
		{Scope: "bad", IP: "192.0.2.1", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeGlobal, IP: "not-an-ip", Family: 4, DayKey: "2026-12-19"},
		{Scope: ban.ScopeGlobal, IP: "192.0.2.1", Family: 6, DayKey: "2026-12-19"},
		{Scope: ban.ScopeGlobal, IP: "192.0.2.1", Family: 4, DayKey: "bad"},
	}
	for i, state := range cases {
		if _, err := EncodeStateSection([]ban.RuntimeState{state}); err == nil {
			t.Fatalf("EncodeStateSection case %d returned nil error", i)
		}
	}
}

func TestEncodeSnapshotFileAndAtomicWrite(t *testing.T) {
	t.Parallel()

	rules := []ban.Rule{
		{ID: "ban_1", Scope: ban.ScopeGlobal, CIDR: "192.0.2.0/24", Enabled: true},
	}
	policy := ban.DefaultPolicy()
	policy.Enabled = true
	states := []ban.RuntimeState{
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::1", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0, BanUntilSec: 60,
		},
	}
	data, err := EncodeSnapshotFile(rules, policy, states)
	if err != nil {
		t.Fatalf("EncodeSnapshotFile: %v", err)
	}
	if len(data) < snapshotHeaderSize+ManualMinBytes+PolicyWireBytes+4 {
		t.Fatalf("snapshot length %d is too small", len(data))
	}
	if string(data[:8]) != snapshotMagic {
		t.Fatalf("snapshot magic = %q", data[:8])
	}
	if version := binary.LittleEndian.Uint32(data[8:12]); version != 1 {
		t.Fatalf("snapshot version = %d, want 1", version)
	}
	payloadLen := binary.LittleEndian.Uint32(data[12:16])
	if int(payloadLen) != len(data)-snapshotHeaderSize {
		t.Fatalf("snapshot payload length = %d, want %d", payloadLen, len(data)-snapshotHeaderSize)
	}
	digest := sha256.Sum256(data[snapshotHeaderSize:])
	if !bytes.Equal(digest[:], data[16:48]) {
		t.Fatal("snapshot sha256 digest mismatch")
	}
	payload := data[snapshotHeaderSize:]
	if count := binary.LittleEndian.Uint32(payload[:4]); count != 1 {
		t.Fatalf("manual count = %d, want 1", count)
	}

	dir := t.TempDir()
	path := dir + "/ban-state.bin"
	if err := WriteStateFile(path, data); err != nil {
		t.Fatalf("WriteStateFile: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read written state file: %v", err)
	}
	if !bytes.Equal(written, data) {
		t.Fatal("written state file differs from encoded snapshot")
	}
	if err := WriteStateFile("", data); err != nil {
		t.Fatalf("WriteStateFile(empty): %v", err)
	}
}

func TestScopeAndIPHelpers(t *testing.T) {
	t.Parallel()

	if _, err := scopeWire("bad"); err == nil {
		t.Fatal("scopeWire(bad) returned nil error")
	}
	if _, err := scopeFromWire(9); err == nil {
		t.Fatal("scopeFromWire(9) returned nil error")
	}
	if family, addr, err := encodeIP("::ffff:192.0.2.9"); err != nil || family != 4 ||
		!bytes.Equal(addr[:4], []byte{192, 0, 2, 9}) {
		t.Fatalf("encodeIP(v4-mapped) = %d %v %v", family, addr[:4], err)
	}
	if _, _, err := encodeIP("bad"); err == nil {
		t.Fatal("encodeIP(bad) returned nil error")
	}
	padded := [16]byte{}
	padded[4] = 1
	if _, err := decodeIP(4, padded); err == nil {
		t.Fatal("decodeIP accepted non-zero IPv4 padding")
	}
	if _, err := DayKeyToUnixDays("bad"); err == nil {
		t.Fatal("DayKeyToUnixDays(bad) returned nil error")
	}
	if SiteHash("") != 0 || SiteHash("a") == 0 {
		t.Fatal("SiteHash returned unexpected value")
	}
}
