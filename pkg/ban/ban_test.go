package ban

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDefaultPolicy(t *testing.T) {
	t.Parallel()

	policy := DefaultPolicy()
	if policy.Enabled {
		t.Fatal("DefaultPolicy().Enabled = true, want false")
	}
	if policy.Threshold != 10 || policy.WindowSeconds != 120 {
		t.Fatalf("DefaultPolicy() threshold/window = %d/%d, want 10/120",
			policy.Threshold, policy.WindowSeconds)
	}
	wantTiers := []int{300, 3600, 14400}
	if !reflect.DeepEqual(policy.TiersSeconds, wantTiers) {
		t.Fatalf("DefaultPolicy().TiersSeconds = %v, want %v",
			policy.TiersSeconds, wantTiers)
	}
	if policy.BanScope != ScopeSite {
		t.Fatalf("DefaultPolicy().BanScope = %q, want %q", policy.BanScope, ScopeSite)
	}
	policy.TiersSeconds[0] = 1
	if got := DefaultPolicy().TiersSeconds[0]; got != 300 {
		t.Fatalf("DefaultPolicy() shares tiers slice: got %d", got)
	}
}

func TestValidatePolicy(t *testing.T) {
	t.Parallel()

	valid := DefaultPolicy()
	valid.Enabled = true
	if err := ValidatePolicy(valid); err != nil {
		t.Fatalf("ValidatePolicy(valid) = %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Policy)
	}{
		{"threshold zero", func(p *Policy) { p.Threshold = 0 }},
		{"threshold too high", func(p *Policy) { p.Threshold = MaxThreshold + 1 }},
		{"window zero", func(p *Policy) { p.WindowSeconds = 0 }},
		{"window too high", func(p *Policy) { p.WindowSeconds = MaxWindowSeconds + 1 }},
		{"empty tiers", func(p *Policy) { p.TiersSeconds = nil }},
		{"too many tiers", func(p *Policy) { p.TiersSeconds = []int{1, 2, 3, 4, 5, 6, 7, 8, 9} }},
		{"tier zero", func(p *Policy) { p.TiersSeconds = []int{0} }},
		{"tier too high", func(p *Policy) { p.TiersSeconds = []int{MaxTierSeconds + 1} }},
		{"invalid scope", func(p *Policy) { p.BanScope = "everything" }},
		{"empty scope", func(p *Policy) { p.BanScope = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policy := valid
			policy.TiersSeconds = append([]int(nil), valid.TiersSeconds...)
			tc.mutate(&policy)
			if err := ValidatePolicy(policy); err == nil {
				t.Fatalf("ValidatePolicy(%+v) = nil, want error", policy)
			}
		})
	}
}

func TestNormalizeCIDR(t *testing.T) {
	t.Parallel()

	valid := map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"  192.0.2.0/24  ":     "192.0.2.0/24",
		"2001:db8::1":          "2001:db8::1",
		"2001:db8::/32":        "2001:db8::/32",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
		"::ffff:192.0.2.0/128": "192.0.2.0/32",
		"::ffff:c000:201":      "192.0.2.1",
		"::ffff:c000:200/120":  "192.0.2.0/24",
		"2001:0db8:0000::1":    "2001:db8::1",
		"198.51.100.7/32":      "198.51.100.7/32",
	}
	for input, want := range valid {
		got, err := NormalizeCIDR(input)
		if err != nil {
			t.Errorf("NormalizeCIDR(%q) error = %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeCIDR(%q) = %q, want %q", input, got, want)
		}
	}

	invalid := []string{
		"",
		"not-an-ip",
		"192.0.2.1/24",
		"192.0.2.0/33",
		"0.0.0.0/0",
		"::/0",
		"::ffff:192.0.2.0/95",
		"fe80::1%eth0",
		"fe80::/64%eth0",
		strings.Repeat("1", MaxCIDRBytes+1),
	}
	for _, input := range invalid {
		if got, err := NormalizeCIDR(input); err == nil {
			t.Errorf("NormalizeCIDR(%q) = %q, want error", input, got)
		}
	}
}

func TestNormalizeRule(t *testing.T) {
	t.Parallel()

	expiry := "2026-12-19T08:00:00+08:00"
	rule := Rule{
		ID:        "ban_1",
		Scope:     ScopeSite,
		SiteID:    "site_1",
		CIDR:      "::ffff:192.0.2.0/120",
		Note:      "manual",
		Enabled:   true,
		ExpiresAt: &expiry,
	}
	normalized, err := NormalizeRule(rule)
	if err != nil {
		t.Fatalf("NormalizeRule: %v", err)
	}
	if normalized.CIDR != "192.0.2.0/24" {
		t.Fatalf("normalized CIDR = %q", normalized.CIDR)
	}
	if normalized.ExpiresAt == nil || *normalized.ExpiresAt != "2026-12-19T00:00:00Z" {
		t.Fatalf("normalized expires_at = %v", normalized.ExpiresAt)
	}

	global := Rule{ID: "ban_2", Scope: ScopeGlobal, CIDR: "2001:db8::1", Enabled: true}
	if _, err := NormalizeRule(global); err != nil {
		t.Fatalf("NormalizeRule(global) = %v", err)
	}

	invalid := []Rule{
		{ID: "ban_1", Scope: "any", CIDR: "192.0.2.1"},
		{ID: "ban_1", Scope: ScopeGlobal, SiteID: "site_1", CIDR: "192.0.2.1"},
		{ID: "ban_1", Scope: ScopeSite, CIDR: "192.0.2.1"},
		{ID: "", Scope: ScopeGlobal, CIDR: "192.0.2.1"},
		{ID: strings.Repeat("x", MaxRuleIDBytes+1), Scope: ScopeGlobal, CIDR: "192.0.2.1"},
		{ID: "ban_1", Scope: ScopeGlobal, CIDR: "192.0.2.1/24"},
		{ID: "ban_1", Scope: ScopeGlobal, CIDR: "192.0.2.1", Note: strings.Repeat("a", MaxNoteBytes+1)},
		{ID: "ban_1", Scope: ScopeGlobal, CIDR: "192.0.2.1", Note: "a\x00b"},
		{ID: "ban_1", Scope: ScopeGlobal, CIDR: "192.0.2.1", Note: string([]byte{0xff})},
		{ID: "ban_1", Scope: ScopeGlobal, CIDR: "192.0.2.1", ExpiresAt: stringPtr("tomorrow")},
	}
	for i, candidate := range invalid {
		if got, err := NormalizeRule(candidate); err == nil {
			t.Errorf("invalid rule %d accepted: %+v -> %+v", i, candidate, got)
		}
	}
}

func TestNormalizeIP(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input  string
		ip     string
		family int
	}{
		{"192.0.2.1", "192.0.2.1", 4},
		{" ::ffff:192.0.2.1 ", "192.0.2.1", 4},
		{"2001:db8::1", "2001:db8::1", 6},
	}
	for _, tc := range cases {
		ip, family, err := NormalizeIP(tc.input)
		if err != nil {
			t.Errorf("NormalizeIP(%q): %v", tc.input, err)
			continue
		}
		if ip != tc.ip || family != tc.family {
			t.Errorf("NormalizeIP(%q) = %q/%d, want %q/%d",
				tc.input, ip, family, tc.ip, tc.family)
		}
	}
	for _, input := range []string{"", "192.0.2.0/24", "fe80::1%eth0"} {
		if _, _, err := NormalizeIP(input); err == nil {
			t.Errorf("NormalizeIP(%q) = nil error, want error", input)
		}
	}
}

func TestTierDuration(t *testing.T) {
	t.Parallel()

	tiers := []int{300, 3600, 14400}
	cases := []struct {
		count int
		want  int
	}{
		{0, 300},
		{1, 300},
		{2, 3600},
		{3, 14400},
		{4, 14400},
		{100, 14400},
	}
	for _, tc := range cases {
		if got := TierDuration(tiers, tc.count); got != tc.want {
			t.Errorf("TierDuration(%v, %d) = %d, want %d", tiers, tc.count, got, tc.want)
		}
	}
	if got := TierDuration(nil, 1); got != 0 {
		t.Fatalf("TierDuration(nil, 1) = %d, want 0", got)
	}
}

func TestDayKeyUsesShanghaiBoundary(t *testing.T) {
	t.Parallel()

	before := time.Date(2026, 12, 18, 15, 59, 59, 0, time.UTC)
	after := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	if got := DayKey(before); got != "2026-12-18" {
		t.Fatalf("DayKey(before midnight) = %q", got)
	}
	if got := DayKey(after); got != "2026-12-19" {
		t.Fatalf("DayKey(after midnight) = %q", got)
	}
	// DayKey must not depend on the process local timezone.
	otherZone := time.Date(2026, 12, 18, 10, 0, 0, 0, time.FixedZone("UTC-5", -5*3600))
	if got := DayKey(otherZone); got != "2026-12-18" {
		t.Fatalf("DayKey(other zone) = %q", got)
	}

	dayIndex := int64((after.Unix() + DayOffsetSeconds) / 86400)
	if got := DayKeyFromUnixDays(dayIndex); got != "2026-12-19" {
		t.Fatalf("DayKeyFromUnixDays(%d) = %q", dayIndex, got)
	}
}

func TestRuleIsExpired(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if (Rule{}).IsExpired(now) {
		t.Fatal("rule without expiry reported expired")
	}
	atNow := now.Format(time.RFC3339)
	if !(Rule{ExpiresAt: &atNow}).IsExpired(now) {
		t.Fatal("rule expiring exactly now reported active")
	}
	past := now.Add(-time.Second).Format(time.RFC3339)
	if !(Rule{ExpiresAt: &past}).IsExpired(now) {
		t.Fatal("past rule reported active")
	}
	future := now.Add(time.Second).Format(time.RFC3339)
	if (Rule{ExpiresAt: &future}).IsExpired(now) {
		t.Fatal("future rule reported expired")
	}
}

func stringPtr(value string) *string {
	return &value
}
