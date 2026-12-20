package banadmin

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/pkg/ban"
)

func newSyncTestStore(t *testing.T) (*store.Store, *fakeModule, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for _, site := range []struct{ id, name string }{
		{"site_a", "a.example"},
		{"site_b", "b.example"},
	} {
		if _, _, err := st.CreateSiteWithRevision(
			ctx,
			store.Site{ID: site.id, Name: site.name},
			`{"schema_version":1}`,
			"",
			"2026-12-19T00:00:00Z",
			nil,
		); err != nil {
			t.Fatalf("CreateSiteWithRevision(%s): %v", site.id, err)
		}
	}
	module := startFakeModule(t)
	statePath := filepath.Join(t.TempDir(), "ban-state.bin")
	return st, module, statePath
}

func newSyncTestService(
	t *testing.T,
	st *store.Store,
	socketPath, statePath string,
	interval time.Duration,
) *Service {
	t.Helper()
	svc, err := New(Options{
		Store:      st,
		SocketPath: socketPath,
		StatePath:  statePath,
		Interval:   interval,
		Now: func() time.Time {
			return time.Date(2026, 12, 19, 4, 0, 0, 0, time.UTC)
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func snapshotStateCount(t *testing.T, data []byte) uint32 {
	t.Helper()
	if len(data) < snapshotHeaderSize || string(data[:8]) != snapshotMagic {
		t.Fatalf("invalid snapshot header: len=%d", len(data))
	}
	payload := data[snapshotHeaderSize:]
	if len(payload) < 4 {
		t.Fatal("snapshot payload is truncated")
	}
	manualCount := binary.LittleEndian.Uint32(payload[0:4])
	pos := 4
	for i := uint32(0); i < manualCount; i++ {
		if pos+ManualMinBytes > len(payload) {
			t.Fatalf("snapshot manual rule %d is truncated", i)
		}
		idLen := int(binary.LittleEndian.Uint16(payload[pos+36 : pos+38]))
		pos += ManualMinBytes + idLen
	}
	pos += PolicyWireBytes
	if pos+4 > len(payload) {
		t.Fatalf("snapshot state section is missing at offset %d", pos)
	}
	return binary.LittleEndian.Uint32(payload[pos : pos+4])
}

func testRuntimeState(
	scope ban.Scope,
	siteID, ip string,
	family int,
	banUntil int64,
	dayKey string,
) ban.RuntimeState {
	return ban.RuntimeState{
		Scope:                 scope,
		SiteID:                siteID,
		IP:                    ip,
		Family:                family,
		DayKey:                dayKey,
		DailyBanCount:         1,
		TierIndex:             0,
		BanUntilSec:           banUntil,
		OffenseWindowStartSec: 10,
		OffenseCount:          2,
		LastTriggerSec:        20,
	}
}

func TestServiceReconcileSnapshotAndLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, module, statePath := newSyncTestStore(t)
	svc := newSyncTestService(t, st, module.path, statePath, time.Second)
	if !svc.Configured() {
		t.Fatal("Configured() = false, want true")
	}

	if _, err := st.CreateBanRule(ctx, ban.Rule{
		ID: "ban_global", Scope: ban.ScopeGlobal, CIDR: "198.51.100.0/24", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateBanRule(global): %v", err)
	}
	if _, err := st.CreateBanRule(ctx, ban.Rule{
		ID: "ban_site_a", Scope: ban.ScopeSite, SiteID: "site_a",
		CIDR: "192.0.2.1", Enabled: true,
	}); err != nil {
		t.Fatalf("CreateBanRule(site_a): %v", err)
	}
	policy, err := st.GetBanPolicy(ctx)
	if err != nil {
		t.Fatalf("GetBanPolicy: %v", err)
	}
	policy.Enabled = true
	policy.Threshold = 2
	policy.TiersSeconds = []int{60, 120}
	policy.BanScope = ban.ScopeSite
	if _, err := st.UpdateBanPolicy(ctx, policy, policy.UpdatedAt); err != nil {
		t.Fatalf("UpdateBanPolicy: %v", err)
	}
	if err := st.ReplaceBanRuntimeStates(ctx, []ban.RuntimeState{
		testRuntimeState(ban.ScopeSite, "site_a", "192.0.2.1", 4, 9000, "2026-12-19"),
		testRuntimeState(ban.ScopeGlobal, "", "2001:db8::1", 6, 8000, "2026-12-19"),
	}); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates: %v", err)
	}

	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if got := len(module.callsFor(OpReplaceManualRules)); got != 1 {
		t.Fatalf("manual pushes = %d, want 1", got)
	}
	if got := len(module.callsFor(OpReplaceAutoPolicy)); got != 1 {
		t.Fatalf("policy pushes = %d, want 1", got)
	}
	if got := len(module.callsFor(OpRestoreRuntimeState)); got != 1 {
		t.Fatalf("state restores = %d, want 1", got)
	}
	if entries := module.entrySnapshot(); len(entries) != 2 {
		t.Fatalf("module entries after reconcile = %+v, want 2", entries)
	}
	fileData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if got := snapshotStateCount(t, fileData); got != 2 {
		t.Fatalf("state file state count = %d, want 2", got)
	}
	if !strings.Contains(string(fileData), "ban_site_a") {
		t.Fatal("state file does not contain manual rule id")
	}

	// Pull a changed module snapshot into SQLite and the durable file.
	module.setEntries([]RuntimeEntry{
		{
			Scope: ban.ScopeSite, SiteHash: SiteHash("site_b"), Family: 4,
			IP: "203.0.113.9", DayKeyDays: mustUnixDays(t, "2026-12-19"),
			DailyBanCount: 2, TierIndex: 1, OffenseCount: 3,
			BanUntilSec: 9500, OffenseWindowStartSec: 100, LastTriggerSec: 200,
		},
		{
			Scope: ban.ScopeGlobal, Family: 6, IP: "2001:db8::2",
			DayKeyDays: mustUnixDays(t, "2026-12-19"), DailyBanCount: 1,
			BanUntilSec: 9600, LastTriggerSec: 300,
		},
		{
			// Unknown site hash entries are dropped by the control plane.
			Scope: ban.ScopeSite, SiteHash: 123456789, Family: 4,
			IP: "203.0.113.10", DayKeyDays: mustUnixDays(t, "2026-12-19"),
			DailyBanCount: 1, BanUntilSec: 9700,
		},
	})
	if err := svc.SnapshotAndPersist(ctx); err != nil {
		t.Fatalf("SnapshotAndPersist: %v", err)
	}
	persisted, err := st.ListBanRuntimeStates(ctx)
	if err != nil {
		t.Fatalf("ListBanRuntimeStates: %v", err)
	}
	if len(persisted) != 2 {
		t.Fatalf("persisted runtime states = %+v, want 2", persisted)
	}
	foundSiteB := false
	foundGlobal := false
	for _, state := range persisted {
		if state.Scope == ban.ScopeSite && state.SiteID == "site_b" && state.IP == "203.0.113.9" &&
			state.DailyBanCount == 2 && state.TierIndex == 1 {
			foundSiteB = true
		}
		if state.Scope == ban.ScopeGlobal && state.SiteID == "" && state.IP == "2001:db8::2" {
			foundGlobal = true
		}
	}
	if !foundSiteB || !foundGlobal {
		t.Fatalf("persisted states = %+v", persisted)
	}
	fileData, err = os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file after snapshot: %v", err)
	}
	if got := snapshotStateCount(t, fileData); got != 2 {
		t.Fatalf("state file count after snapshot = %d, want 2", got)
	}

	// UnbanAuto removes one runtime entry from both module and SQLite.
	if err := svc.UnbanAuto(ctx, ban.ScopeSite, "site_b", "203.0.113.9"); err != nil {
		t.Fatalf("UnbanAuto: %v", err)
	}
	entries := module.entrySnapshot()
	unbannedSiteMissing := true
	globalStillPresent := false
	for _, entry := range entries {
		if entry.Scope == ban.ScopeSite && entry.SiteHash == SiteHash("site_b") {
			unbannedSiteMissing = false
		}
		if entry.Scope == ban.ScopeGlobal && entry.IP == "2001:db8::2" {
			globalStillPresent = true
		}
	}
	if !unbannedSiteMissing || !globalStillPresent {
		t.Fatalf("module entries after unban = %+v", entries)
	}
	persisted, err = st.ListBanRuntimeStates(ctx)
	if err != nil || len(persisted) != 1 || persisted[0].Scope != ban.ScopeGlobal {
		t.Fatalf("persisted states after unban = %+v, %v", persisted, err)
	}
	if err := svc.UnbanAuto(ctx, ban.ScopeSite, "site_b", "203.0.113.9"); err != nil {
		t.Fatalf("UnbanAuto(missing): %v", err)
	}

	// SiteDeleted pushes the post-delete manual snapshot and removes site bans.
	if err := st.DeleteSite(ctx, "site_a", 1); err != nil {
		t.Fatalf("DeleteSite: %v", err)
	}
	module.setEntries([]RuntimeEntry{
		{
			Scope: ban.ScopeSite, SiteHash: SiteHash("site_a"), Family: 4,
			IP: "192.0.2.1", DayKeyDays: mustUnixDays(t, "2026-12-19"),
			BanUntilSec: 9000,
		},
		{
			Scope: ban.ScopeGlobal, Family: 6, IP: "2001:db8::1",
			DayKeyDays: mustUnixDays(t, "2026-12-19"), BanUntilSec: 8000,
		},
	})
	manualBefore := len(module.callsFor(OpReplaceManualRules))
	if err := svc.SiteDeleted(ctx, "site_a"); err != nil {
		t.Fatalf("SiteDeleted: %v", err)
	}
	if got := len(module.callsFor(OpReplaceManualRules)); got != manualBefore+1 {
		t.Fatalf("manual pushes after SiteDeleted = %d, want %d", got, manualBefore+1)
	}
	lastManual := module.callsFor(OpReplaceManualRules)[manualBefore]
	if strings.Contains(string(lastManual.body), "ban_site_a") {
		t.Fatal("manual snapshot after SiteDeleted still contains deleted site rule")
	}
	if strings.Contains(string(lastManual.body), "ban_global") == false {
		t.Fatal("manual snapshot after SiteDeleted lost global rule")
	}
	entries = module.entrySnapshot()
	if len(entries) != 1 || entries[0].Scope != ban.ScopeGlobal {
		t.Fatalf("module entries after SiteDeleted = %+v, want global only", entries)
	}
	clearCalls := module.callsFor(OpClearSiteBans)
	if len(clearCalls) != 1 || binary.LittleEndian.Uint64(clearCalls[0].body) != SiteHash("site_a") {
		t.Fatalf("ClearSiteBans calls = %+v", clearCalls)
	}

	// ReconcileAfterReload pushes config when the zone epoch changed and
	// leaves it untouched when the shared zone was preserved.
	module.reset()
	module.setEpoch(43)
	manualBefore = len(module.callsFor(OpReplaceManualRules))
	policyBefore := len(module.callsFor(OpReplaceAutoPolicy))
	if err := svc.ReconcileAfterReload(ctx); err != nil {
		t.Fatalf("ReconcileAfterReload(epoch change): %v", err)
	}
	if got := len(module.callsFor(OpReplaceManualRules)); got != manualBefore+1 {
		t.Fatalf("manual pushes after epoch change = %d, want %d", got, manualBefore+1)
	}
	if got := len(module.callsFor(OpReplaceAutoPolicy)); got != policyBefore+1 {
		t.Fatalf("policy pushes after epoch change = %d, want %d", got, policyBefore+1)
	}
	if err := svc.ReconcileAfterReload(ctx); err != nil {
		t.Fatalf("ReconcileAfterReload(same epoch): %v", err)
	}
	if got := len(module.callsFor(OpReplaceManualRules)); got != manualBefore+1 {
		t.Fatalf("manual pushes after same epoch = %d, want %d", got, manualBefore+1)
	}
}

func TestServiceDisablingPolicyClearsRuntimeState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, module, statePath := newSyncTestStore(t)
	svc := newSyncTestService(t, st, module.path, statePath, time.Second)

	policy, err := st.GetBanPolicy(ctx)
	if err != nil {
		t.Fatalf("GetBanPolicy: %v", err)
	}
	if err := st.ReplaceBanRuntimeStates(ctx, []ban.RuntimeState{
		testRuntimeState(ban.ScopeGlobal, "", "192.0.2.1", 4, 9000, "2026-12-19"),
	}); err != nil {
		t.Fatalf("ReplaceBanRuntimeStates: %v", err)
	}
	module.setEntries([]RuntimeEntry{{
		Scope: ban.ScopeGlobal, Family: 4, IP: "192.0.2.1",
		DayKeyDays: mustUnixDays(t, "2026-12-19"), BanUntilSec: 9000,
	}})
	if err := svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile(disabled): %v", err)
	}
	if entries := module.entrySnapshot(); len(entries) != 0 {
		t.Fatalf("module entries with disabled policy = %+v, want empty", entries)
	}
	persisted, err := st.ListBanRuntimeStates(ctx)
	if err != nil || len(persisted) != 0 {
		t.Fatalf("persisted states with disabled policy = %+v, %v", persisted, err)
	}
	fileData, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if got := snapshotStateCount(t, fileData); got != 0 {
		t.Fatalf("state file count with disabled policy = %d, want 0", got)
	}

	policy.Enabled = true
	if _, err := st.UpdateBanPolicy(ctx, policy, policy.UpdatedAt); err != nil {
		t.Fatalf("UpdateBanPolicy: %v", err)
	}
}

func TestServiceRunSyncsModuleState(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st, module, statePath := newSyncTestStore(t)
	svc := newSyncTestService(t, st, module.path, statePath, 10*time.Millisecond)
	policy, err := st.GetBanPolicy(ctx)
	if err != nil {
		t.Fatalf("GetBanPolicy: %v", err)
	}
	policy.Enabled = true
	if _, err := st.UpdateBanPolicy(ctx, policy, policy.UpdatedAt); err != nil {
		t.Fatalf("UpdateBanPolicy: %v", err)
	}

	done := make(chan struct{})
	go func() {
		svc.Run(ctx)
		close(done)
	}()

	module.setEntries([]RuntimeEntry{{
		Scope: ban.ScopeGlobal, Family: 4, IP: "192.0.2.7",
		DayKeyDays: mustUnixDays(t, "2026-12-19"), BanUntilSec: 9000,
	}})

	deadline := time.Now().Add(2 * time.Second)
	for {
		states, err := st.ListBanRuntimeStates(ctx)
		if err == nil && len(states) == 1 && states[0].IP == "192.0.2.7" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("runtime state was not synced by Run: states=%+v err=%v", states, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}

func TestServiceUnconfigured(t *testing.T) {
	t.Parallel()
	st, _, _ := newSyncTestStore(t)
	svc, err := New(Options{Store: st})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if svc.Configured() {
		t.Fatal("Configured() = true with empty socket path")
	}
	if err := svc.Reconcile(context.Background()); err != nil {
		t.Fatalf("Reconcile(unconfigured): %v", err)
	}
	if err := svc.PushManualRules(context.Background(), nil); err == nil {
		t.Fatal("PushManualRules(unconfigured) returned nil error")
	}
	if _, err := New(Options{}); err == nil {
		t.Fatal("New without store returned nil error")
	}
}

func mustUnixDays(t *testing.T, dayKey string) uint32 {
	t.Helper()
	days, err := DayKeyToUnixDays(dayKey)
	if err != nil {
		t.Fatalf("DayKeyToUnixDays(%q): %v", dayKey, err)
	}
	return days
}
