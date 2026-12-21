package banadmin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

func TestClientProtocolRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	module := startFakeModule(t)
	client := NewClient(module.path)

	stats, err := client.Hello(ctx)
	if err != nil {
		t.Fatalf("Hello: %v", err)
	}
	if stats.ProtocolVersion != ProtocolVersion || stats.ZoneEpoch != 42 ||
		stats.AutoCapacity != 131072 || stats.ManualCapacity != 4096 {
		t.Fatalf("Hello stats = %+v", stats)
	}
	if stats.PolicyEnabled {
		t.Fatal("initial PolicyEnabled = true, want false")
	}

	rules := []ban.Rule{
		{
			ID:      "ban_1",
			Scope:   ban.ScopeSite,
			SiteID:  "site_a",
			CIDR:    "192.0.2.0/24",
			Enabled: true,
		},
	}
	rev, err := client.ReplaceManualRules(ctx, rules)
	if err != nil {
		t.Fatalf("ReplaceManualRules: %v", err)
	}
	if rev == 0 {
		t.Fatal("ReplaceManualRules revision = 0")
	}
	wantManual, err := EncodeManualSection(rules)
	if err != nil {
		t.Fatalf("EncodeManualSection: %v", err)
	}
	manualCalls := module.callsFor(OpReplaceManualRules)
	if len(manualCalls) != 1 || string(manualCalls[0].body) != string(wantManual) {
		t.Fatalf("server manual body = %x, want %x", manualCalls[0].body, wantManual)
	}

	policy := ban.DefaultPolicy()
	policy.Enabled = true
	policy.BanScope = ban.ScopeGlobal
	policy.Threshold = 3
	if _, err := client.ReplaceAutoPolicy(ctx, policy); err != nil {
		t.Fatalf("ReplaceAutoPolicy: %v", err)
	}
	stats, err = client.Hello(ctx)
	if err != nil {
		t.Fatalf("Hello after policy: %v", err)
	}
	if !stats.PolicyEnabled || stats.PolicyScope != ban.ScopeGlobal {
		t.Fatalf("Hello policy stats = %+v", stats)
	}

	states := []ban.RuntimeState{
		{
			Scope: ban.ScopeSite, SiteID: "site_a", IP: "192.0.2.1", Family: 4,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0,
			BanUntilSec: 2000, OffenseWindowStartSec: 1200, OffenseCount: 2, LastTriggerSec: 1300,
		},
	}
	if _, err := client.RestoreRuntimeStates(ctx, states); err != nil {
		t.Fatalf("RestoreRuntimeStates: %v", err)
	}
	stats, err = client.Hello(ctx)
	if err != nil {
		t.Fatalf("Hello after restore: %v", err)
	}
	if stats.AutoEntries != 1 {
		t.Fatalf("AutoEntries = %d, want 1", stats.AutoEntries)
	}

	next, total, entries, err := DecodeSnapshotResponse(mustSnapshotCall(t, client, ctx))
	if err != nil {
		t.Fatalf("DecodeSnapshotResponse: %v", err)
	}
	if next != 0 || total != 1 || len(entries) != 1 || entries[0].IP != "192.0.2.1" {
		t.Fatalf("snapshot page = next %d total %d entries %+v", next, total, entries)
	}

	page, rev, err := client.List(ctx, true, ban.ScopeSite, SiteHash("site_a"), 0, 500)
	if err != nil {
		t.Fatalf("List(site): %v", err)
	}
	if rev == 0 || page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].SiteHash != SiteHash("site_a") {
		t.Fatalf("List(site) = %+v rev=%d", page, rev)
	}
	page, _, err = client.List(ctx, true, ban.ScopeGlobal, 0, 0, 500)
	if err != nil {
		t.Fatalf("List(global): %v", err)
	}
	if page.Total != 0 || len(page.Entries) != 0 {
		t.Fatalf("List(global) = %+v, want empty", page)
	}
	page, _, err = client.ListActive(ctx, ban.ScopeSite, SiteHash("site_a"), 0, 500)
	if err != nil {
		t.Fatalf("ListActive: %v", err)
	}
	if page.Total != 1 {
		t.Fatalf("ListActive total = %d, want 1", page.Total)
	}

	if err := client.RemoveAutoBan(ctx, ban.ScopeSite, "site_a", "192.0.2.1"); err != nil {
		t.Fatalf("RemoveAutoBan: %v", err)
	}
	stats, err = client.Hello(ctx)
	if err != nil || stats.AutoEntries != 0 {
		t.Fatalf("Hello after remove = %+v, %v", stats, err)
	}
	if err := client.RemoveAutoBan(ctx, ban.ScopeSite, "site_a", "192.0.2.1"); err == nil {
		t.Fatal("second RemoveAutoBan returned nil error")
	} else {
		var statusErr *StatusError
		if !errors.As(err, &statusErr) || statusErr.Status != StatusNotFound {
			t.Fatalf("second RemoveAutoBan error = %v, want StatusNotFound", err)
		}
	}

	module.failNext(OpRemoveAutoBan, StatusUnavailable)
	if err := client.RemoveAutoBan(ctx, ban.ScopeSite, "site_a", "192.0.2.1"); err == nil {
		t.Fatal("forced failure returned nil error")
	} else {
		var statusErr *StatusError
		if !errors.As(err, &statusErr) || statusErr.Status != StatusUnavailable {
			t.Fatalf("forced failure error = %v, want StatusUnavailable", err)
		}
	}

	if _, err := client.RestoreRuntimeStates(ctx, []ban.RuntimeState{
		states[0],
		{
			Scope: ban.ScopeGlobal, IP: "2001:db8::1", Family: 6,
			DayKey: "2026-12-19", DailyBanCount: 1, TierIndex: 0, BanUntilSec: 2000,
		},
	}); err != nil {
		t.Fatalf("RestoreRuntimeStates for clear: %v", err)
	}
	if err := client.ClearSiteBans(ctx, "site_a"); err != nil {
		t.Fatalf("ClearSiteBans: %v", err)
	}
	snapshot := module.entrySnapshot()
	if len(snapshot) != 1 || snapshot[0].Scope != ban.ScopeGlobal {
		t.Fatalf("entries after ClearSiteBans = %+v, want only global", snapshot)
	}
}

func mustSnapshotCall(t *testing.T, client *Client, ctx context.Context) []byte {
	t.Helper()
	body := make([]byte, 24)
	binary.LittleEndian.PutUint32(body[4:8], 500)
	_, response, err := client.Call(ctx, OpSnapshotState, body)
	if err != nil {
		t.Fatalf("SnapshotState call: %v", err)
	}
	return response
}

func TestClientRejectsMalformedResponses(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		respond func(requestID uint32) []byte
	}{
		{
			name: "invalid length",
			respond: func(uint32) []byte {
				return []byte{1, 0, 0, 0}
			},
		},
		{
			name: "wrong version",
			respond: func(requestID uint32) []byte {
				return testResponseFrame(2, OpHello, StatusOK, requestID, 1, 0, nil)
			},
		},
		{
			name: "wrong opcode",
			respond: func(requestID uint32) []byte {
				return testResponseFrame(1, OpReplaceAutoPolicy, StatusOK, requestID, 1, 0, nil)
			},
		},
		{
			name: "wrong request id",
			respond: func(requestID uint32) []byte {
				return testResponseFrame(1, OpHello, StatusOK, requestID+1, 1, 0, nil)
			},
		},
		{
			name: "wrong body length",
			respond: func(requestID uint32) []byte {
				frame := testResponseFrame(1, OpHello, StatusOK, requestID, 1, 0, nil)
				binary.LittleEndian.PutUint32(frame[20:24], 3)
				return frame
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, stop := startRawResponseServer(t, tc.respond)
			defer stop()
			client := NewClient(path)
			if _, _, err := client.Call(context.Background(), OpHello, nil); err == nil {
				t.Fatal("Call returned nil error for malformed response")
			}
		})
	}
}

func startRawResponseServer(
	t *testing.T,
	respond func(requestID uint32) []byte,
) (string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "waf-ban-raw-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	path := filepath.Join(dir, "ban.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod unix socket: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		var lenBuf [4]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		frameLen := binary.LittleEndian.Uint32(lenBuf[:])
		frame := make([]byte, frameLen)
		if _, err := io.ReadFull(conn, frame); err != nil {
			return
		}
		requestID := binary.LittleEndian.Uint32(frame[4:8])
		_, _ = conn.Write(respond(requestID))
	}()
	stop := func() {
		_ = ln.Close()
		<-done
		_ = os.RemoveAll(dir)
	}
	return path, stop
}

func testResponseFrame(
	version, opcode byte,
	status uint16,
	requestID uint32,
	revision uint64,
	declaredBodyLen uint32,
	body []byte,
) []byte {
	frameLen := uint32(HeaderBytes + len(body))
	out := make([]byte, 4+HeaderBytes+len(body))
	binary.LittleEndian.PutUint32(out[0:4], frameLen)
	out[4] = version
	out[5] = opcode
	binary.LittleEndian.PutUint16(out[6:8], status)
	binary.LittleEndian.PutUint32(out[8:12], requestID)
	binary.LittleEndian.PutUint64(out[12:20], revision)
	binary.LittleEndian.PutUint32(out[20:24], declaredBodyLen)
	copy(out[24:], body)
	return out
}

func TestClientRequiresSocketPath(t *testing.T) {
	t.Parallel()

	if _, _, err := NewClient("").Call(context.Background(), OpHello, nil); err == nil {
		t.Fatal("Call with empty path returned nil error")
	}
	if _, err := NewClient("/nonexistent/ban.sock").Hello(context.Background()); err == nil {
		t.Fatal("Hello with missing socket returned nil error")
	}
}
