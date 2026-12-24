package store

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSyslogConfigPersistenceAndSnapshot(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := st.GetSyslogConfig(ctx); err == nil {
		t.Fatal("expected missing syslog config")
	}
	configJSON := `{"enabled":false}`
	saved, err := st.SaveSyslogConfig(ctx, configJSON, "", time.Now().Format(time.RFC3339Nano))
	if err != nil {
		t.Fatalf("SaveSyslogConfig: %v", err)
	}
	if saved.SHA256 == "" || len(saved.SHA256) != 64 {
		t.Fatalf("unexpected digest %q", saved.SHA256)
	}
	got, err := st.GetSyslogConfig(ctx)
	if err != nil {
		t.Fatalf("GetSyslogConfig: %v", err)
	}
	if got.ConfigJSON != configJSON || got.SHA256 != saved.SHA256 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	// Read-only snapshot must work while the single-writer store is still open
	// (WAL mode) and after close.
	snap, found, err := ReadSyslogConfigSnapshot(ctx, path)
	if err != nil || !found {
		t.Fatalf("ReadSyslogConfigSnapshot open db: found=%v err=%v", found, err)
	}
	if snap.ConfigJSON != configJSON {
		t.Fatalf("snapshot config = %q", snap.ConfigJSON)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	snap, found, err = ReadSyslogConfigSnapshot(ctx, path)
	if err != nil || !found || snap.SHA256 != saved.SHA256 {
		t.Fatalf("snapshot after close: found=%v err=%v snap=%+v", found, err, snap)
	}
	st, err = Open(ctx, path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	if err := st.DeleteSyslogConfig(ctx); err != nil {
		t.Fatalf("DeleteSyslogConfig: %v", err)
	}
	if _, found, err := ReadSyslogConfigSnapshot(ctx, path); err != nil || found {
		t.Fatalf("snapshot after delete: found=%v err=%v", found, err)
	}
	missing := filepath.Join(t.TempDir(), "missing.db")
	if _, found, err := ReadSyslogConfigSnapshot(ctx, missing); err != nil || found {
		t.Fatalf("missing snapshot: found=%v err=%v", found, err)
	}
}

func TestAuditSinkReceivesSanitizedCommittedEntry(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	var calls atomic.Int64
	var got AuditEntry
	st.SetAuditSink(func(entry AuditEntry) {
		calls.Add(1)
		got = entry
	})
	recorded, err := st.RecordAudit(ctx, AuditEntry{
		TS:     time.Now().UTC().Format(time.RFC3339Nano),
		Actor:  "admin",
		Action: "test.action",
		Result: AuditResultSuccess,
		Detail: []byte(`{"token":"secret","ok":"yes"}`),
	})
	if err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("sink calls = %d", calls.Load())
	}
	if got.ID != recorded.ID || got.Action != recorded.Action {
		t.Fatalf("sink entry mismatch: %+v vs %+v", got, recorded)
	}
	if string(got.Detail) == "" || got.Detail[0] != '{' {
		t.Fatalf("sink detail invalid: %s", got.Detail)
	}
	if _, err := st.RecordAudit(ctx, AuditEntry{
		Actor:  "admin",
		Action: "test.bad",
		Result: "invalid",
	}); err == nil {
		t.Fatal("invalid audit entry was accepted")
	}
	if calls.Load() != 1 {
		t.Fatalf("failed audit write invoked sink: %d", calls.Load())
	}
}

func TestAuditSinkFiresAfterMasterKeyRotationCommit(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	var calls atomic.Int64
	st.SetAuditSink(func(AuditEntry) { calls.Add(1) })
	entry := AuditEntry{
		TS:     time.Now().UTC().Format(time.RFC3339Nano),
		Actor:  "admin",
		Action: "certificate.master_key_rotate",
		Result: AuditResultSuccess,
	}
	recorded, err := st.RotateMasterKeys(ctx, nil, nil, "", entry)
	if err != nil {
		t.Fatalf("RotateMasterKeys: %v", err)
	}
	if recorded.ID <= 0 || calls.Load() != 1 {
		t.Fatalf("audit id=%d calls=%d", recorded.ID, calls.Load())
	}

	// A failing transaction must not emit the audit sink.
	_, err = st.RotateMasterKeys(
		ctx,
		nil,
		&RuleFeedTokenRotation{
			Ciphertext:     []byte{1, 2, 3},
			Nonce:          make([]byte, 12),
			KeyFingerprint: strings.Repeat("a", 64),
			KeyVersion:     "v1",
		},
		"",
		entry,
	)
	if err == nil {
		t.Fatal("expected failing token rotation without rule feed config row")
	}
	if calls.Load() != 1 {
		t.Fatalf("failed transaction emitted audit sink: calls=%d", calls.Load())
	}
}
