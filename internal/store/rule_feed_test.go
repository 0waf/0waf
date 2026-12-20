package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPackageAndSHA(t *testing.T, label string) (string, string) {
	t.Helper()
	data := []byte(`{"schema_version":1,"rules":[{"id":"` + label + `"}]}`)
	sum := sha256.Sum256(data)
	return string(data), hex.EncodeToString(sum[:])
}

func TestRuleFeedConfigPersistenceAndValidation(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	updatedAt := "2026-12-20T10:00:00Z"
	urlOverride := "https://rules.example.com/feed"
	config, err := st.UpdateRuleFeedConfig(t.Context(), RuleFeedConfigPatch{
		URLOverride: &urlOverride,
		Token: &RuleFeedTokenPatch{
			Ciphertext:     []byte("ciphertext-bytes"),
			Nonce:          bytes.Repeat([]byte{0x01}, 12),
			Masked:         "****abcd",
			KeyFingerprint: strings.Repeat("a", 64),
			KeyVersion:     "aes-256-gcm-v1",
		},
		UpdatedAt: updatedAt,
	})
	if err != nil {
		t.Fatalf("UpdateRuleFeedConfig: %v", err)
	}
	if config.URLOverride != urlOverride || config.TokenMasked != "****abcd" ||
		len(config.TokenCiphertext) == 0 || len(config.TokenNonce) != 12 {
		t.Fatalf("updated config = %+v", config)
	}
	got, err := st.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	if !bytes.Equal(got.TokenCiphertext, []byte("ciphertext-bytes")) ||
		!bytes.Equal(got.TokenNonce, bytes.Repeat([]byte{0x01}, 12)) ||
		got.TokenMasked != "****abcd" || got.URLOverride != urlOverride {
		t.Fatalf("stored config = %+v", got)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// A byte-for-byte backup of the SQLite file preserves the token ciphertext.
	backupPath := filepath.Join(t.TempDir(), "control-backup.db")
	data, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read db for backup: %v", err)
	}
	if err := os.WriteFile(backupPath, data, 0o600); err != nil {
		t.Fatalf("write backup db: %v", err)
	}
	reopened, err := Open(t.Context(), backupPath)
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	restored, err := reopened.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig restored: %v", err)
	}
	if !bytes.Equal(restored.TokenCiphertext, got.TokenCiphertext) ||
		!bytes.Equal(restored.TokenNonce, got.TokenNonce) ||
		restored.TokenKeyFingerprint != got.TokenKeyFingerprint ||
		restored.TokenMasked != got.TokenMasked {
		t.Fatalf("restored config = %+v, want %+v", restored, got)
	}

	cleared, err := reopened.UpdateRuleFeedConfig(t.Context(), RuleFeedConfigPatch{
		Token:     &RuleFeedTokenPatch{Clear: true},
		UpdatedAt: "2026-12-20T10:01:00Z",
	})
	if err != nil {
		t.Fatalf("clear token: %v", err)
	}
	if len(cleared.TokenCiphertext) != 0 || len(cleared.TokenNonce) != 0 ||
		cleared.TokenMasked != "" || cleared.TokenKeyFingerprint != "" ||
		cleared.TokenKeyVersion != "" || cleared.URLOverride != urlOverride {
		t.Fatalf("cleared config = %+v", cleared)
	}

	invalidPatches := []RuleFeedConfigPatch{
		{Token: &RuleFeedTokenPatch{}},
		{
			Token: &RuleFeedTokenPatch{
				Ciphertext: []byte("x"),
				Nonce:      []byte{1, 2, 3},
				Masked:     "****1234",
			},
		},
		{
			Token: &RuleFeedTokenPatch{
				Clear:      true,
				Ciphertext: []byte("x"),
			},
		},
	}
	for index, patch := range invalidPatches {
		if _, err := reopened.UpdateRuleFeedConfig(t.Context(), patch); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid patch %d error = %v, want ErrInvalidInput", index, err)
		}
	}
}

func TestRuleFeedHistoryRetentionAndStateCommit(t *testing.T) {
	t.Parallel()
	st, err := Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var previousID string
	for index := 1; index <= 7; index++ {
		packageJSON, sha := testPackageAndSHA(t, "rule."+string(rune('a'+index)))
		id := "rfh_history_" + string(rune('0'+index))
		history := &RuleFeedHistoryWrite{
			ID:                 id,
			Source:             RuleFeedSourceFeed,
			Channel:            RuleFeedChannelFree,
			FeedSequence:       int64(index),
			PublishedAt:        "2026-12-20T10:00:00Z",
			FeedRulesetVersion: "sha256:" + strings.Repeat("1", 64),
			RulesetVersion:     "sha256:" + strings.Repeat("2", 64),
			PackageSHA256:      sha,
			PackageJSON:        packageJSON,
			MetadataJSON:       `[{"id":"rule.a","version":1,"origin":"feed"}]`,
			SignedEnvelope:     `{"signed":true}`,
			RuleCount:          1,
			AppliedAt:          "2026-12-20T10:0" + string(rune('0'+index)) + ":00Z",
		}
		accepted := int64(index)
		current := "sha256:" + strings.Repeat("2", 64)
		source := RuleFeedSourceFeed
		channel := RuleFeedChannelFree
		status := RuleFeedCheckOK
		checkAt := "2026-12-20T10:00:00Z"
		metadata := []RuleFeedRuleMeta{{
			RuleID: "rule.a", Version: index, Origin: RuleFeedOriginFeed,
		}}
		_, err := st.CommitRuleFeedApply(t.Context(), RuleFeedApply{
			PackageJSON:   packageJSON,
			PackageSHA256: sha,
			UpdatedAt:     "2026-12-20T10:00:00Z",
			Metadata:      metadata,
			State: RuleFeedStateUpdate{
				AcceptedSequence:      &accepted,
				ActiveSequence:        &accepted,
				CurrentRulesetVersion: &current,
				CurrentSource:         &source,
				CurrentChannel:        &channel,
				CurrentPackageSHA256:  &sha,
				ActiveHistoryID:       &id,
				LastCheckAt:           &checkAt,
				LastCheckStatus:       &status,
				LastAppliedAt:         &checkAt,
			},
			History: history,
		}, &ApplyRecord{
			ID:             "apply_history_" + string(rune('0'+index)),
			Generation:     uint64(index),
			TriggerKind:    TriggerKindRuleFeed,
			ConfigSHA256:   strings.Repeat("3", 64),
			PackSHA256:     strings.Repeat("4", 64),
			ManifestSHA256: strings.Repeat("5", 64),
			ConfigPath:     "/tmp/config",
			PackPath:       "/tmp/pack",
			ManifestPath:   "/tmp/manifest",
			CreatedAt:      "2026-12-20T10:00:00Z",
		})
		if err != nil {
			t.Fatalf("CommitRuleFeedApply %d: %v", index, err)
		}
		previousID = id
	}
	summaries, err := st.ListRuleFeedHistorySummaries(t.Context(), RuleFeedHistoryLimit)
	if err != nil {
		t.Fatalf("ListRuleFeedHistorySummaries: %v", err)
	}
	if len(summaries) != RuleFeedHistoryLimit {
		t.Fatalf("history length = %d, want %d", len(summaries), RuleFeedHistoryLimit)
	}
	if summaries[0].ID != previousID || summaries[0].Sequence != 7 ||
		summaries[4].Sequence != 3 {
		t.Fatalf("history summaries = %+v", summaries)
	}
	if _, err := st.GetRuleFeedHistory(t.Context(), "rfh_history_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("trimmed history lookup error = %v, want ErrNotFound", err)
	}
	entry, err := st.GetRuleFeedHistory(t.Context(), previousID)
	if err != nil {
		t.Fatalf("GetRuleFeedHistory: %v", err)
	}
	if entry.Sequence != 7 || entry.RuleCount != 1 || entry.Source != RuleFeedSourceFeed {
		t.Fatalf("history entry = %+v", entry)
	}
	state, err := st.GetRuleFeedState(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedState: %v", err)
	}
	if state.AcceptedSequence != 7 || state.ActiveHistoryID != previousID ||
		state.LastCheckStatus != RuleFeedCheckOK {
		t.Fatalf("state = %+v", state)
	}
	metadata, err := st.ListRuleFeedRules(t.Context())
	if err != nil {
		t.Fatalf("ListRuleFeedRules: %v", err)
	}
	if len(metadata) != 1 || metadata[0].Version != 7 {
		t.Fatalf("metadata = %+v", metadata)
	}
	latestApply, err := st.LatestApplyRecord(t.Context())
	if err != nil || latestApply.Generation != 7 || latestApply.TriggerKind != TriggerKindRuleFeed {
		t.Fatalf("latest apply = %+v, err=%v", latestApply, err)
	}

	// State-only check failure updates do not disturb the catalog/history.
	failureAt := "2026-12-20T11:00:00Z"
	failureStatus := RuleFeedCheckFailed
	failureDetail := "upstream failed"
	updated, err := st.UpdateRuleFeedState(t.Context(), RuleFeedStateUpdate{
		LastCheckAt:     &failureAt,
		LastCheckStatus: &failureStatus,
		LastError:       &failureDetail,
		LastErrorAt:     &failureAt,
	}, failureAt)
	if err != nil {
		t.Fatalf("UpdateRuleFeedState: %v", err)
	}
	if updated.AcceptedSequence != 7 || updated.LastCheckStatus != RuleFeedCheckFailed ||
		updated.LastError != failureDetail {
		t.Fatalf("updated state = %+v", updated)
	}
	if got, err := st.GetRuntimeRuleCatalog(t.Context()); err != nil ||
		!strings.Contains(got.PackageJSON, "rule.h") {
		t.Fatalf("runtime catalog changed after state-only update: %+v, err=%v", got, err)
	}

	if _, err := st.UpdateRuleFeedState(context.Background(), RuleFeedStateUpdate{
		CurrentSource: ptrStringStore("invalid"),
	}, failureAt); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid state source error = %v, want ErrInvalidInput", err)
	}
}

func ptrStringStore(value string) *string {
	return &value
}
