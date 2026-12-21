package rulefeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

type testRuleFeedClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testRuleFeedClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

type testRuleFeedEnv struct {
	t         *testing.T
	dbPath    string
	store     *store.Store
	clock     *testRuleFeedClock
	signer    *testFeedSigner
	feed      *feedHTTPServer
	applier   *recordingApplier
	masterKey *certificate.MasterKey
	logs      *bytes.Buffer
}

func newTestRuleFeedEnv(t *testing.T) *testRuleFeedEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := &testRuleFeedClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	signer := newTestFeedSigner(t)
	feed := newFeedHTTPServer(t, signer.envelope(t, 1, []testFeedPayloadRule{
		testRule("test.rule.a", 1, true, testNowRFC3339),
	}))
	applier := &recordingApplier{store: st, now: clock.Now}
	rawKey := bytes.Repeat([]byte{0x5a}, certificate.MasterKeyBytes)
	masterKey, err := certificate.NewMasterKey(rawKey)
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	return &testRuleFeedEnv{
		t:         t,
		dbPath:    dbPath,
		store:     st,
		clock:     clock,
		signer:    signer,
		feed:      feed,
		applier:   applier,
		masterKey: masterKey,
		logs:      &bytes.Buffer{},
	}
}

func (e *testRuleFeedEnv) service(modify func(*Options)) (*Service, error) {
	e.t.Helper()
	options := Options{
		Store:         e.store,
		Logger:        slog.New(slog.NewTextHandler(e.logs, nil)),
		Now:           e.clock.Now,
		Applier:       e.applier,
		MasterKey:     e.masterKey,
		DefaultURL:    e.feed.server.URL,
		PublicKeys:    e.signer.keys(),
		AllowInsecure: true,
		Interval:      0,
	}
	if modify != nil {
		modify(&options)
	}
	return New(options)
}

func (e *testRuleFeedEnv) mustService(modify func(*Options)) *Service {
	e.t.Helper()
	service, err := e.service(modify)
	if err != nil {
		e.t.Fatalf("rulefeed.New: %v", err)
	}
	return service
}

func TestServiceTokenEncryptionStatusAndMasterKeyDegrade(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	const token = "wrm_live_super_secret_token_value_1234wxyz"

	urlValue := env.feed.server.URL + "/feed/latest"
	status, err := service.Configure(t.Context(), ConfigureInput{
		URL:   &urlValue,
		Token: ptrString(token),
	})
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !status.HasToken || !status.TokenAvailable ||
		status.TokenMasked != "****wxyz" || status.TokenError != "" ||
		status.URL != urlValue || !status.Configured {
		t.Fatalf("status = %+v", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	if strings.Contains(string(encoded), token) {
		t.Fatal("status response contains plaintext token")
	}
	config, err := env.store.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	if len(config.TokenCiphertext) == 0 ||
		bytes.Contains(config.TokenCiphertext, []byte(token)) ||
		len(config.TokenNonce) != 12 ||
		config.TokenMasked != "****wxyz" ||
		config.TokenKeyVersion == "" ||
		len(config.TokenKeyFingerprint) != 64 {
		t.Fatalf("stored token config = %+v", config)
	}
	derived, err := env.masterKey.DeriveKey(tokenKeyLabel)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	plaintext, err := derived.Decrypt(config.TokenCiphertext, config.TokenNonce)
	if err != nil || string(plaintext) != token {
		t.Fatalf("decrypt stored token = %q, %v", plaintext, err)
	}
	if strings.Contains(env.logs.String(), token) {
		t.Fatal("logs contain plaintext token")
	}

	// Without a master key, status still reports the masked token but marks it
	// unavailable; checks safely degrade to an anonymous free snapshot.
	noKey := env.mustService(func(options *Options) { options.MasterKey = nil })
	noKeyStatus, err := noKey.Status(t.Context())
	if err != nil {
		t.Fatalf("Status without master key: %v", err)
	}
	if !noKeyStatus.HasToken || noKeyStatus.TokenAvailable ||
		noKeyStatus.TokenMasked != "****wxyz" ||
		!strings.Contains(noKeyStatus.TokenError, "主密钥") {
		t.Fatalf("no-key status = %+v", noKeyStatus)
	}
	result, err := noKey.Check(t.Context())
	if err != nil {
		t.Fatalf("Check without master key: %v", err)
	}
	if !result.Changed || result.Channel != store.RuleFeedChannelFree ||
		!strings.Contains(result.SubscriptionHint, "token 无法使用") {
		t.Fatalf("no-key check result = %+v", result)
	}
	headers := env.feed.authHeaders()
	if len(headers) == 0 || headers[len(headers)-1] != "" {
		t.Fatalf("request without usable token sent auth header: %v", headers)
	}
	if _, err := noKey.Configure(t.Context(), ConfigureInput{Token: ptrString("replacement-token")}); !errors.Is(err, ErrTokenKeyUnavailable) {
		t.Fatalf("Configure token without key error = %v, want ErrTokenKeyUnavailable", err)
	}

	// A different master key also fails closed to a free snapshot.
	otherKey, err := certificate.NewMasterKey(bytes.Repeat([]byte{0x6b}, certificate.MasterKeyBytes))
	if err != nil {
		t.Fatalf("NewMasterKey other: %v", err)
	}
	wrongKey := env.mustService(func(options *Options) { options.MasterKey = otherKey })
	wrongStatus, err := wrongKey.Status(t.Context())
	if err != nil {
		t.Fatalf("Status with wrong master key: %v", err)
	}
	if wrongStatus.TokenAvailable || wrongStatus.TokenError == "" {
		t.Fatalf("wrong-key status = %+v", wrongStatus)
	}

	// Clearing removes the ciphertext and mask.
	cleared, err := service.ClearToken(t.Context())
	if err != nil {
		t.Fatalf("ClearToken: %v", err)
	}
	if cleared.HasToken || cleared.TokenMasked != "" || cleared.TokenAvailable {
		t.Fatalf("cleared status = %+v", cleared)
	}
	config, err = env.store.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig after clear: %v", err)
	}
	if len(config.TokenCiphertext) != 0 || len(config.TokenNonce) != 0 || config.TokenMasked != "" {
		t.Fatalf("token fields not cleared: %+v", config)
	}
	if strings.Contains(env.logs.String(), token) {
		t.Fatal("logs contain plaintext token after operations")
	}
}

func TestServiceTokenPersistsAcrossStoreReopenAndBootstrap(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "control.db")
	st, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	signer := newTestFeedSigner(t)
	clock := &testRuleFeedClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	masterKey, err := certificate.NewMasterKey(bytes.Repeat([]byte{0x44}, certificate.MasterKeyBytes))
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	const bootstrap = "wrm_live_bootstrap_token_9876"
	service, err := New(Options{
		Store:          st,
		Now:            clock.Now,
		MasterKey:      masterKey,
		BootstrapToken: bootstrap,
		PublicKeys:     signer.keys(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := service.BootstrapToken(t.Context()); err != nil {
		t.Fatalf("BootstrapToken: %v", err)
	}
	// A second bootstrap value does not overwrite an existing stored token.
	second, err := New(Options{
		Store:          st,
		Now:            clock.Now,
		MasterKey:      masterKey,
		BootstrapToken: "wrm_live_should_not_replace",
	})
	if err != nil {
		t.Fatalf("New second: %v", err)
	}
	if err := second.BootstrapToken(t.Context()); err != nil {
		t.Fatalf("BootstrapToken second: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	reopenedService, err := New(Options{
		Store:     reopened,
		Now:       clock.Now,
		MasterKey: masterKey,
	})
	if err != nil {
		t.Fatalf("New reopened: %v", err)
	}
	status, err := reopenedService.Status(t.Context())
	if err != nil {
		t.Fatalf("Status reopened: %v", err)
	}
	if !status.HasToken || !status.TokenAvailable || status.TokenMasked != "****9876" {
		t.Fatalf("reopened status = %+v", status)
	}
	config, err := reopened.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig reopened: %v", err)
	}
	token, ok, err := reopenedService.decryptStoredToken(config)
	if err != nil || !ok || token != bootstrap {
		t.Fatalf("decrypted reopened token = %q, ok=%v, err=%v", token, ok, err)
	}
}

func TestServiceSequenceAntiRollbackAndIdempotency(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	ruleA := testRule("test.rule.a", 1, true, testNowRFC3339)
	ruleB := testRule("test.rule.b", 1, true, testNowRFC3339)

	env.feed.set(env.signer.envelope(t, 3, []testFeedPayloadRule{ruleA}), 200)
	first, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("first Check: %v", err)
	}
	if !first.Changed || first.Sequence != 3 || first.RuleCount != 1 || first.HistoryID == "" {
		t.Fatalf("first result = %+v", first)
	}
	if env.applier.callCount() != 1 {
		t.Fatalf("applier calls = %d, want 1", env.applier.callCount())
	}

	// Same sequence and identical content is idempotent.
	same, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("same Check: %v", err)
	}
	if same.Changed || env.applier.callCount() != 1 {
		t.Fatalf("same result = %+v, applier calls = %d", same, env.applier.callCount())
	}

	// Older sequence is rejected and state is preserved.
	env.feed.set(env.signer.envelope(t, 2, []testFeedPayloadRule{ruleB}), 200)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrReplay) {
		t.Fatalf("older sequence Check error = %v, want ErrReplay", err)
	}
	status, err := service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.CurrentSequence != 3 || len(status.History) != 1 ||
		status.LastStatus != store.RuleFeedCheckFailed || status.LastError == "" {
		t.Fatalf("status after replay = %+v", status)
	}
	if env.applier.callCount() != 1 {
		t.Fatalf("replay triggered apply: calls = %d", env.applier.callCount())
	}

	// Same sequence with changed content is accepted.
	env.feed.set(env.signer.envelope(t, 3, []testFeedPayloadRule{ruleA, ruleB}), 200)
	sameSeq, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("same-sequence changed Check: %v", err)
	}
	if !sameSeq.Changed || sameSeq.RuleCount != 2 || env.applier.callCount() != 2 {
		t.Fatalf("same-sequence result = %+v, calls = %d", sameSeq, env.applier.callCount())
	}

	// A newer sequence with identical content advances the accepted sequence
	// without a duplicate history entry or deployer apply.
	env.feed.set(env.signer.envelope(t, 4, []testFeedPayloadRule{ruleA, ruleB}), 200)
	newer, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("newer identical Check: %v", err)
	}
	if newer.Changed || env.applier.callCount() != 2 {
		t.Fatalf("newer identical result = %+v, calls = %d", newer, env.applier.callCount())
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after newer: %v", err)
	}
	if status.CurrentSequence != 4 || status.ActiveSequence != 4 ||
		len(status.History) != 2 || status.LastStatus != store.RuleFeedCheckOK ||
		status.LastError != "" {
		t.Fatalf("status after newer = %+v", status)
	}
}

func TestServiceFailuresPreserveAppliedRules(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	ruleA := testRule("test.rule.a", 1, true, testNowRFC3339)
	ruleB := testRule("test.rule.b", 1, true, testNowRFC3339)

	env.feed.set(env.signer.envelope(t, 1, []testFeedPayloadRule{ruleA}), 200)
	if _, err := service.Check(t.Context()); err != nil {
		t.Fatalf("initial Check: %v", err)
	}

	tampered := env.signer.envelope(t, 2, []testFeedPayloadRule{ruleA, ruleB})
	tampered = bytes.Replace(tampered, []byte(`"test.rule.b"`), []byte(`"test.rule.X"`), 1)
	env.feed.set(tampered, 200)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrInvalidFeed) {
		t.Fatalf("tampered Check error = %v, want ErrInvalidFeed", err)
	}
	status, err := service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after tamper: %v", err)
	}
	if status.CurrentSequence != 1 || len(status.History) != 1 ||
		status.LastStatus != store.RuleFeedCheckFailed || status.LastError == "" {
		t.Fatalf("status after tamper = %+v", status)
	}
	runtimeRecord, err := env.store.GetRuntimeRuleCatalog(t.Context())
	if err != nil {
		t.Fatalf("GetRuntimeRuleCatalog: %v", err)
	}
	if strings.Contains(runtimeRecord.PackageJSON, "test.rule.b") ||
		!strings.Contains(runtimeRecord.PackageJSON, "test.rule.a") {
		t.Fatalf("catalog changed after failed check: %s", runtimeRecord.PackageJSON)
	}

	env.feed.set([]byte("server unavailable"), 503)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrUpstream) {
		t.Fatalf("503 Check error = %v, want ErrUpstream", err)
	}
	status, err = service.Status(t.Context())
	if err != nil || status.CurrentSequence != 1 || len(status.History) != 1 {
		t.Fatalf("status after 503 = %+v, err=%v", status, err)
	}

	env.feed.set(env.signer.envelope(t, 2, []testFeedPayloadRule{ruleA, ruleB}), 200)
	recovered, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("recovery Check: %v", err)
	}
	if !recovered.Changed || env.applier.callCount() != 2 {
		t.Fatalf("recovery result = %+v, calls = %d", recovered, env.applier.callCount())
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}
	if status.CurrentSequence != 2 || len(status.History) != 2 ||
		status.LastStatus != store.RuleFeedCheckOK || status.LastError != "" {
		t.Fatalf("status after recovery = %+v", status)
	}
}

func TestServiceEmptyCatalogStartupAutoCheckAndSchedule(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(func(options *Options) {
		options.Interval = 25 * time.Millisecond
		options.Jitter = func(d time.Duration) time.Duration { return d }
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		service.Run(ctx)
		close(done)
	}()

	waitFor(t, 2*time.Second, func() bool {
		return env.applier.callCount() >= 1 && env.feed.requestCount() >= 1
	})
	auth := env.feed.authHeaders()
	if len(auth) == 0 || auth[0] != "" {
		t.Fatalf("first anonymous request auth = %v", auth)
	}
	waitFor(t, 2*time.Second, func() bool {
		return env.feed.requestCount() >= 2
	})
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit on context cancellation")
	}

	status, err := service.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.CurrentSequence != 1 || len(status.History) != 1 {
		t.Fatalf("status = %+v", status)
	}

	// A non-empty catalog skips the startup auto-check.
	before := env.feed.requestCount()
	service2 := env.mustService(func(options *Options) { options.Interval = 0 })
	runDone := make(chan struct{})
	go func() {
		service2.Run(context.Background())
		close(runDone)
	}()
	select {
	case <-runDone:
	case <-time.After(time.Second):
		t.Fatal("Run with interval off did not return")
	}
	if env.feed.requestCount() != before {
		t.Fatalf("non-empty catalog triggered startup check: requests %d -> %d",
			before, env.feed.requestCount())
	}
}

func TestServiceHistoryRetentionAndRollback(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	for seq := int64(1); seq <= 6; seq++ {
		rule := testRule("test.rule.a", int(seq), true, testNowRFC3339)
		env.feed.set(env.signer.envelope(t, seq, []testFeedPayloadRule{rule}), 200)
		result, err := service.Check(t.Context())
		if err != nil {
			t.Fatalf("Check seq %d: %v", seq, err)
		}
		if !result.Changed {
			t.Fatalf("seq %d was not applied", seq)
		}
	}
	status, err := service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(status.History) != store.RuleFeedHistoryLimit {
		t.Fatalf("history length = %d, want %d", len(status.History), store.RuleFeedHistoryLimit)
	}
	idsBySequence := map[int64]string{}
	for index, item := range status.History {
		idsBySequence[item.Sequence] = item.ID
		wantSeq := int64(6 - index)
		if item.Sequence != wantSeq {
			t.Fatalf("history[%d] sequence = %d, want %d", index, item.Sequence, wantSeq)
		}
		if item.Active != (wantSeq == 6) {
			t.Fatalf("history[%d] active = %v", index, item.Active)
		}
	}
	if _, ok := idsBySequence[1]; ok {
		t.Fatal("oldest history entry should have been trimmed")
	}

	targetID := idsBySequence[3]
	if targetID == "" {
		t.Fatal("missing history entry for sequence 3")
	}
	rolled, err := service.Rollback(t.Context(), RollbackInput{HistoryID: targetID})
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolled.Restored.ID != targetID || rolled.Restored.Sequence != 3 ||
		rolled.Status.ActiveSequence != 3 ||
		rolled.Status.CurrentSequence != 6 ||
		rolled.Status.Source != store.RuleFeedSourceFeed ||
		env.applier.lastCall().TriggerKind != store.TriggerKindRuleFeedRollback {
		t.Fatalf("rollback result = %+v, last call = %+v", rolled, env.applier.lastCall())
	}
	if !containsRuleID(env.applier.lastCall().Catalog.Rules, "test.rule.a") {
		t.Fatal("rollback did not submit restored catalog")
	}
	meta := env.applier.lastCall().Metadata
	if len(meta) != 1 || meta[0].Version != 3 {
		t.Fatalf("rollback metadata = %+v, want version 3", meta)
	}
	if status, err := service.Status(t.Context()); err != nil ||
		len(status.History) != store.RuleFeedHistoryLimit || !status.History[3].Active {
		t.Fatalf("status after rollback = %+v, err=%v", status, err)
	}

	if _, err := service.Rollback(t.Context(), RollbackInput{HistoryID: targetID}); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("rollback active error = %v, want ErrAlreadyActive", err)
	}
	if _, err := service.Rollback(t.Context(), RollbackInput{HistoryID: "rfh_missing"}); !errors.Is(err, ErrHistoryNotFound) {
		t.Fatalf("rollback missing error = %v, want ErrHistoryNotFound", err)
	}
	seq := int64(4)
	bySeq, err := service.Rollback(t.Context(), RollbackInput{Sequence: &seq})
	if err != nil {
		t.Fatalf("Rollback by sequence: %v", err)
	}
	if bySeq.Restored.Sequence != 4 || bySeq.Status.ActiveSequence != 4 ||
		bySeq.Status.CurrentSequence != 6 {
		t.Fatalf("rollback by sequence = %+v", bySeq)
	}
	if _, err := service.Rollback(t.Context(), RollbackInput{Sequence: &seq}); !errors.Is(err, ErrAlreadyActive) {
		t.Fatalf("rollback active by sequence error = %v", err)
	}
	missingSeq := int64(99)
	if _, err := service.Rollback(t.Context(), RollbackInput{Sequence: &missingSeq}); !errors.Is(err, ErrHistoryNotFound) {
		t.Fatalf("rollback missing sequence error = %v", err)
	}
	if _, err := service.Rollback(t.Context(), RollbackInput{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty rollback input error = %v", err)
	}
}

func TestValidateHistoryEntryDetectsTampering(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	env.feed.set(env.signer.envelope(t, 1, []testFeedPayloadRule{
		testRule("test.rule.a", 1, true, testNowRFC3339),
	}), 200)
	if _, err := service.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}
	status, err := service.Status(t.Context())
	if err != nil || len(status.History) != 1 {
		t.Fatalf("Status: %+v, %v", status, err)
	}
	entry, err := env.store.GetRuleFeedHistory(t.Context(), status.History[0].ID)
	if err != nil {
		t.Fatalf("GetRuleFeedHistory: %v", err)
	}
	if _, _, err := service.validateHistoryEntry(entry); err != nil {
		t.Fatalf("validateHistoryEntry valid: %v", err)
	}

	tamperedPackage := entry
	tamperedPackage.PackageJSON = strings.Replace(entry.PackageJSON, "union select", "tampered", 1)
	if _, _, err := service.validateHistoryEntry(tamperedPackage); !errors.Is(err, ErrHistoryInvalid) {
		t.Fatalf("tampered package error = %v, want ErrHistoryInvalid", err)
	}
	tamperedEnvelope := entry
	tamperedEnvelope.SignedEnvelope = strings.Replace(entry.SignedEnvelope, `"algorithm":"ed25519"`, `"algorithm":"rsa"`, 1)
	if _, _, err := service.validateHistoryEntry(tamperedEnvelope); !errors.Is(err, ErrHistoryInvalid) {
		t.Fatalf("tampered envelope error = %v, want ErrHistoryInvalid", err)
	}
	tamperedMetadata := entry
	tamperedMetadata.MetadataJSON = `{"not":"an array"}`
	if _, _, err := service.validateHistoryEntry(tamperedMetadata); !errors.Is(err, ErrHistoryInvalid) {
		t.Fatalf("tampered metadata error = %v, want ErrHistoryInvalid", err)
	}
	noKeys := env.mustService(func(options *Options) { options.PublicKeys = nil })
	if _, _, err := noKeys.validateHistoryEntry(entry); !errors.Is(err, ErrPublicKeyUnavailable) {
		t.Fatalf("missing public key rollback error = %v, want ErrPublicKeyUnavailable", err)
	}
}

func TestServiceOfflineImportPreservesAntiRollbackAndMetadata(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	feedRule := testRule("feed.rule", 2, true, testNowRFC3339)
	env.feed.set(env.signer.envelope(t, 5, []testFeedPayloadRule{feedRule}), 200)
	if _, err := service.Check(t.Context()); err != nil {
		t.Fatalf("Check: %v", err)
	}

	offlineRule := ruledata.Rule{
		ID:             "offline.rule",
		Family:         ruledata.FamilySQLi,
		Confidence:     ruledata.ConfidenceHigh,
		Matcher:        ruledata.MatcherLiteral,
		Patterns:       []string{"offline"},
		Keys:           []string{},
		Fields:         []ruledata.Field{ruledata.FieldQuery},
		DefaultEnabled: true,
	}
	existingRule := catalogRuleFromFeed(feedRuleFromTest(feedRule))
	packageJSON, packageSHA := packageJSONAndSHA(t, []ruledata.Rule{existingRule, offlineRule})
	historyID, err := service.ImportOffline(t.Context(), packageJSON, packageSHA)
	if err != nil {
		t.Fatalf("ImportOffline: %v", err)
	}
	status, err := service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after import: %v", err)
	}
	if status.CurrentSequence != 5 || status.ActiveSequence != 0 ||
		status.Source != store.RuleFeedSourceOffline ||
		status.Channel != store.RuleFeedChannelOffline ||
		len(status.History) != 2 || !status.History[0].Active ||
		status.History[0].ID != historyID {
		t.Fatalf("status after offline import = %+v", status)
	}
	metadata, err := env.store.ListRuleFeedRules(t.Context())
	if err != nil {
		t.Fatalf("ListRuleFeedRules: %v", err)
	}
	metaMap := map[string]store.RuleFeedRuleMeta{}
	for _, meta := range metadata {
		metaMap[meta.RuleID] = meta
	}
	if metaMap["feed.rule"].Origin != store.RuleFeedOriginFeed || metaMap["feed.rule"].Version != 2 {
		t.Fatalf("preserved feed metadata = %+v", metaMap["feed.rule"])
	}
	if metaMap["offline.rule"].Origin != store.RuleFeedOriginOffline || metaMap["offline.rule"].Version != 0 {
		t.Fatalf("offline metadata = %+v", metaMap["offline.rule"])
	}

	// The accepted feed sequence survives offline import.
	env.feed.set(env.signer.envelope(t, 4, []testFeedPayloadRule{feedRule}), 200)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after offline import error = %v, want ErrReplay", err)
	}

	// A free snapshot at the accepted sequence merges feed rules and retains
	// offline-imported rules.
	upgraded := testRule("feed.rule", 3, true, testNowRFC3339)
	env.feed.set(env.signer.envelope(t, 5, []testFeedPayloadRule{upgraded}), 200)
	result, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("check after offline import: %v", err)
	}
	if !result.Changed || result.Channel != store.RuleFeedChannelFree {
		t.Fatalf("result after offline import = %+v", result)
	}
	current, err := env.store.GetRuntimeRuleCatalog(t.Context())
	if err != nil {
		t.Fatalf("GetRuntimeRuleCatalog: %v", err)
	}
	if !strings.Contains(current.PackageJSON, "offline.rule") ||
		!strings.Contains(current.PackageJSON, "feed.rule") {
		t.Fatalf("merged catalog after offline + free = %s", current.PackageJSON)
	}

	// Rolling back to the offline history entry restores it without lowering
	// the accepted feed sequence.
	rolled, err := service.Rollback(t.Context(), RollbackInput{HistoryID: historyID})
	if err != nil {
		t.Fatalf("rollback offline history: %v", err)
	}
	if rolled.Status.Source != store.RuleFeedSourceOffline ||
		rolled.Status.ActiveSequence != 0 ||
		rolled.Status.CurrentSequence != 5 {
		t.Fatalf("rollback offline status = %+v", rolled.Status)
	}
}

func TestServiceDowngradeRejectedAndApplyFailurePreservesState(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	const token = "wrm_live_valid_token_abcdefgh"
	if _, err := service.Configure(t.Context(), ConfigureInput{Token: ptrString(token)}); err != nil {
		t.Fatalf("Configure token: %v", err)
	}
	ruleV5 := testRule("test.rule.a", 5, true, testNowRFC3339)
	env.feed.set(env.signer.envelope(t, 1, []testFeedPayloadRule{ruleV5}), 200)
	if _, err := service.Check(t.Context()); err != nil {
		t.Fatalf("initial Check: %v", err)
	}
	status, err := service.Status(t.Context())
	if err != nil || status.Channel != store.RuleFeedChannelSubscription {
		t.Fatalf("initial status = %+v, err=%v", status, err)
	}
	headers := env.feed.authHeaders()
	if len(headers) == 0 || headers[len(headers)-1] != "Bearer "+token {
		t.Fatalf("feed Authorization = %v", headers)
	}
	if strings.Contains(env.logs.String(), token) {
		t.Fatal("logs contain token")
	}

	ruleV4 := testRule("test.rule.a", 4, true, testNowRFC3339)
	env.feed.set(env.signer.envelope(t, 2, []testFeedPayloadRule{ruleV4}), 200)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("downgrade Check error = %v, want ErrDowngrade", err)
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after downgrade: %v", err)
	}
	if status.CurrentSequence != 1 || status.ActiveSequence != 1 ||
		len(status.History) != 1 || status.LastStatus != store.RuleFeedCheckFailed ||
		!strings.Contains(status.LastError, "降级") {
		t.Fatalf("status after downgrade = %+v", status)
	}

	ruleV6 := testRule("test.rule.a", 6, true, testNowRFC3339)
	env.feed.set(env.signer.envelope(t, 3, []testFeedPayloadRule{ruleV6}), 200)
	env.applier.setErr(errors.New("compile failed: site references missing rule"))
	if _, err := service.Check(t.Context()); err == nil ||
		!strings.Contains(err.Error(), "compile failed") {
		t.Fatalf("apply failure Check error = %v", err)
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after apply failure: %v", err)
	}
	if status.CurrentSequence != 1 || status.ActiveSequence != 1 ||
		len(status.History) != 1 || status.LastStatus != store.RuleFeedCheckFailed ||
		!strings.Contains(status.LastError, "compile failed") {
		t.Fatalf("status after apply failure = %+v", status)
	}

	env.applier.setErr(nil)
	recovered, err := service.Check(t.Context())
	if err != nil {
		t.Fatalf("recovered Check: %v", err)
	}
	if !recovered.Changed || recovered.Sequence != 3 || env.applier.callCount() != 3 {
		t.Fatalf("recovered result = %+v, calls = %d", recovered, env.applier.callCount())
	}
}

func TestServiceImportOfflineEnvelopeSignedAntiRollbackAndRollback(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)

	rule := testRule("signed.offline.rule", 2, true, testNowRFC3339)
	envelope := env.signer.envelope(t, 3, []testFeedPayloadRule{rule})
	historyID, err := service.ImportOfflineEnvelope(t.Context(), string(envelope))
	if err != nil {
		t.Fatalf("ImportOfflineEnvelope: %v", err)
	}
	if historyID == "" {
		t.Fatal("ImportOfflineEnvelope returned an empty history id")
	}
	status, err := service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after signed import: %v", err)
	}
	if status.ActiveSequence != 3 || status.CurrentSequence != 3 ||
		status.Source != store.RuleFeedSourceOffline ||
		status.Channel != store.RuleFeedChannelOffline ||
		len(status.History) != 1 || !status.History[0].Active ||
		status.History[0].Sequence != 3 || status.History[0].ID != historyID {
		t.Fatalf("status after signed offline import = %+v", status)
	}
	metadata, err := env.store.ListRuleFeedRules(t.Context())
	if err != nil {
		t.Fatalf("ListRuleFeedRules: %v", err)
	}
	if len(metadata) != 1 || metadata[0].RuleID != rule.ID ||
		metadata[0].Origin != store.RuleFeedOriginFeed || metadata[0].Version != 2 {
		t.Fatalf("signed offline metadata = %+v", metadata)
	}
	entry, err := env.store.GetRuleFeedHistory(t.Context(), historyID)
	if err != nil {
		t.Fatalf("GetRuleFeedHistory: %v", err)
	}
	if entry.SignedEnvelope != string(envelope) || entry.Sequence != 3 ||
		entry.FeedRulesetVersion == "" {
		t.Fatalf("signed offline history entry = %+v", entry)
	}

	// A lower signed offline sequence and a lower online feed sequence are
	// both rejected without changing the accepted watermark.
	older := env.signer.envelope(t, 2, []testFeedPayloadRule{rule})
	if _, err := service.ImportOfflineEnvelope(t.Context(), string(older)); !errors.Is(err, ErrReplay) {
		t.Fatalf("older signed offline import error = %v, want ErrReplay", err)
	}
	env.feed.set(env.signer.envelope(t, 2, []testFeedPayloadRule{rule}), 200)
	if _, err := service.Check(t.Context()); !errors.Is(err, ErrReplay) {
		t.Fatalf("older online feed after signed import error = %v, want ErrReplay", err)
	}

	// Tampered signatures and missing public keys fail closed.
	tampered := bytes.Replace(envelope, []byte("signed.offline.rule"), []byte("signed.offline.rulX"), 1)
	if _, err := service.ImportOfflineEnvelope(t.Context(), string(tampered)); !errors.Is(err, ErrInvalidFeed) {
		t.Fatalf("tampered signed offline import error = %v, want ErrInvalidFeed", err)
	}
	noKeys := env.mustService(func(options *Options) { options.PublicKeys = nil })
	if _, err := noKeys.ImportOfflineEnvelope(t.Context(), string(envelope)); !errors.Is(err, ErrPublicKeyUnavailable) {
		t.Fatalf("signed offline import without public key error = %v, want ErrPublicKeyUnavailable", err)
	}
	current, err := env.store.GetRuntimeRuleCatalog(t.Context())
	if err != nil {
		t.Fatalf("GetRuntimeRuleCatalog: %v", err)
	}
	if !strings.Contains(current.PackageJSON, rule.ID) {
		t.Fatalf("failed imports changed runtime catalog: %s", current.PackageJSON)
	}

	// Rolling back to the signed offline history entry re-verifies its stored
	// envelope and keeps the accepted sequence watermark.
	env.feed.set(env.signer.envelope(t, 3, []testFeedPayloadRule{
		testRule("online.after.signed", 1, true, testNowRFC3339),
	}), 200)
	if _, err := service.Check(t.Context()); err != nil {
		t.Fatalf("online check after signed import: %v", err)
	}
	rolled, err := service.Rollback(t.Context(), RollbackInput{HistoryID: historyID})
	if err != nil {
		t.Fatalf("rollback signed offline history: %v", err)
	}
	if rolled.Status.Source != store.RuleFeedSourceOffline ||
		rolled.Status.ActiveSequence != 3 ||
		rolled.Status.CurrentSequence != 3 {
		t.Fatalf("rollback signed offline status = %+v", rolled.Status)
	}
}

func TestServiceRunBackgroundAuditDoesNotLeakSecrets(t *testing.T) {
	t.Parallel()
	env := newTestRuleFeedEnv(t)
	service := env.mustService(func(options *Options) {
		options.Interval = 20 * time.Millisecond
		options.Jitter = func(d time.Duration) time.Duration { return d }
	})
	const token = "wrm_live_background_secret_4321"
	if _, err := service.Configure(t.Context(), ConfigureInput{Token: ptrString(token)}); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	// Start Run with a context that stops after the initial check completes.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		service.Run(ctx)
		close(done)
	}()
	waitFor(t, 2*time.Second, func() bool { return env.applier.callCount() >= 1 })
	waitFor(t, 2*time.Second, func() bool {
		page, err := env.store.QueryAuditLogs(t.Context(), store.AuditQuery{
			Action: "rule_feed.check",
			Limit:  10,
		})
		return err == nil && len(page.AuditLogs) > 0
	})
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit")
	}
	page, err := env.store.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "rule_feed.check",
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	if len(page.AuditLogs) == 0 {
		t.Fatal("no background rule feed audit entry recorded")
	}
	for _, entry := range page.AuditLogs {
		encoded, _ := json.Marshal(entry)
		if strings.Contains(string(encoded), token) {
			t.Fatalf("audit entry leaked token: %s", encoded)
		}
	}
	if strings.Contains(env.logs.String(), token) {
		t.Fatal("logs contain token")
	}
}

func TestDefaultJitterBounds(t *testing.T) {
	t.Parallel()
	base := time.Hour
	min := base - base/10
	max := base + base/10
	for i := 0; i < 1000; i++ {
		delay := defaultJitter(base)
		if delay < min || delay > max {
			t.Fatalf("defaultJitter(%v) = %v, want within [%v, %v]", base, delay, min, max)
		}
	}
	if got := defaultJitter(0); got != 0 {
		t.Fatalf("defaultJitter(0) = %v, want 0", got)
	}
}

func TestServiceRedactsFeedURLQuerySecretsFromErrorsStatusAuditAndLogs(t *testing.T) {
	t.Parallel()

	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	const secret = "SERVICE_QUERY_SECRET_987654"
	urlValue := env.feed.server.URL + "/feed?token=" + secret + "&channel=latest"
	status, err := service.Configure(t.Context(), ConfigureInput{
		URL:   &urlValue,
		Token: ptrString("wrm_live_url_redact_token_1234"),
	})
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if strings.Contains(status.URL, secret) ||
		strings.Contains(status.URLOverride, secret) ||
		!strings.Contains(status.URL, "[REDACTED]") ||
		!strings.Contains(status.URLOverride, "[REDACTED]") {
		t.Fatalf("configured status leaked query secret: %+v", status)
	}

	env.feed.server.Close()
	_, checkErr := service.Check(t.Context())
	if checkErr == nil {
		t.Fatal("Check succeeded after feed server close")
	}
	if strings.Contains(checkErr.Error(), secret) ||
		!strings.Contains(checkErr.Error(), "[REDACTED]") {
		t.Fatalf("Check error not redacted: %v", checkErr)
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if strings.Contains(status.LastError, secret) ||
		!strings.Contains(status.LastError, "[REDACTED]") {
		t.Fatalf("last_error not redacted: %q", status.LastError)
	}
	legacyError := `Get "https://rules.example.com/feed?token=LEGACY_SECRET": dial failed`
	if _, err := env.store.UpdateRuleFeedState(
		t.Context(),
		store.RuleFeedStateUpdate{LastError: &legacyError},
		"2026-12-20T10:01:00Z",
	); err != nil {
		t.Fatalf("UpdateRuleFeedState legacy error: %v", err)
	}
	status, err = service.Status(t.Context())
	if err != nil {
		t.Fatalf("Status after legacy error: %v", err)
	}
	if strings.Contains(status.LastError, "LEGACY_SECRET") ||
		!strings.Contains(status.LastError, "[REDACTED]") {
		t.Fatalf("legacy last_error was not re-sanitized on read: %q", status.LastError)
	}

	// Background audit details use the same sanitizer.
	service.recordBackgroundAudit(t.Context(), "manual-secret-test", CheckResult{}, checkErr)
	page, err := env.store.QueryAuditLogs(t.Context(), store.AuditQuery{
		Action: "rule_feed.check",
		Limit:  10,
	})
	if err != nil {
		t.Fatalf("QueryAuditLogs: %v", err)
	}
	encoded, _ := json.Marshal(page)
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("audit leaked query secret: %s", encoded)
	}
	if strings.Contains(env.logs.String(), secret) {
		t.Fatalf("logs leaked query secret: %s", env.logs.String())
	}
}

func TestReencryptStoredTokenForMasterKeyRotation(t *testing.T) {
	t.Parallel()

	env := newTestRuleFeedEnv(t)
	service := env.mustService(nil)
	const token = "wrm_live_rotation_secret_token_5678"
	if _, err := service.Configure(t.Context(), ConfigureInput{
		URL:   ptrString(env.feed.server.URL + "/feed"),
		Token: ptrString(token),
	}); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	before, err := env.store.GetRuleFeedConfig(t.Context())
	if err != nil {
		t.Fatalf("GetRuleFeedConfig: %v", err)
	}
	newRaw := bytes.Repeat([]byte{0x6b}, certificate.MasterKeyBytes)
	newKey, err := certificate.NewMasterKey(newRaw)
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	rotation, rotated, err := ReencryptStoredTokenForMasterKeyRotation(
		env.masterKey,
		newKey,
		before,
	)
	if err != nil {
		t.Fatalf("ReencryptStoredTokenForMasterKeyRotation: %v", err)
	}
	if !rotated || rotation == nil {
		t.Fatal("stored token was not reported as rotated")
	}
	newTokenKey, err := newKey.DeriveKey(tokenKeyLabel)
	if err != nil {
		t.Fatalf("DeriveKey new: %v", err)
	}
	if bytes.Equal(rotation.Ciphertext, before.TokenCiphertext) ||
		bytes.Equal(rotation.Nonce, before.TokenNonce) ||
		rotation.KeyFingerprint != newTokenKey.Fingerprint() ||
		rotation.KeyVersion != newKey.Version() {
		t.Fatalf("rotation output = %+v", rotation)
	}
	plaintext, err := newTokenKey.Decrypt(rotation.Ciphertext, rotation.Nonce)
	if err != nil || string(plaintext) != token {
		t.Fatalf("decrypt rotated token = %q, %v", plaintext, err)
	}
	if _, err := newTokenKey.Decrypt(before.TokenCiphertext, before.TokenNonce); err == nil {
		t.Fatal("old token ciphertext decrypted with new derived key")
	}

	// Persist through the normal config update path and verify old/new service
	// behavior.
	updated, err := env.store.UpdateRuleFeedConfig(t.Context(), store.RuleFeedConfigPatch{
		Token: &store.RuleFeedTokenPatch{
			Ciphertext:     rotation.Ciphertext,
			Nonce:          rotation.Nonce,
			Masked:         before.TokenMasked,
			KeyFingerprint: rotation.KeyFingerprint,
			KeyVersion:     rotation.KeyVersion,
		},
		UpdatedAt: "2026-12-20T11:00:00Z",
	})
	if err != nil {
		t.Fatalf("UpdateRuleFeedConfig: %v", err)
	}
	if updated.URLOverride != before.URLOverride ||
		updated.TokenMasked != before.TokenMasked ||
		len(updated.TokenCiphertext) == 0 {
		t.Fatalf("updated rule feed config = %+v", updated)
	}
	newService := env.mustService(func(options *Options) {
		options.MasterKey = newKey
	})
	status, err := newService.Status(t.Context())
	if err != nil || !status.TokenAvailable {
		t.Fatalf("new-key status = %+v, %v", status, err)
	}
	oldService := env.mustService(func(options *Options) {
		options.MasterKey = env.masterKey
	})
	oldStatus, err := oldService.Status(t.Context())
	if err != nil || oldStatus.TokenAvailable {
		t.Fatalf("old-key status = %+v, %v", oldStatus, err)
	}

	// No token is a no-op; corrupted or mismatched metadata fails closed.
	if _, rotated, err := ReencryptStoredTokenForMasterKeyRotation(
		env.masterKey,
		newKey,
		store.RuleFeedConfig{},
	); err != nil || rotated {
		t.Fatalf("empty token rotation = rotated=%v err=%v", rotated, err)
	}
	corrupt := before
	corrupt.TokenCiphertext = []byte("corrupted")
	if _, _, err := ReencryptStoredTokenForMasterKeyRotation(
		env.masterKey,
		newKey,
		corrupt,
	); err == nil {
		t.Fatal("corrupt token ciphertext was accepted")
	}
	if _, _, err := ReencryptStoredTokenForMasterKeyRotation(
		newKey,
		newKey,
		before,
	); err == nil {
		t.Fatal("old token with mismatched old key was accepted")
	}
}
