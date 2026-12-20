package rulefeed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	testFeedKeyID  = "test-key-v1"
	testNowRFC3339 = "2026-12-20T10:00:00Z"
)

type testFeedSigner struct {
	keyID      string
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
}

func newTestFeedSigner(t *testing.T) *testFeedSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &testFeedSigner{
		keyID:      testFeedKeyID,
		publicKey:  pub,
		privateKey: priv,
	}
}

func (s *testFeedSigner) keys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{s.keyID: s.publicKey}
}

type testFeedPayloadRule struct {
	ID             string              `json:"id"`
	Family         ruledata.Family     `json:"family"`
	Confidence     ruledata.Confidence `json:"confidence"`
	Matcher        ruledata.Matcher    `json:"matcher"`
	Patterns       []string            `json:"patterns"`
	Requires       *string             `json:"requires"`
	Keys           []string            `json:"keys"`
	Fields         []ruledata.Field    `json:"fields"`
	DefaultEnabled bool                `json:"default_enabled"`
	Version        int                 `json:"version"`
	PublishedAt    string              `json:"published_at"`
	FreeAt         string              `json:"free_at"`
	BaselineFree   bool                `json:"baseline_free"`
	Deprecated     bool                `json:"deprecated"`
}

type testFeedPayload struct {
	SchemaVersion  int                   `json:"schema_version"`
	Sequence       int64                 `json:"sequence"`
	PublishedAt    string                `json:"published_at"`
	RulesetVersion string                `json:"ruleset_version"`
	Rules          []testFeedPayloadRule `json:"rules"`
}

func testRule(
	id string,
	version int,
	baselineFree bool,
	freeAt string,
) testFeedPayloadRule {
	if freeAt == "" {
		freeAt = testNowRFC3339
	}
	return testFeedPayloadRule{
		ID:             id,
		Family:         ruledata.FamilySQLi,
		Confidence:     ruledata.ConfidenceHigh,
		Matcher:        ruledata.MatcherLiteral,
		Patterns:       []string{"union select"},
		Requires:       nil,
		Keys:           []string{},
		Fields:         []ruledata.Field{ruledata.FieldQuery},
		DefaultEnabled: true,
		Version:        version,
		PublishedAt:    testNowRFC3339,
		FreeAt:         freeAt,
		BaselineFree:   baselineFree,
		Deprecated:     false,
	}
}

func testRulesetVersion(t *testing.T, rules []testFeedPayloadRule) string {
	t.Helper()
	catalogRules := make([]ruledata.Rule, 0, len(rules))
	for _, rule := range rules {
		catalogRules = append(catalogRules, ruledata.Rule{
			ID:             rule.ID,
			Family:         rule.Family,
			Confidence:     rule.Confidence,
			Matcher:        rule.Matcher,
			Patterns:       rule.Patterns,
			Requires:       rule.Requires,
			Keys:           rule.Keys,
			Fields:         rule.Fields,
			DefaultEnabled: rule.DefaultEnabled,
		})
	}
	return ruledata.ComputeRulesetVersion(catalogRules)
}

func feedRuleFromTest(rule testFeedPayloadRule) FeedRule {
	var requires *string
	if rule.Requires != nil {
		value := *rule.Requires
		requires = &value
	}
	return FeedRule{
		ID:             rule.ID,
		Family:         rule.Family,
		Confidence:     rule.Confidence,
		Matcher:        rule.Matcher,
		Patterns:       append([]string{}, rule.Patterns...),
		Requires:       requires,
		Keys:           append([]string{}, rule.Keys...),
		Fields:         append([]ruledata.Field{}, rule.Fields...),
		DefaultEnabled: rule.DefaultEnabled,
		Version:        rule.Version,
		PublishedAt:    rule.PublishedAt,
		FreeAt:         rule.FreeAt,
		BaselineFree:   rule.BaselineFree,
		Deprecated:     rule.Deprecated,
	}
}

func feedRulesFromTest(rules []testFeedPayloadRule) []FeedRule {
	out := make([]FeedRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, feedRuleFromTest(rule))
	}
	return out
}

func canonicalJSON(t *testing.T, value any) []byte {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
}

func (s *testFeedSigner) envelope(
	t *testing.T,
	sequence int64,
	rules []testFeedPayloadRule,
) []byte {
	t.Helper()
	if rules == nil {
		rules = []testFeedPayloadRule{}
	}
	payload := testFeedPayload{
		SchemaVersion:  FeedSchemaVersion,
		Sequence:       sequence,
		PublishedAt:    testNowRFC3339,
		RulesetVersion: testRulesetVersion(t, rules),
		Rules:          rules,
	}
	payloadJSON := canonicalJSON(t, payload)
	signature := ed25519.Sign(s.privateKey, payloadJSON)
	envelope := map[string]json.RawMessage{}
	envelope["key_id"], _ = json.Marshal(s.keyID)
	envelope["algorithm"], _ = json.Marshal(FeedAlgorithmEd25519)
	envelope["signature"], _ = json.Marshal(base64.StdEncoding.EncodeToString(signature))
	envelope["payload"] = payloadJSON
	return canonicalJSON(t, envelope)
}

func (s *testFeedSigner) unknownKeyEnvelope(
	t *testing.T,
	keyID string,
	sequence int64,
	rules []testFeedPayloadRule,
) []byte {
	t.Helper()
	data := s.envelope(t, sequence, rules)
	return bytes.Replace(
		data,
		[]byte(`"key_id":"`+s.keyID+`"`),
		[]byte(`"key_id":"`+keyID+`"`),
		1,
	)
}

func (s *testFeedSigner) envelopeFromRawPayload(
	t *testing.T,
	rawPayload []byte,
	keyID string,
	algorithm string,
) []byte {
	t.Helper()
	signature := ed25519.Sign(s.privateKey, rawPayload)
	var buffer bytes.Buffer
	buffer.WriteString(`{"key_id":`)
	keyJSON, _ := json.Marshal(keyID)
	buffer.Write(keyJSON)
	buffer.WriteString(`,"algorithm":`)
	algJSON, _ := json.Marshal(algorithm)
	buffer.Write(algJSON)
	buffer.WriteString(`,"signature":`)
	sigJSON, _ := json.Marshal(base64.StdEncoding.EncodeToString(signature))
	buffer.Write(sigJSON)
	buffer.WriteString(`,"payload":`)
	buffer.Write(rawPayload)
	buffer.WriteString(`}`)
	return buffer.Bytes()
}

type feedHTTPServer struct {
	t        *testing.T
	mu       sync.Mutex
	body     []byte
	status   int
	requests int
	auth     []string
	server   *httptest.Server
}

func newFeedHTTPServer(t *testing.T, body []byte) *feedHTTPServer {
	t.Helper()
	feed := &feedHTTPServer{t: t, body: body, status: http.StatusOK}
	feed.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feed.mu.Lock()
		feed.requests++
		feed.auth = append(feed.auth, r.Header.Get("Authorization"))
		body := append([]byte(nil), feed.body...)
		status := feed.status
		feed.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(feed.server.Close)
	return feed
}

func (f *feedHTTPServer) set(body []byte, status int) {
	f.mu.Lock()
	f.body = append([]byte(nil), body...)
	f.status = status
	f.mu.Unlock()
}

func (f *feedHTTPServer) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *feedHTTPServer) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.auth...)
}

type recordingApplier struct {
	mu    sync.Mutex
	store *store.Store
	now   func() time.Time
	err   error
	calls []ApplyRequest
}

func (a *recordingApplier) ApplyRuleFeed(ctx context.Context, req ApplyRequest) error {
	a.mu.Lock()
	a.calls = append(a.calls, req)
	err := a.err
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if a.store == nil {
		return nil
	}
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	_, err = a.store.CommitRuleFeedApply(ctx, store.RuleFeedApply{
		PackageJSON:   req.PackageJSON,
		PackageSHA256: req.PackageSHA256,
		UpdatedAt:     now().UTC().Format(time.RFC3339Nano),
		Metadata:      req.Metadata,
		State:         req.State,
		History:       req.History,
	}, nil)
	return err
}

func (a *recordingApplier) setErr(err error) {
	a.mu.Lock()
	a.err = err
	a.mu.Unlock()
}

func (a *recordingApplier) callCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

func (a *recordingApplier) lastCall() ApplyRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.calls) == 0 {
		return ApplyRequest{}
	}
	return a.calls[len(a.calls)-1]
}

func packageJSONAndSHA(t *testing.T, rules []ruledata.Rule) (string, string) {
	t.Helper()
	catalog, err := ruledata.BuildCustomCatalog(rules)
	if err != nil {
		t.Fatalf("BuildCustomCatalog: %v", err)
	}
	data, err := ruledata.MarshalRulePackage(catalog)
	if err != nil {
		t.Fatalf("MarshalRulePackage: %v", err)
	}
	sum := sha256.Sum256(data)
	return string(data), hex.EncodeToString(sum[:])
}

func waitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition was not met before timeout")
}

func payloadFromEnvelope(t *testing.T, data []byte) []byte {
	t.Helper()
	var envelope Envelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	return append([]byte(nil), envelope.Payload...)
}

func containsRuleID(rules []ruledata.Rule, id string) bool {
	for _, rule := range rules {
		if rule.ID == id {
			return true
		}
	}
	return false
}
