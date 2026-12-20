package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	apiFeedKeyID = "api-test-key"
	apiTestNow   = "2026-12-20T10:00:00Z"
)

type apiFeedSigner struct {
	keyID      string
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
}

func newAPIFeedSigner(t *testing.T) *apiFeedSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &apiFeedSigner{keyID: apiFeedKeyID, publicKey: pub, privateKey: priv}
}

func (s *apiFeedSigner) publicKeys() map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{s.keyID: s.publicKey}
}

type apiFeedRule struct {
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

type apiFeedPayload struct {
	SchemaVersion  int           `json:"schema_version"`
	Sequence       int64         `json:"sequence"`
	PublishedAt    string        `json:"published_at"`
	RulesetVersion string        `json:"ruleset_version"`
	Rules          []apiFeedRule `json:"rules"`
}

func apiFeedTestRule(id string, version int, baselineFree bool) apiFeedRule {
	freeAt := apiTestNow
	if !baselineFree {
		freeAt = "2027-01-19T10:00:00Z"
	}
	return apiFeedRule{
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
		PublishedAt:    "2026-12-20T10:00:00Z",
		FreeAt:         freeAt,
		BaselineFree:   baselineFree,
		Deprecated:     false,
	}
}

func apiFeedRulesetVersion(rules []apiFeedRule) string {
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

func canonicalTestJSON(t *testing.T, value any) []byte {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatalf("encode JSON: %v", err)
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
}

func (s *apiFeedSigner) envelope(
	t *testing.T,
	sequence int64,
	rules []apiFeedRule,
) []byte {
	t.Helper()
	if rules == nil {
		rules = []apiFeedRule{}
	}
	payload := apiFeedPayload{
		SchemaVersion:  1,
		Sequence:       sequence,
		PublishedAt:    apiTestNow,
		RulesetVersion: apiFeedRulesetVersion(rules),
		Rules:          rules,
	}
	payloadJSON := canonicalTestJSON(t, payload)
	signature := ed25519.Sign(s.privateKey, payloadJSON)
	envelope := map[string]json.RawMessage{}
	envelope["key_id"], _ = json.Marshal(s.keyID)
	envelope["algorithm"], _ = json.Marshal("ed25519")
	envelope["signature"], _ = json.Marshal(base64.StdEncoding.EncodeToString(signature))
	envelope["payload"] = payloadJSON
	return canonicalTestJSON(t, envelope)
}

type apiFeedHTTPServer struct {
	t        *testing.T
	mu       sync.Mutex
	body     []byte
	status   int
	requests int
	auth     []string
	server   *httptest.Server
}

func newAPIFeedHTTPServer(t *testing.T, body []byte) *apiFeedHTTPServer {
	t.Helper()
	feed := &apiFeedHTTPServer{t: t, body: body, status: http.StatusOK}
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

func (f *apiFeedHTTPServer) set(body []byte, status int) {
	f.mu.Lock()
	f.body = append([]byte(nil), body...)
	f.status = status
	f.mu.Unlock()
}

func (f *apiFeedHTTPServer) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *apiFeedHTTPServer) lastAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.auth) == 0 {
		return ""
	}
	return f.auth[len(f.auth)-1]
}

type apiRuleFeedEnv struct {
	t         *testing.T
	ts        *httptest.Server
	api       *API
	st        *store.Store
	deployer  *fakeDeployer
	clock     *testAPIClock
	signer    *apiFeedSigner
	feed      *apiFeedHTTPServer
	masterKey *certificate.MasterKey
	logs      *bytes.Buffer
	base      string
}

func newAPIRuleFeedEnv(
	t *testing.T,
	configure func(*Options),
) *apiRuleFeedEnv {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "control.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	base := t.TempDir()
	clock := &testAPIClock{now: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	fake := &fakeDeployer{}
	signer := newAPIFeedSigner(t)
	feed := newAPIFeedHTTPServer(t, signer.envelope(t, 0, nil))
	rawKey := bytes.Repeat([]byte{0x35}, certificate.MasterKeyBytes)
	masterKey, err := certificate.NewMasterKey(rawKey)
	if err != nil {
		t.Fatalf("NewMasterKey: %v", err)
	}
	logs := &bytes.Buffer{}
	options := Options{
		Now:         clock.Now,
		WAFEvalPath: writeTestWAFEval(t, ""),
		Apply: ApplyOptions{
			ArtifactsRoot:           filepath.Join(base, "artifacts"),
			InstallRoot:             filepath.Join(base, "install"),
			DiagnosticsStatusListen: "127.0.0.1:28080",
			Deployer:                fake,
		},
		Certificates: CertificateOptions{MasterKey: masterKey},
		RuleFeed: RuleFeedOptions{
			DefaultURL:    feed.server.URL,
			PublicKeys:    signer.publicKeys(),
			AllowInsecure: true,
		},
	}
	if configure != nil {
		configure(&options)
	}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	api := NewAPIWithOptions(st, logger, options)
	ts := httptest.NewServer(api)
	t.Cleanup(ts.Close)
	return &apiRuleFeedEnv{
		t:         t,
		ts:        ts,
		api:       api,
		st:        st,
		deployer:  fake,
		clock:     clock,
		signer:    signer,
		feed:      feed,
		masterKey: masterKey,
		logs:      logs,
		base:      base,
	}
}

func (e *apiRuleFeedEnv) setFeed(sequence int64, rules ...apiFeedRule) {
	e.feed.set(e.signer.envelope(e.t, sequence, rules), http.StatusOK)
}

func (e *apiRuleFeedEnv) putToken(token string) []byte {
	e.t.Helper()
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		e.t.Fatalf("marshal token: %v", err)
	}
	resp, response := doJSONRequest(
		e.t,
		http.MethodPut,
		e.ts.URL+"/api/v1/rule-feed",
		string(body),
		nil,
	)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("PUT rule-feed token = %d, body = %s", resp.StatusCode, response)
	}
	return response
}
