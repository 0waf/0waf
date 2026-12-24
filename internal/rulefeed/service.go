package rulefeed

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/store"
	"github.com/0waf/0waf/internal/textutil"
	"github.com/0waf/0waf/pkg/jsonstrict"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	tokenKeyLabel   = "0waf:rule-feed-token:v1"
	maxTokenBytes   = 4096
	maxStoredError  = 1000
	historyIDPrefix = "rfh_"
	auditTimeLayout = "2006-01-02T15:04:05.000000000Z07:00"
)

var bearerValuePattern = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+`)

// Applier applies one validated catalog snapshot through the control plane's
// existing compile/deploy/commit pipeline.
type Applier interface {
	ApplyRuleFeed(ctx context.Context, req ApplyRequest) error
}

// ApplyRequest carries a validated candidate catalog and the state/history
// transaction to commit atomically with the runtime apply record.
type ApplyRequest struct {
	TriggerKind   string
	Catalog       ruledata.Catalog
	PackageJSON   string
	PackageSHA256 string
	Metadata      []store.RuleFeedRuleMeta
	State         store.RuleFeedStateUpdate
	History       *store.RuleFeedHistoryWrite
}

// Options configures a rule feed Service.
type Options struct {
	Store            *store.Store
	Logger           *slog.Logger
	Now              func() time.Time
	Applier          Applier
	MasterKey        *certificate.MasterKey
	DefaultURL       string
	PublicKeys       map[string]ed25519.PublicKey
	Interval         time.Duration
	ScheduleEnabled  bool
	Jitter           func(time.Duration) time.Duration
	AllowInsecure    bool
	HTTPClient       *http.Client
	RequestTimeout   time.Duration
	MaxResponseBytes int64
	BootstrapToken   string
}

// Service owns signed feed fetching, verification, merge planning, encrypted
// token storage, retained history, manual rollback, and scheduling.
type Service struct {
	store           *store.Store
	logger          *slog.Logger
	now             func() time.Time
	applier         Applier
	masterKey       *certificate.MasterKey
	tokenKey        *certificate.MasterKey
	defaultURL      string
	publicKeys      map[string]ed25519.PublicKey
	keyIDs          []string
	allowInsecure   bool
	interval        time.Duration
	scheduleEnabled bool
	jitter          func(time.Duration) time.Duration
	fetcher         *Fetcher
	requestTimeout  time.Duration
	bootstrapToken  string
	mu              sync.Mutex
}

// Status is the non-secret state returned by GET /api/v1/rule-feed.
type Status struct {
	URL                    string           `json:"url"`
	URLOverride            string           `json:"url_override"`
	Configured             bool             `json:"configured"`
	HasToken               bool             `json:"has_token"`
	TokenMasked            string           `json:"token_masked"`
	TokenAvailable         bool             `json:"token_available"`
	TokenError             string           `json:"token_error,omitempty"`
	PublicKeyConfigured    bool             `json:"public_key_configured"`
	KeyIDs                 []string         `json:"key_ids"`
	Interval               string           `json:"interval"`
	AllowInsecure          bool             `json:"allow_insecure"`
	LastCheckAt            string           `json:"last_check_at"`
	LastStatus             string           `json:"last_status"`
	LastError              string           `json:"last_error"`
	LastErrorAt            string           `json:"last_error_at,omitempty"`
	CurrentSequence        int64            `json:"current_sequence"`
	ActiveSequence         int64            `json:"active_sequence"`
	CurrentRulesetVersion  string           `json:"current_ruleset_version"`
	AcceptedRulesetVersion string           `json:"accepted_ruleset_version,omitempty"`
	Source                 string           `json:"source"`
	Channel                string           `json:"channel"`
	LastAppliedAt          string           `json:"last_applied_at"`
	ActiveHistoryID        string           `json:"active_history_id,omitempty"`
	SubscriptionHint       string           `json:"subscription_hint,omitempty"`
	History                []HistorySummary `json:"history"`
}

// HistorySummary is one retained snapshot in the GET status history list.
type HistorySummary struct {
	ID             string `json:"id"`
	Sequence       int64  `json:"sequence"`
	RulesetVersion string `json:"ruleset_version"`
	Channel        string `json:"channel"`
	Source         string `json:"source"`
	RuleCount      int    `json:"rule_count"`
	PackageSHA256  string `json:"package_sha256"`
	AppliedAt      string `json:"applied_at"`
	Active         bool   `json:"active"`
}

// CheckResult is the safe summary returned by a manual or scheduled check.
type CheckResult struct {
	Changed          bool   `json:"changed"`
	Sequence         int64  `json:"sequence"`
	RulesetVersion   string `json:"ruleset_version"`
	Channel          string `json:"channel"`
	Source           string `json:"source"`
	RuleCount        int    `json:"rule_count"`
	HistoryID        string `json:"history_id,omitempty"`
	CheckedAt        string `json:"checked_at"`
	SubscriptionHint string `json:"subscription_hint,omitempty"`
}

// ConfigureInput updates the URL override and/or subscription token. Nil
// fields are left unchanged. An empty URL clears the stored override (falling
// back to the environment/config default); an empty token clears the token.
type ConfigureInput struct {
	URL   *string
	Token *string
}

// RollbackInput selects one retained history snapshot by ID or by feed
// sequence.
type RollbackInput struct {
	HistoryID string
	Sequence  *int64
}

// RollbackResult reports the restored history entry and resulting status.
type RollbackResult struct {
	Restored HistorySummary `json:"restored"`
	Status   Status         `json:"status"`
}

// New constructs a rule feed Service.
func New(options Options) (*Service, error) {
	if options.Store == nil {
		return nil, errors.New("rulefeed: store is required")
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.RequestTimeout <= 0 {
		options.RequestTimeout = DefaultRequestTimeout
	}
	if options.MaxResponseBytes <= 0 {
		options.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if options.Jitter == nil {
		options.Jitter = defaultJitter
	}
	if options.DefaultURL != "" {
		normalized, err := ValidateFeedURL(options.DefaultURL, options.AllowInsecure)
		if err != nil {
			return nil, fmt.Errorf("rule feed default URL: %w", err)
		}
		options.DefaultURL = normalized
	}
	publicKeys := make(map[string]ed25519.PublicKey, len(options.PublicKeys))
	keyIDs := make([]string, 0, len(options.PublicKeys))
	for keyID, key := range options.PublicKeys {
		if strings.TrimSpace(keyID) == "" || len(keyID) > maxKeyIDBytes {
			return nil, errors.New("rule feed public key id is invalid")
		}
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("rule feed public key %q has invalid length", keyID)
		}
		publicKeys[keyID] = append(ed25519.PublicKey(nil), key...)
		keyIDs = append(keyIDs, keyID)
	}
	sort.Strings(keyIDs)

	service := &Service{
		store:         options.Store,
		logger:        options.Logger,
		now:           options.Now,
		applier:       options.Applier,
		masterKey:     options.MasterKey,
		defaultURL:    options.DefaultURL,
		publicKeys:    publicKeys,
		keyIDs:        keyIDs,
		allowInsecure: options.AllowInsecure,
		interval:      options.Interval,
		// An explicit non-zero interval enables periodic checks; an interval of
		// zero (from "off") disables them. ScheduleEnabled is accepted for
		// clarity at configuration call sites without breaking callers that set
		// only Interval in tests.
		scheduleEnabled: options.Interval > 0,
		jitter:          options.Jitter,
		requestTimeout:  options.RequestTimeout,
		bootstrapToken:  options.BootstrapToken,
		fetcher: NewFetcher(
			options.HTTPClient,
			options.AllowInsecure,
			options.MaxResponseBytes,
		),
	}
	if options.MasterKey != nil {
		derived, err := options.MasterKey.DeriveKey(tokenKeyLabel)
		if err != nil {
			return nil, fmt.Errorf("derive rule feed token encryption key: %w", err)
		}
		service.tokenKey = derived
	}
	return service, nil
}

func defaultJitter(interval time.Duration) time.Duration {
	if interval <= 0 {
		return 0
	}
	span := interval / 10
	if span <= 0 {
		return interval
	}
	offset := time.Duration(mrand.Int64N(int64(2*span) + 1))
	return interval - span + offset
}

func (s *Service) effectiveURL(config store.RuleFeedConfig) string {
	if strings.TrimSpace(config.URLOverride) != "" {
		return config.URLOverride
	}
	return s.defaultURL
}

// BootstrapToken encrypts and stores a token supplied through
// WAF_RULE_FEED_TOKEN when the database has no stored token yet. An existing
// stored token always wins. The plaintext is never logged.
func (s *Service) BootstrapToken(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := s.bootstrapToken
	if token == "" {
		return nil
	}
	s.bootstrapToken = ""
	if err := validateTokenString(token); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	config, err := s.store.GetRuleFeedConfig(ctx)
	if err != nil {
		return err
	}
	if len(config.TokenCiphertext) > 0 {
		return nil
	}
	tokenPatch, err := s.encryptTokenPatch(token)
	if err != nil {
		return err
	}
	now := s.now().UTC().Format(time.RFC3339Nano)
	if _, err := s.store.UpdateRuleFeedConfig(ctx, store.RuleFeedConfigPatch{
		Token:     tokenPatch,
		UpdatedAt: now,
	}); err != nil {
		return err
	}
	s.logger.Info("rule feed token from environment stored encrypted")
	return nil
}

func (s *Service) encryptTokenPatch(token string) (*store.RuleFeedTokenPatch, error) {
	if err := validateTokenString(token); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if s.masterKey == nil || s.tokenKey == nil {
		return nil, fmt.Errorf(
			"%w: 未配置证书主密钥，无法加密保存订阅 token",
			ErrTokenKeyUnavailable,
		)
	}
	plaintext := []byte(token)
	ciphertext, nonce, err := s.tokenKey.Encrypt(plaintext)
	clear(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: encrypt subscription token", ErrTokenKeyUnavailable)
	}
	return &store.RuleFeedTokenPatch{
		Ciphertext:     ciphertext,
		Nonce:          nonce,
		Masked:         maskToken(token),
		KeyFingerprint: s.tokenKey.Fingerprint(),
		KeyVersion:     s.tokenKey.Version(),
	}, nil
}

func validateTokenString(token string) error {
	if token == "" {
		return errors.New("订阅 token 不能为空")
	}
	if len(token) > maxTokenBytes {
		return fmt.Errorf("订阅 token 不能超过 %d 字节", maxTokenBytes)
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return errors.New("订阅 token 只能包含可打印 ASCII 字符且不能含空白")
		}
	}
	return nil
}

func maskToken(token string) string {
	if len(token) <= 4 {
		return "****"
	}
	return "****" + token[len(token)-4:]
}

func (s *Service) decryptStoredToken(
	config store.RuleFeedConfig,
) (string, bool, error) {
	if len(config.TokenCiphertext) == 0 {
		return "", false, nil
	}
	if s.masterKey == nil || s.tokenKey == nil {
		return "", false, fmt.Errorf("%w: 证书主密钥未配置", ErrTokenKeyUnavailable)
	}
	if config.TokenKeyFingerprint != s.tokenKey.Fingerprint() {
		return "", false, errors.New("证书主密钥与已保存的订阅 token 不匹配")
	}
	plaintext, err := s.tokenKey.Decrypt(config.TokenCiphertext, config.TokenNonce)
	if err != nil {
		return "", false, errors.New("订阅 token 解密失败（数据损坏或主密钥不匹配）")
	}
	token := string(plaintext)
	clear(plaintext)
	if err := validateTokenString(token); err != nil {
		return "", false, errors.New("已保存的订阅 token 格式无效")
	}
	return token, true, nil
}

// ReencryptStoredTokenForMasterKeyRotation decrypts and validates the stored
// rule-feed subscription token with the old master key's derived token key,
// then re-encrypts it with the new master key's derived token key. It returns
// nil, false, nil when no token is stored. Inconsistent partial metadata, a
// fingerprint mismatch, decryption failure, or an invalid token fails closed so
// the surrounding offline transaction rolls back.
func ReencryptStoredTokenForMasterKeyRotation(
	oldMasterKey, newMasterKey *certificate.MasterKey,
	config store.RuleFeedConfig,
) (*store.RuleFeedTokenRotation, bool, error) {
	if len(config.TokenCiphertext) == 0 {
		if len(config.TokenNonce) != 0 || config.TokenMasked != "" ||
			config.TokenKeyFingerprint != "" || config.TokenKeyVersion != "" {
			return nil, false, errors.New("stored rule feed token metadata is inconsistent")
		}
		return nil, false, nil
	}
	if oldMasterKey == nil || newMasterKey == nil {
		return nil, false, fmt.Errorf("%w: 证书主密钥未配置", ErrTokenKeyUnavailable)
	}
	oldTokenKey, err := oldMasterKey.DeriveKey(tokenKeyLabel)
	if err != nil {
		return nil, false, fmt.Errorf("derive old rule feed token key: %w", err)
	}
	if config.TokenKeyFingerprint != oldTokenKey.Fingerprint() {
		return nil, false, errors.New(
			"stored rule feed token does not match the configured old master key",
		)
	}
	plaintext, err := oldTokenKey.Decrypt(config.TokenCiphertext, config.TokenNonce)
	if err != nil {
		return nil, false, errors.New("decrypt stored rule feed token failed")
	}
	token := string(plaintext)
	clear(plaintext)
	if err := validateTokenString(token); err != nil {
		return nil, false, fmt.Errorf("stored rule feed token is invalid: %v", err)
	}

	newTokenKey, err := newMasterKey.DeriveKey(tokenKeyLabel)
	if err != nil {
		return nil, false, fmt.Errorf("derive new rule feed token key: %w", err)
	}
	ciphertext, nonce, err := newTokenKey.Encrypt([]byte(token))
	if err != nil {
		return nil, false, fmt.Errorf("encrypt rule feed token with new key: %w", err)
	}
	verified, err := newTokenKey.Decrypt(ciphertext, nonce)
	if err != nil || string(verified) != token {
		clear(verified)
		return nil, false, errors.New("verify re-encrypted rule feed token failed")
	}
	clear(verified)
	return &store.RuleFeedTokenRotation{
		Ciphertext:     ciphertext,
		Nonce:          nonce,
		KeyFingerprint: newTokenKey.Fingerprint(),
		KeyVersion:     newTokenKey.Version(),
	}, true, nil
}

// Status returns the non-secret feed configuration, state, and retained
// history summary.
func (s *Service) Status(ctx context.Context) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked(ctx)
}

func (s *Service) statusLocked(ctx context.Context) (Status, error) {
	config, err := s.store.GetRuleFeedConfig(ctx)
	if err != nil {
		return Status{}, err
	}
	state, err := s.store.GetRuleFeedState(ctx)
	if err != nil {
		return Status{}, err
	}
	summaries, err := s.store.ListRuleFeedHistorySummaries(ctx, store.RuleFeedHistoryLimit)
	if err != nil {
		return Status{}, err
	}
	_, tokenAvailable, tokenErr := s.decryptStoredToken(config)
	lastError := ""
	if state.LastError != "" {
		// Re-sanitize on read so rows written by older builds also cannot
		// expose URL query secrets through the API or UI.
		lastError = sanitizeErrorDetail(errors.New(state.LastError))
	}
	status := Status{
		URL:                    textutil.RedactURLSecrets(s.effectiveURL(config)),
		URLOverride:            textutil.RedactURLSecrets(config.URLOverride),
		Configured:             s.effectiveURL(config) != "",
		HasToken:               len(config.TokenCiphertext) > 0,
		TokenMasked:            config.TokenMasked,
		TokenAvailable:         tokenAvailable,
		PublicKeyConfigured:    len(s.publicKeys) > 0,
		KeyIDs:                 append([]string{}, s.keyIDs...),
		Interval:               s.intervalString(),
		AllowInsecure:          s.allowInsecure,
		LastCheckAt:            state.LastCheckAt,
		LastStatus:             state.LastCheckStatus,
		LastError:              lastError,
		LastErrorAt:            state.LastErrorAt,
		CurrentSequence:        state.AcceptedSequence,
		ActiveSequence:         state.ActiveSequence,
		CurrentRulesetVersion:  state.CurrentRulesetVersion,
		AcceptedRulesetVersion: state.AcceptedRulesetVersion,
		Source:                 state.CurrentSource,
		Channel:                state.CurrentChannel,
		LastAppliedAt:          state.LastAppliedAt,
		ActiveHistoryID:        state.ActiveHistoryID,
		SubscriptionHint:       state.SubscriptionHint,
		History:                make([]HistorySummary, 0, len(summaries)),
	}
	if tokenErr != nil {
		status.TokenError = tokenErr.Error()
	}
	for _, item := range summaries {
		status.History = append(status.History, HistorySummary{
			ID:             item.ID,
			Sequence:       item.Sequence,
			RulesetVersion: item.RulesetVersion,
			Channel:        item.Channel,
			Source:         item.Source,
			RuleCount:      item.RuleCount,
			PackageSHA256:  item.PackageSHA256,
			AppliedAt:      item.AppliedAt,
			Active:         item.ID == state.ActiveHistoryID,
		})
	}
	return status, nil
}

func (s *Service) intervalString() string {
	if !s.scheduleEnabled || s.interval <= 0 {
		return "off"
	}
	return s.interval.String()
}

// Configure updates the persisted URL override and/or encrypted token.
func (s *Service) Configure(
	ctx context.Context,
	input ConfigureInput,
) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if input.URL == nil && input.Token == nil {
		return Status{}, fmt.Errorf("%w: 至少需要提供 url 或 token", ErrInvalidInput)
	}
	patch := store.RuleFeedConfigPatch{
		UpdatedAt: s.now().UTC().Format(time.RFC3339Nano),
	}
	if input.URL != nil {
		value := strings.TrimSpace(*input.URL)
		if value != "" {
			normalized, err := ValidateFeedURL(value, s.allowInsecure)
			if err != nil {
				return Status{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
			}
			value = normalized
		}
		patch.URLOverride = &value
	}
	if input.Token != nil {
		if *input.Token == "" {
			patch.Token = &store.RuleFeedTokenPatch{Clear: true}
		} else {
			tokenPatch, err := s.encryptTokenPatch(*input.Token)
			if err != nil {
				return Status{}, err
			}
			patch.Token = tokenPatch
		}
	}
	if _, err := s.store.UpdateRuleFeedConfig(ctx, patch); err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			return Status{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		return Status{}, err
	}
	return s.statusLocked(ctx)
}

// ClearToken removes the persisted encrypted subscription token.
func (s *Service) ClearToken(ctx context.Context) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC().Format(time.RFC3339Nano)
	if _, err := s.store.UpdateRuleFeedConfig(ctx, store.RuleFeedConfigPatch{
		Token:     &store.RuleFeedTokenPatch{Clear: true},
		UpdatedAt: now,
	}); err != nil {
		return Status{}, err
	}
	return s.statusLocked(ctx)
}

// Check fetches, verifies, merges, compiles, and applies the latest feed. On
// any failure the existing catalog, accepted sequence, and active state are
// preserved and the failure is recorded in last_status/last_error.
func (s *Service) Check(ctx context.Context) (CheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkLocked(ctx)
}

func (s *Service) checkLocked(ctx context.Context) (CheckResult, error) {
	config, err := s.store.GetRuleFeedConfig(ctx)
	if err != nil {
		return CheckResult{}, err
	}
	effectiveURL := s.effectiveURL(config)
	if effectiveURL == "" {
		return CheckResult{}, fmt.Errorf("%w: 请先配置规则 feed URL 或设置 WAF_RULE_FEED_URL", ErrUnconfigured)
	}
	state, err := s.store.GetRuleFeedState(ctx)
	if err != nil {
		return CheckResult{}, err
	}
	localCatalog, localPackageJSON, hasCatalog, err := s.loadLocalCatalog(ctx)
	if err != nil {
		return CheckResult{}, err
	}
	localMetadata, err := s.store.ListRuleFeedRules(ctx)
	if err != nil {
		return CheckResult{}, err
	}

	now := s.now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	token, tokenOK, tokenErr := s.decryptStoredToken(config)
	degradedHint := ""
	if len(config.TokenCiphertext) > 0 && !tokenOK {
		degradedHint = "已保存的订阅 token 无法使用（" + tokenErr.Error() + "）；当前按免费 feed 处理"
		s.logger.Warn(
			"stored rule feed token is unavailable; falling back to free feed",
			"error", tokenErr,
		)
	}

	requestCtx := ctx
	var cancel context.CancelFunc
	if s.requestTimeout > 0 {
		requestCtx, cancel = context.WithTimeout(ctx, s.requestTimeout)
		defer cancel()
	}
	body, fetchErr := s.fetcher.Fetch(requestCtx, effectiveURL, tokenOrEmpty(tokenOK, token))
	token = ""
	if fetchErr != nil {
		err := fetchErr
		if ctx.Err() != nil {
			return CheckResult{}, err
		}
		s.recordCheckFailure(ctx, now, err)
		return CheckResult{}, err
	}

	verified, err := VerifyEnvelope(body, s.publicKeys)
	if err != nil {
		if ctx.Err() != nil {
			return CheckResult{}, err
		}
		s.recordCheckFailure(ctx, now, err)
		return CheckResult{}, err
	}
	if verified.Sequence < state.AcceptedSequence {
		err := fmt.Errorf(
			"%w: 收到的规则 feed sequence %d 小于已接受的 %d",
			ErrReplay,
			verified.Sequence,
			state.AcceptedSequence,
		)
		s.recordCheckFailure(ctx, now, err)
		return CheckResult{}, err
	}

	candidate, err := BuildCandidate(
		localCatalog,
		localMetadata,
		verified,
		tokenOK,
		now,
	)
	if err != nil {
		s.recordCheckFailure(ctx, now, err)
		return CheckResult{}, err
	}
	if degradedHint != "" {
		if candidate.SubscriptionHint == "" {
			candidate.SubscriptionHint = degradedHint
		} else {
			candidate.SubscriptionHint = degradedHint + "；" + candidate.SubscriptionHint
		}
	}

	acceptedSequence := state.AcceptedSequence
	if verified.Sequence > acceptedSequence {
		acceptedSequence = verified.Sequence
	}
	sameCatalog := (hasCatalog && localPackageJSON == candidate.PackageJSON) ||
		(!hasCatalog && candidate.Catalog.RuleCount == 0)
	sameMetadata := metadataEqual(localMetadata, candidate.Metadata)
	if sameCatalog && sameMetadata {
		source := store.RuleFeedSourceFeed
		channel := candidate.Channel
		patch := store.RuleFeedStateUpdate{
			AcceptedSequence:       &acceptedSequence,
			ActiveSequence:         &verified.Sequence,
			AcceptedRulesetVersion: &verified.RulesetVersion,
			CurrentRulesetVersion:  &candidate.Catalog.RulesetVersion,
			CurrentSource:          &source,
			CurrentChannel:         &channel,
			CurrentPackageSHA256:   &candidate.PackageSHA256,
			LastCheckAt:            &nowStr,
			LastCheckStatus:        ptrString(store.RuleFeedCheckOK),
			LastError:              ptrString(""),
			LastErrorAt:            ptrString(""),
			SubscriptionHint:       &candidate.SubscriptionHint,
		}
		updated, err := s.store.UpdateRuleFeedState(ctx, patch, nowStr)
		if err != nil {
			return CheckResult{}, err
		}
		return CheckResult{
			Changed:          false,
			Sequence:         verified.Sequence,
			RulesetVersion:   candidate.Catalog.RulesetVersion,
			Channel:          candidate.Channel,
			Source:           store.RuleFeedSourceFeed,
			RuleCount:        candidate.Catalog.RuleCount,
			HistoryID:        updated.ActiveHistoryID,
			CheckedAt:        nowStr,
			SubscriptionHint: candidate.SubscriptionHint,
		}, nil
	}

	historyID, err := newHistoryID()
	if err != nil {
		return CheckResult{}, err
	}
	metadataJSON, err := marshalRuleMetadata(candidate.Metadata)
	if err != nil {
		return CheckResult{}, err
	}
	source := store.RuleFeedSourceFeed
	channel := candidate.Channel
	patch := store.RuleFeedStateUpdate{
		AcceptedSequence:       &acceptedSequence,
		ActiveSequence:         &verified.Sequence,
		AcceptedRulesetVersion: &verified.RulesetVersion,
		CurrentRulesetVersion:  &candidate.Catalog.RulesetVersion,
		CurrentSource:          &source,
		CurrentChannel:         &channel,
		CurrentPackageSHA256:   &candidate.PackageSHA256,
		ActiveHistoryID:        &historyID,
		LastCheckAt:            &nowStr,
		LastCheckStatus:        ptrString(store.RuleFeedCheckOK),
		LastError:              ptrString(""),
		LastErrorAt:            ptrString(""),
		LastAppliedAt:          &nowStr,
		SubscriptionHint:       &candidate.SubscriptionHint,
	}
	history := &store.RuleFeedHistoryWrite{
		ID:                 historyID,
		Source:             store.RuleFeedSourceFeed,
		Channel:            candidate.Channel,
		FeedSequence:       verified.Sequence,
		PublishedAt:        verified.PublishedAt,
		FeedRulesetVersion: verified.RulesetVersion,
		RulesetVersion:     candidate.Catalog.RulesetVersion,
		PackageSHA256:      candidate.PackageSHA256,
		PackageJSON:        candidate.PackageJSON,
		MetadataJSON:       metadataJSON,
		SignedEnvelope:     string(body),
		RuleCount:          len(candidate.Catalog.Rules),
		AppliedAt:          nowStr,
	}
	if s.applier == nil {
		return CheckResult{}, errors.New("rule feed applier is not configured")
	}
	if err := s.applier.ApplyRuleFeed(ctx, ApplyRequest{
		TriggerKind:   store.TriggerKindRuleFeed,
		Catalog:       candidate.Catalog,
		PackageJSON:   candidate.PackageJSON,
		PackageSHA256: candidate.PackageSHA256,
		Metadata:      candidate.Metadata,
		State:         patch,
		History:       history,
	}); err != nil {
		if ctx.Err() == nil {
			s.recordCheckFailure(ctx, now, err)
		}
		return CheckResult{}, err
	}
	return CheckResult{
		Changed:          true,
		Sequence:         verified.Sequence,
		RulesetVersion:   candidate.Catalog.RulesetVersion,
		Channel:          candidate.Channel,
		Source:           store.RuleFeedSourceFeed,
		RuleCount:        len(candidate.Catalog.Rules),
		HistoryID:        historyID,
		CheckedAt:        nowStr,
		SubscriptionHint: candidate.SubscriptionHint,
	}, nil
}

func tokenOrEmpty(ok bool, token string) string {
	if !ok {
		return ""
	}
	return token
}

func ptrString(value string) *string {
	copied := value
	return &copied
}

func (s *Service) loadLocalCatalog(
	ctx context.Context,
) (ruledata.Catalog, string, bool, error) {
	record, err := s.store.GetRuntimeRuleCatalog(ctx)
	if errors.Is(err, store.ErrNotFound) {
		catalog := ruledata.EmptyCatalog()
		packageJSON, err := ruledata.MarshalRulePackage(catalog)
		if err != nil {
			return ruledata.Catalog{}, "", false, err
		}
		return catalog, string(packageJSON), false, nil
	}
	if err != nil {
		return ruledata.Catalog{}, "", false, err
	}
	catalog, err := ruledata.ParseRulePackageJSON([]byte(record.PackageJSON))
	if err != nil {
		return ruledata.Catalog{}, "", false, fmt.Errorf(
			"stored runtime rule catalog is invalid: %w",
			err,
		)
	}
	if !strings.EqualFold(sha256Hex([]byte(record.PackageJSON)), record.SHA256) {
		return ruledata.Catalog{}, "", false, errors.New(
			"stored runtime rule catalog does not match its sha256",
		)
	}
	return catalog, record.PackageJSON, true, nil
}

func (s *Service) recordCheckFailure(ctx context.Context, now time.Time, err error) {
	if ctx.Err() != nil {
		return
	}
	nowStr := now.UTC().Format(time.RFC3339Nano)
	detail := sanitizeErrorDetail(err)
	patch := store.RuleFeedStateUpdate{
		LastCheckAt:     &nowStr,
		LastCheckStatus: ptrString(store.RuleFeedCheckFailed),
		LastError:       &detail,
		LastErrorAt:     &nowStr,
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, stateErr := s.store.UpdateRuleFeedState(writeCtx, patch, nowStr); stateErr != nil {
		s.logger.Error("record rule feed check failure", "error", stateErr)
	}
}

func sanitizeErrorDetail(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToValidUTF8(err.Error(), "\uFFFD")
	message = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, message)
	message = strings.Join(strings.Fields(message), " ")
	message = bearerValuePattern.ReplaceAllString(message, "Bearer [REDACTED]")
	message = textutil.RedactURLSecrets(message)
	return textutil.TruncateUTF8(message, maxStoredError)
}

// SanitizeErrorDetail returns a bounded single-line error message with bearer
// tokens and URL userinfo/query/fragment secrets redacted.
func SanitizeErrorDetail(err error) string {
	return sanitizeErrorDetail(err)
}

// ImportOffline records an offline /api/v1/rule-catalog import through the
// same validated compile/apply/commit chain. It retains history and updates
// the active catalog/source while preserving the accepted feed sequence and
// anti-rollback watermark.
func (s *Service) ImportOffline(
	ctx context.Context,
	packageJSON string,
	packageSHA256 string,
) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.importOfflineLocked(ctx, packageJSON, packageSHA256, nil, "")
}

// ImportOfflineEnvelope verifies a signed feed envelope (for example one
// downloaded from the official rule manager portal) with the configured feed
// public keys and imports its full snapshot through the same offline
// compile/apply pipeline. The envelope sequence may not lower the accepted
// feed sequence watermark.
func (s *Service) ImportOfflineEnvelope(
	ctx context.Context,
	envelopeJSON string,
) (string, error) {
	if strings.TrimSpace(envelopeJSON) == "" {
		return "", fmt.Errorf("%w: signed rule feed envelope is required", ErrInvalidInput)
	}
	verified, err := VerifyEnvelope([]byte(envelopeJSON), s.publicKeys)
	if err != nil {
		return "", err
	}
	packageJSON, err := ruledata.MarshalRulePackage(verified.Catalog)
	if err != nil {
		return "", fmt.Errorf("%w: encode signed rule package: %v", ErrInvalidInput, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.importOfflineLocked(ctx, string(packageJSON), "", &verified, envelopeJSON)
}

func (s *Service) importOfflineLocked(
	ctx context.Context,
	packageJSON string,
	packageSHA256 string,
	signed *VerifiedFeed,
	signedEnvelope string,
) (string, error) {
	if packageJSON == "" {
		return "", fmt.Errorf("%w: rule package JSON is required", ErrInvalidInput)
	}
	actualSHA := sha256Hex([]byte(packageJSON))
	if packageSHA256 != "" && !strings.EqualFold(packageSHA256, actualSHA) {
		return "", fmt.Errorf("%w: rule package sha256 mismatch", ErrInvalidInput)
	}
	catalog, err := ruledata.ParseRulePackageJSON([]byte(packageJSON))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var (
		acceptedSequence       int64
		acceptedRulesetVersion string
	)
	if signed != nil {
		state, err := s.store.GetRuleFeedState(ctx)
		if err != nil {
			return "", err
		}
		if signed.Sequence < state.AcceptedSequence {
			return "", fmt.Errorf(
				"%w: 离线规则包 sequence %d 小于已接受的 %d",
				ErrReplay,
				signed.Sequence,
				state.AcceptedSequence,
			)
		}
		acceptedSequence = state.AcceptedSequence
		if signed.Sequence > acceptedSequence {
			acceptedSequence = signed.Sequence
		}
		acceptedRulesetVersion = signed.RulesetVersion
	}
	existingCatalog, _, hasExisting, err := s.loadLocalCatalog(ctx)
	if err != nil {
		return "", err
	}
	existingMetadata, err := s.store.ListRuleFeedRules(ctx)
	if err != nil {
		return "", err
	}
	existingRules := make(map[string]ruledata.Rule, len(existingCatalog.Rules))
	if hasExisting {
		for _, rule := range existingCatalog.Rules {
			existingRules[rule.ID] = rule
		}
	}
	existingMetaByID := make(map[string]store.RuleFeedRuleMeta, len(existingMetadata))
	for _, meta := range existingMetadata {
		existingMetaByID[meta.RuleID] = meta
	}
	var metadata []store.RuleFeedRuleMeta
	if signed != nil {
		feedMeta := make(map[string]store.RuleFeedRuleMeta, len(signed.Rules))
		for _, rule := range signed.Rules {
			feedMeta[rule.ID] = feedRuleMeta(rule)
		}
		metadata = make([]store.RuleFeedRuleMeta, 0, len(catalog.Rules))
		for _, rule := range catalog.SortedRules() {
			meta, ok := feedMeta[rule.ID]
			if !ok {
				return "", fmt.Errorf(
					"%w: signed feed metadata is missing rule %q",
					ErrInvalidInput,
					rule.ID,
				)
			}
			metadata = append(metadata, meta)
		}
	} else {
		metadata = make([]store.RuleFeedRuleMeta, 0, len(catalog.Rules))
		for _, rule := range catalog.SortedRules() {
			if meta, ok := existingMetaByID[rule.ID]; ok {
				if existingRule, ok := existingRules[rule.ID]; ok &&
					catalogRulesEqual(existingRule, rule) {
					metadata = append(metadata, meta)
					continue
				}
			}
			metadata = append(metadata, store.RuleFeedRuleMeta{
				RuleID: rule.ID,
				Origin: store.RuleFeedOriginOffline,
			})
		}
	}
	nowStr := s.now().UTC().Format(time.RFC3339Nano)
	historyID, err := newHistoryID()
	if err != nil {
		return "", err
	}
	metadataJSON, err := marshalRuleMetadata(metadata)
	if err != nil {
		return "", err
	}
	history := &store.RuleFeedHistoryWrite{
		ID:             historyID,
		Source:         store.RuleFeedSourceOffline,
		Channel:        store.RuleFeedChannelOffline,
		RulesetVersion: catalog.RulesetVersion,
		PackageSHA256:  actualSHA,
		PackageJSON:    packageJSON,
		MetadataJSON:   metadataJSON,
		RuleCount:      len(catalog.Rules),
		AppliedAt:      nowStr,
	}
	activeSequence := int64(0)
	if signed != nil {
		activeSequence = signed.Sequence
		history.FeedSequence = signed.Sequence
		history.PublishedAt = signed.PublishedAt
		history.FeedRulesetVersion = signed.RulesetVersion
		history.SignedEnvelope = signedEnvelope
	}
	source := store.RuleFeedSourceOffline
	channel := store.RuleFeedChannelOffline
	patch := store.RuleFeedStateUpdate{
		ActiveSequence:        &activeSequence,
		CurrentRulesetVersion: &catalog.RulesetVersion,
		CurrentSource:         &source,
		CurrentChannel:        &channel,
		CurrentPackageSHA256:  &actualSHA,
		ActiveHistoryID:       &historyID,
		LastAppliedAt:         &nowStr,
	}
	if signed != nil {
		patch.AcceptedSequence = &acceptedSequence
		patch.AcceptedRulesetVersion = &acceptedRulesetVersion
	}
	if s.applier == nil {
		return "", errors.New("rule feed applier is not configured")
	}
	if err := s.applier.ApplyRuleFeed(ctx, ApplyRequest{
		TriggerKind:   store.TriggerKindRuleCatalog,
		Catalog:       catalog,
		PackageJSON:   packageJSON,
		PackageSHA256: actualSHA,
		Metadata:      metadata,
		State:         patch,
		History:       history,
	}); err != nil {
		return "", err
	}
	return historyID, nil
}

// Rollback selects a retained snapshot, re-validates its package, metadata,
// and (for feed snapshots) Ed25519 signature, then applies it through the
// normal compile/deploy/commit pipeline. The accepted feed sequence watermark
// is never lowered.
func (s *Service) Rollback(
	ctx context.Context,
	input RollbackInput,
) (RollbackResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.store.GetRuleFeedState(ctx)
	if err != nil {
		return RollbackResult{}, err
	}
	var entry store.RuleFeedHistoryEntry
	switch {
	case strings.TrimSpace(input.HistoryID) != "":
		historyID := strings.TrimSpace(input.HistoryID)
		entry, err = s.store.GetRuleFeedHistory(ctx, historyID)
		if errors.Is(err, store.ErrNotFound) {
			return RollbackResult{}, fmt.Errorf("%w: %q", ErrHistoryNotFound, historyID)
		}
		if err != nil {
			return RollbackResult{}, err
		}
	case input.Sequence != nil:
		entries, err := s.store.ListRuleFeedHistoryEntries(ctx, 50)
		if err != nil {
			return RollbackResult{}, err
		}
		foundActive := false
		for _, candidate := range entries {
			if candidate.Sequence != *input.Sequence {
				continue
			}
			if candidate.ID == state.ActiveHistoryID {
				foundActive = true
				continue
			}
			entry = candidate
			break
		}
		if entry.ID == "" {
			if foundActive {
				return RollbackResult{}, fmt.Errorf(
					"%w: sequence %d",
					ErrAlreadyActive,
					*input.Sequence,
				)
			}
			return RollbackResult{}, fmt.Errorf(
				"%w: sequence %d",
				ErrHistoryNotFound,
				*input.Sequence,
			)
		}
	default:
		return RollbackResult{}, fmt.Errorf(
			"%w: 需要提供 history_id 或 sequence",
			ErrInvalidInput,
		)
	}
	if entry.ID == state.ActiveHistoryID {
		return RollbackResult{}, fmt.Errorf("%w: %q", ErrAlreadyActive, entry.ID)
	}

	catalog, metadata, err := s.validateHistoryEntry(entry)
	if err != nil {
		return RollbackResult{}, err
	}
	nowStr := s.now().UTC().Format(time.RFC3339Nano)
	source := entry.Source
	channel := entry.Channel
	activeSequence := entry.Sequence
	patch := store.RuleFeedStateUpdate{
		ActiveSequence:        &activeSequence,
		CurrentRulesetVersion: &entry.RulesetVersion,
		CurrentSource:         &source,
		CurrentChannel:        &channel,
		CurrentPackageSHA256:  &entry.PackageSHA256,
		ActiveHistoryID:       &entry.ID,
		LastAppliedAt:         &nowStr,
	}
	if s.applier == nil {
		return RollbackResult{}, errors.New("rule feed applier is not configured")
	}
	if err := s.applier.ApplyRuleFeed(ctx, ApplyRequest{
		TriggerKind:   store.TriggerKindRuleFeedRollback,
		Catalog:       catalog,
		PackageJSON:   entry.PackageJSON,
		PackageSHA256: entry.PackageSHA256,
		Metadata:      metadata,
		State:         patch,
	}); err != nil {
		return RollbackResult{}, err
	}
	status, err := s.statusLocked(ctx)
	if err != nil {
		return RollbackResult{}, err
	}
	return RollbackResult{
		Restored: HistorySummary{
			ID:             entry.ID,
			Sequence:       entry.Sequence,
			RulesetVersion: entry.RulesetVersion,
			Channel:        entry.Channel,
			Source:         entry.Source,
			RuleCount:      entry.RuleCount,
			PackageSHA256:  entry.PackageSHA256,
			AppliedAt:      entry.AppliedAt,
			Active:         true,
		},
		Status: status,
	}, nil
}

func (s *Service) validateHistoryEntry(
	entry store.RuleFeedHistoryEntry,
) (ruledata.Catalog, []store.RuleFeedRuleMeta, error) {
	if !strings.EqualFold(sha256Hex([]byte(entry.PackageJSON)), entry.PackageSHA256) {
		return ruledata.Catalog{}, nil, fmt.Errorf(
			"%w: package sha256 does not match",
			ErrHistoryInvalid,
		)
	}
	catalog, err := ruledata.ParseRulePackageJSON([]byte(entry.PackageJSON))
	if err != nil {
		return ruledata.Catalog{}, nil, fmt.Errorf("%w: %v", ErrHistoryInvalid, err)
	}
	if catalog.RulesetVersion != entry.RulesetVersion {
		return ruledata.Catalog{}, nil, fmt.Errorf(
			"%w: stored ruleset version does not match package",
			ErrHistoryInvalid,
		)
	}
	var metadata []store.RuleFeedRuleMeta
	if err := jsonstrict.DecodeLabeled(
		[]byte(entry.MetadataJSON),
		&metadata,
		"rule feed history metadata",
	); err != nil {
		return ruledata.Catalog{}, nil, fmt.Errorf("%w: %v", ErrHistoryInvalid, err)
	}
	if metadata == nil {
		return ruledata.Catalog{}, nil, fmt.Errorf(
			"%w: rule feed history metadata must be a JSON array",
			ErrHistoryInvalid,
		)
	}
	if err := validateHistoryMetadata(metadata, catalog); err != nil {
		return ruledata.Catalog{}, nil, err
	}
	if entry.Source == store.RuleFeedSourceFeed {
		if entry.SignedEnvelope == "" {
			return ruledata.Catalog{}, nil, fmt.Errorf(
				"%w: feed history is missing its signed envelope",
				ErrHistoryInvalid,
			)
		}
		verified, err := VerifyEnvelope([]byte(entry.SignedEnvelope), s.publicKeys)
		if err != nil {
			if errors.Is(err, ErrPublicKeyUnavailable) {
				return ruledata.Catalog{}, nil, err
			}
			return ruledata.Catalog{}, nil, fmt.Errorf(
				"%w: stored feed signature verification failed: %v",
				ErrHistoryInvalid,
				err,
			)
		}
		if verified.Sequence != entry.Sequence ||
			verified.RulesetVersion != entry.FeedRulesetVersion {
			return ruledata.Catalog{}, nil, fmt.Errorf(
				"%w: stored feed envelope does not match history metadata",
				ErrHistoryInvalid,
			)
		}
		metaByID := make(map[string]store.RuleFeedRuleMeta, len(metadata))
		for _, meta := range metadata {
			metaByID[meta.RuleID] = meta
		}
		switch entry.Channel {
		case store.RuleFeedChannelSubscription:
			if len(verified.Rules) != len(catalog.Rules) {
				return ruledata.Catalog{}, nil, fmt.Errorf(
					"%w: subscription snapshot rule count mismatch",
					ErrHistoryInvalid,
				)
			}
			signedCatalog, err := catalogFromFeedRules(verified.Rules)
			if err != nil {
				return ruledata.Catalog{}, nil, fmt.Errorf("%w: %v", ErrHistoryInvalid, err)
			}
			for index := range signedCatalog.Rules {
				if !catalogRulesEqual(signedCatalog.Rules[index], catalog.Rules[index]) {
					return ruledata.Catalog{}, nil, fmt.Errorf(
						"%w: subscription snapshot rules do not match signed feed",
						ErrHistoryInvalid,
					)
				}
			}
		case store.RuleFeedChannelFree:
			for _, rule := range verified.Rules {
				meta, ok := metaByID[rule.ID]
				if !ok || meta.Version < rule.Version {
					return ruledata.Catalog{}, nil, fmt.Errorf(
						"%w: free snapshot rule %q is missing from retained catalog",
						ErrHistoryInvalid,
						rule.ID,
					)
				}
			}
		default:
			return ruledata.Catalog{}, nil, fmt.Errorf(
				"%w: invalid feed history channel",
				ErrHistoryInvalid,
			)
		}
	} else if entry.Source == store.RuleFeedSourceOffline {
		if entry.SignedEnvelope != "" {
			verified, err := VerifyEnvelope([]byte(entry.SignedEnvelope), s.publicKeys)
			if err != nil {
				if errors.Is(err, ErrPublicKeyUnavailable) {
					return ruledata.Catalog{}, nil, err
				}
				return ruledata.Catalog{}, nil, fmt.Errorf(
					"%w: stored offline feed signature verification failed: %v",
					ErrHistoryInvalid,
					err,
				)
			}
			if verified.Sequence != entry.Sequence ||
				verified.RulesetVersion != entry.FeedRulesetVersion {
				return ruledata.Catalog{}, nil, fmt.Errorf(
					"%w: stored offline feed envelope does not match history metadata",
					ErrHistoryInvalid,
				)
			}
			if len(verified.Catalog.Rules) != len(catalog.Rules) {
				return ruledata.Catalog{}, nil, fmt.Errorf(
					"%w: stored offline feed rules do not match package",
					ErrHistoryInvalid,
				)
			}
			for index := range verified.Catalog.Rules {
				if !catalogRulesEqual(verified.Catalog.Rules[index], catalog.Rules[index]) {
					return ruledata.Catalog{}, nil, fmt.Errorf(
						"%w: stored offline feed rules do not match package",
						ErrHistoryInvalid,
					)
				}
			}
		}
	} else {
		return ruledata.Catalog{}, nil, fmt.Errorf(
			"%w: invalid history source",
			ErrHistoryInvalid,
		)
	}
	return catalog, metadata, nil
}

func validateHistoryMetadata(
	metadata []store.RuleFeedRuleMeta,
	catalog ruledata.Catalog,
) error {
	if len(metadata) != len(catalog.Rules) {
		return fmt.Errorf(
			"%w: metadata count %d does not match %d rules",
			ErrHistoryInvalid,
			len(metadata),
			len(catalog.Rules),
		)
	}
	byID := make(map[string]store.RuleFeedRuleMeta, len(metadata))
	for _, meta := range metadata {
		if meta.RuleID == "" || meta.Version < 0 {
			return fmt.Errorf("%w: invalid rule metadata", ErrHistoryInvalid)
		}
		switch meta.Origin {
		case store.RuleFeedOriginFeed, store.RuleFeedOriginOffline:
		default:
			return fmt.Errorf("%w: invalid rule metadata origin", ErrHistoryInvalid)
		}
		for _, value := range []string{meta.PublishedAt, meta.FreeAt} {
			if value == "" {
				continue
			}
			if _, err := time.Parse(time.RFC3339Nano, value); err != nil {
				return fmt.Errorf("%w: invalid rule metadata timestamp", ErrHistoryInvalid)
			}
		}
		if _, exists := byID[meta.RuleID]; exists {
			return fmt.Errorf("%w: duplicate rule metadata", ErrHistoryInvalid)
		}
		byID[meta.RuleID] = meta
	}
	for _, rule := range catalog.Rules {
		if _, ok := byID[rule.ID]; !ok {
			return fmt.Errorf(
				"%w: metadata for rule %q is missing",
				ErrHistoryInvalid,
				rule.ID,
			)
		}
	}
	return nil
}

// Run executes the startup auto-check (when the runtime catalog is empty and
// a feed URL is configured) and, unless disabled, periodic checks with
// jitter. It returns promptly when ctx is canceled.
func (s *Service) Run(ctx context.Context) {
	if s.shouldAutoInitialCheck(ctx) {
		s.runBackgroundCheck(ctx, "startup")
	}
	if !s.scheduleEnabled || s.interval <= 0 {
		return
	}
	for {
		delay := s.jitter(s.interval)
		if delay <= 0 {
			delay = s.interval
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if !s.hasConfiguredURL(ctx) {
				continue
			}
			s.runBackgroundCheck(ctx, "schedule")
		}
	}
}

func (s *Service) runBackgroundCheck(ctx context.Context, trigger string) {
	result, err := s.Check(ctx)
	if ctx.Err() != nil {
		return
	}
	s.recordBackgroundAudit(ctx, trigger, result, err)
	if err != nil {
		s.logger.Warn(
			"rule feed check failed",
			"trigger", trigger,
			"error", sanitizeErrorDetail(err),
		)
		return
	}
	s.logger.Info(
		"rule feed check completed",
		"trigger", trigger,
		"changed", result.Changed,
		"sequence", result.Sequence,
		"channel", result.Channel,
		"rule_count", result.RuleCount,
		"ruleset_version", result.RulesetVersion,
	)
}

func (s *Service) shouldAutoInitialCheck(ctx context.Context) bool {
	if ctx.Err() != nil || !s.hasConfiguredURL(ctx) {
		return false
	}
	record, err := s.store.GetRuntimeRuleCatalog(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return true
	}
	if err != nil {
		s.logger.Warn("startup rule feed check skipped: read runtime catalog failed", "error", err)
		return false
	}
	catalog, err := ruledata.ParseRulePackageJSON([]byte(record.PackageJSON))
	if err != nil {
		s.logger.Warn("startup rule feed check skipped: stored catalog is invalid", "error", err)
		return false
	}
	return len(catalog.Rules) == 0
}

func (s *Service) hasConfiguredURL(ctx context.Context) bool {
	config, err := s.store.GetRuleFeedConfig(ctx)
	if err != nil {
		return false
	}
	return s.effectiveURL(config) != ""
}

func (s *Service) recordBackgroundAudit(
	ctx context.Context,
	trigger string,
	result CheckResult,
	checkErr error,
) {
	if s.store == nil {
		return
	}
	entry := store.AuditEntry{
		TS:           s.now().UTC().Format(auditTimeLayout),
		Actor:        "system",
		Action:       "rule_feed.check",
		ResourceType: "rule_feed",
		ResourceID:   trigger,
		Result:       store.AuditResultSuccess,
		Detail:       json.RawMessage(`{}`),
	}
	detail := map[string]any{
		"trigger":         trigger,
		"changed":         result.Changed,
		"sequence":        result.Sequence,
		"channel":         result.Channel,
		"rule_count":      result.RuleCount,
		"ruleset_version": result.RulesetVersion,
	}
	if checkErr != nil {
		entry.Result = store.AuditResultFailure
		entry.ErrorCode = ErrorCode(checkErr)
		detail["changed"] = false
		detail["error"] = sanitizeErrorDetail(checkErr)
	}
	if raw, err := json.Marshal(detail); err == nil {
		entry.Detail = raw
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, err := s.store.RecordAudit(writeCtx, entry); err != nil {
		s.logger.Error("record rule feed audit", "error", err, "trigger", trigger)
	}
}

// ErrorCode maps rule feed errors to stable audit error codes.
func ErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrUnconfigured):
		return "rule_feed_unconfigured"
	case errors.Is(err, ErrPublicKeyUnavailable):
		return "rule_feed_public_key_unavailable"
	case errors.Is(err, ErrUpstream):
		return "rule_feed_upstream"
	case errors.Is(err, ErrReplay):
		return "rule_feed_replay"
	case errors.Is(err, ErrDowngrade):
		return "rule_feed_downgrade"
	case errors.Is(err, ErrInvalidFeed):
		return "rule_feed_invalid"
	case errors.Is(err, ErrTokenKeyUnavailable):
		return "rule_feed_token_key_unavailable"
	case errors.Is(err, ErrHistoryNotFound):
		return "rule_feed_history_not_found"
	case errors.Is(err, ErrAlreadyActive):
		return "rule_feed_history_active"
	case errors.Is(err, ErrHistoryInvalid):
		return "rule_feed_history_invalid"
	case errors.Is(err, ErrInvalidInput):
		return "validation_failed"
	default:
		return "rule_feed_apply_failed"
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newHistoryID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate rule feed history id: %w", err)
	}
	return historyIDPrefix + hex.EncodeToString(raw[:]), nil
}
