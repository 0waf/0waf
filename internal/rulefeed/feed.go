package rulefeed

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/0waf/0waf/pkg/jsonstrict"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	// FeedSchemaVersion is the only supported signed feed payload schema.
	FeedSchemaVersion = 1
	// FeedAlgorithmEd25519 is the only accepted feed signature algorithm.
	FeedAlgorithmEd25519 = "ed25519"
	// MaxFeedRules bounds one signed feed snapshot.
	MaxFeedRules = ruledata.MaxRules
	// MaxFeedEnvelopeBytes bounds the complete feed HTTP response body.
	MaxFeedEnvelopeBytes = ruledata.MaxCatalogBytes + (1 << 20)

	maxKeyIDBytes = 128
)

var (
	// ErrUnconfigured reports that no feed URL is configured.
	ErrUnconfigured = errors.New("rule feed is not configured")
	// ErrPublicKeyUnavailable reports that no trusted Ed25519 feed key exists.
	ErrPublicKeyUnavailable = errors.New("rule feed public key is not configured")
	// ErrUpstream reports a feed HTTP/transport failure.
	ErrUpstream = errors.New("rule feed request failed")
	// ErrInvalidFeed reports an envelope, signature, schema, or rule validation
	// failure.
	ErrInvalidFeed = errors.New("invalid rule feed")
	// ErrReplay reports a feed sequence older than the accepted sequence.
	ErrReplay = errors.New("rule feed sequence would roll back accepted state")
	// ErrDowngrade reports a snapshot that would downgrade installed rules.
	ErrDowngrade = errors.New("rule feed would downgrade installed rules")
	// ErrTokenKeyUnavailable reports that the certificate master key cannot
	// encrypt or decrypt the subscription token.
	ErrTokenKeyUnavailable = errors.New("rule feed token encryption key is unavailable")
	// ErrInvalidInput reports an invalid operator/API input.
	ErrInvalidInput = errors.New("invalid rule feed input")
	// ErrHistoryNotFound reports an unknown rollback history entry.
	ErrHistoryNotFound = errors.New("rule feed history entry not found")
	// ErrAlreadyActive reports an attempt to roll back to the active snapshot.
	ErrAlreadyActive = errors.New("rule feed history entry is already active")
	// ErrHistoryInvalid reports a retained history snapshot that fails
	// integrity, schema, or signature verification.
	ErrHistoryInvalid = errors.New("stored rule feed history entry is invalid")
)

// Envelope is the signed feed wrapper returned by waf-rule-manager. Payload
// holds the exact raw JSON bytes covered by the Ed25519 signature.
type Envelope struct {
	KeyID     string          `json:"key_id"`
	Algorithm string          `json:"algorithm"`
	Signature string          `json:"signature"`
	Payload   json.RawMessage `json:"payload"`
}

// FeedRule is one rule entry in a signed feed snapshot, including the
// per-version metadata required for free/subscription merge and rollback.
type FeedRule struct {
	ID             string
	Family         ruledata.Family
	Confidence     ruledata.Confidence
	Matcher        ruledata.Matcher
	Patterns       []string
	Requires       *string
	Keys           []string
	Fields         []ruledata.Field
	DefaultEnabled bool
	Version        int
	PublishedAt    string
	FreeAt         string
	BaselineFree   bool
	Deprecated     bool
}

// VerifiedFeed is a fully verified and validated feed snapshot.
type VerifiedFeed struct {
	SchemaVersion  int
	Sequence       int64
	PublishedAt    string
	RulesetVersion string
	Rules          []FeedRule
	Catalog        ruledata.Catalog
	RawPayload     []byte
	RawEnvelope    []byte
}

type envelopeWire struct {
	KeyID     *string         `json:"key_id"`
	Algorithm *string         `json:"algorithm"`
	Signature *string         `json:"signature"`
	Payload   json.RawMessage `json:"payload"`
}

type payloadWire struct {
	SchemaVersion  *int            `json:"schema_version"`
	Sequence       *int64          `json:"sequence"`
	PublishedAt    *string         `json:"published_at"`
	RulesetVersion *string         `json:"ruleset_version"`
	Rules          *[]feedRuleWire `json:"rules"`
}

type feedRuleWire struct {
	ID             *string         `json:"id"`
	Family         *string         `json:"family"`
	Confidence     *string         `json:"confidence"`
	Matcher        *string         `json:"matcher"`
	Patterns       *[]string       `json:"patterns"`
	Requires       json.RawMessage `json:"requires"`
	Keys           *[]string       `json:"keys"`
	Fields         *[]string       `json:"fields"`
	DefaultEnabled *bool           `json:"default_enabled"`
	Version        *int            `json:"version"`
	PublishedAt    *string         `json:"published_at"`
	FreeAt         *string         `json:"free_at"`
	BaselineFree   *bool           `json:"baseline_free"`
	Deprecated     *bool           `json:"deprecated"`
}

// VerifyEnvelope verifies the Ed25519 signature over the exact raw payload
// bytes before parsing and validating the payload schema, rule fields, and
// ruleset version.
func VerifyEnvelope(
	data []byte,
	publicKeys map[string]ed25519.PublicKey,
) (VerifiedFeed, error) {
	if len(data) == 0 {
		return VerifiedFeed{}, fmt.Errorf("%w: feed envelope is empty", ErrInvalidFeed)
	}
	if len(data) > MaxFeedEnvelopeBytes {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed envelope exceeds %d bytes",
			ErrInvalidFeed,
			MaxFeedEnvelopeBytes,
		)
	}
	if len(publicKeys) == 0 {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: 未配置规则 feed 公钥，无法校验签名（设置 WAF_RULE_FEED_PUBLIC_KEY 或构建默认公钥）",
			ErrPublicKeyUnavailable,
		)
	}

	var envelope envelopeWire
	if err := jsonstrict.DecodeLabeled(data, &envelope, "feed envelope"); err != nil {
		return VerifiedFeed{}, fmt.Errorf("%w: %v", ErrInvalidFeed, err)
	}
	if envelope.Algorithm == nil || *envelope.Algorithm != FeedAlgorithmEd25519 {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed signature algorithm must be %q",
			ErrInvalidFeed,
			FeedAlgorithmEd25519,
		)
	}
	if envelope.KeyID == nil || strings.TrimSpace(*envelope.KeyID) == "" {
		return VerifiedFeed{}, fmt.Errorf("%w: feed key_id is required", ErrInvalidFeed)
	}
	keyID := *envelope.KeyID
	if len(keyID) > maxKeyIDBytes {
		return VerifiedFeed{}, fmt.Errorf("%w: feed key_id is too long", ErrInvalidFeed)
	}
	publicKey, ok := publicKeys[keyID]
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed key_id %q is not trusted",
			ErrInvalidFeed,
			keyID,
		)
	}
	if envelope.Signature == nil || *envelope.Signature == "" {
		return VerifiedFeed{}, fmt.Errorf("%w: feed signature is required", ErrInvalidFeed)
	}
	signature, err := base64.StdEncoding.DecodeString(*envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed signature is not a valid base64 Ed25519 signature",
			ErrInvalidFeed,
		)
	}
	if len(envelope.Payload) == 0 {
		return VerifiedFeed{}, fmt.Errorf("%w: feed payload is required", ErrInvalidFeed)
	}
	if !ed25519.Verify(publicKey, envelope.Payload, signature) {
		return VerifiedFeed{}, fmt.Errorf("%w: feed signature verification failed", ErrInvalidFeed)
	}

	var wire payloadWire
	if err := jsonstrict.DecodeLabeled(envelope.Payload, &wire, "feed payload"); err != nil {
		return VerifiedFeed{}, fmt.Errorf("%w: %v", ErrInvalidFeed, err)
	}
	if wire.SchemaVersion == nil || *wire.SchemaVersion != FeedSchemaVersion {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed payload schema_version must be %d",
			ErrInvalidFeed,
			FeedSchemaVersion,
		)
	}
	if wire.Sequence == nil || *wire.Sequence < 0 {
		return VerifiedFeed{}, fmt.Errorf("%w: feed payload sequence must be non-negative", ErrInvalidFeed)
	}
	if wire.PublishedAt == nil {
		return VerifiedFeed{}, fmt.Errorf("%w: feed payload published_at is required", ErrInvalidFeed)
	}
	if err := validateFeedTimestamp("published_at", *wire.PublishedAt); err != nil {
		return VerifiedFeed{}, fmt.Errorf("%w: %v", ErrInvalidFeed, err)
	}
	if wire.RulesetVersion == nil || strings.TrimSpace(*wire.RulesetVersion) == "" {
		return VerifiedFeed{}, fmt.Errorf("%w: feed payload ruleset_version is required", ErrInvalidFeed)
	}
	if wire.Rules == nil {
		return VerifiedFeed{}, fmt.Errorf("%w: feed payload rules is required", ErrInvalidFeed)
	}
	if len(*wire.Rules) > MaxFeedRules {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed payload has %d rules, more than the %d-rule limit",
			ErrInvalidFeed,
			len(*wire.Rules),
			MaxFeedRules,
		)
	}

	feedRules := make([]FeedRule, 0, len(*wire.Rules))
	for index, item := range *wire.Rules {
		rule, err := decodeFeedRule(item)
		if err != nil {
			return VerifiedFeed{}, fmt.Errorf("%w: feed rules[%d]: %v", ErrInvalidFeed, index, err)
		}
		feedRules = append(feedRules, rule)
	}
	catalog, err := catalogFromFeedRules(feedRules)
	if err != nil {
		return VerifiedFeed{}, fmt.Errorf("%w: %v", ErrInvalidFeed, err)
	}
	if catalog.RulesetVersion != *wire.RulesetVersion {
		return VerifiedFeed{}, fmt.Errorf(
			"%w: feed payload ruleset_version %q does not match rules %q",
			ErrInvalidFeed,
			*wire.RulesetVersion,
			catalog.RulesetVersion,
		)
	}

	return VerifiedFeed{
		SchemaVersion:  *wire.SchemaVersion,
		Sequence:       *wire.Sequence,
		PublishedAt:    *wire.PublishedAt,
		RulesetVersion: *wire.RulesetVersion,
		Rules:          feedRules,
		Catalog:        catalog,
		RawPayload:     append([]byte(nil), envelope.Payload...),
		RawEnvelope:    append([]byte(nil), data...),
	}, nil
}

func decodeFeedRule(wire feedRuleWire) (FeedRule, error) {
	if wire.ID == nil || *wire.ID == "" {
		return FeedRule{}, errors.New("id is required")
	}
	if wire.Family == nil || wire.Confidence == nil || wire.Matcher == nil {
		return FeedRule{}, fmt.Errorf("rule %q is missing family, confidence, or matcher", *wire.ID)
	}
	if wire.Patterns == nil {
		return FeedRule{}, fmt.Errorf("rule %q patterns is required", *wire.ID)
	}
	if len(wire.Requires) == 0 {
		return FeedRule{}, fmt.Errorf("rule %q requires is required (may be null)", *wire.ID)
	}
	var requires *string
	if string(wire.Requires) != "null" {
		var value string
		if err := json.Unmarshal(wire.Requires, &value); err != nil {
			return FeedRule{}, fmt.Errorf("rule %q requires must be a string or null", *wire.ID)
		}
		requires = &value
	}
	if wire.Keys == nil {
		return FeedRule{}, fmt.Errorf("rule %q keys is required", *wire.ID)
	}
	if wire.Fields == nil {
		return FeedRule{}, fmt.Errorf("rule %q fields is required", *wire.ID)
	}
	if wire.DefaultEnabled == nil {
		return FeedRule{}, fmt.Errorf("rule %q default_enabled is required", *wire.ID)
	}
	if wire.Version == nil || *wire.Version < 1 {
		return FeedRule{}, fmt.Errorf("rule %q version must be a positive integer", *wire.ID)
	}
	if wire.PublishedAt == nil {
		return FeedRule{}, fmt.Errorf("rule %q published_at is required", *wire.ID)
	}
	if err := validateFeedTimestamp("published_at", *wire.PublishedAt); err != nil {
		return FeedRule{}, fmt.Errorf("rule %q %v", *wire.ID, err)
	}
	if wire.FreeAt == nil {
		return FeedRule{}, fmt.Errorf("rule %q free_at is required", *wire.ID)
	}
	if err := validateFeedTimestamp("free_at", *wire.FreeAt); err != nil {
		return FeedRule{}, fmt.Errorf("rule %q %v", *wire.ID, err)
	}
	if wire.BaselineFree == nil {
		return FeedRule{}, fmt.Errorf("rule %q baseline_free is required", *wire.ID)
	}
	if wire.Deprecated == nil {
		return FeedRule{}, fmt.Errorf("rule %q deprecated is required", *wire.ID)
	}

	fields := make([]ruledata.Field, len(*wire.Fields))
	for index, field := range *wire.Fields {
		fields[index] = ruledata.Field(field)
	}
	return FeedRule{
		ID:             *wire.ID,
		Family:         ruledata.Family(*wire.Family),
		Confidence:     ruledata.Confidence(*wire.Confidence),
		Matcher:        ruledata.Matcher(*wire.Matcher),
		Patterns:       append([]string{}, (*wire.Patterns)...),
		Requires:       requires,
		Keys:           append([]string{}, (*wire.Keys)...),
		Fields:         fields,
		DefaultEnabled: *wire.DefaultEnabled,
		Version:        *wire.Version,
		PublishedAt:    *wire.PublishedAt,
		FreeAt:         *wire.FreeAt,
		BaselineFree:   *wire.BaselineFree,
		Deprecated:     *wire.Deprecated,
	}, nil
}

func validateFeedTimestamp(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil || parsed.IsZero() {
		return fmt.Errorf("%s must be an RFC3339 timestamp", field)
	}
	return nil
}

func catalogFromFeedRules(feedRules []FeedRule) (ruledata.Catalog, error) {
	rules := make([]ruledata.Rule, 0, len(feedRules))
	for _, rule := range feedRules {
		rules = append(rules, catalogRuleFromFeed(rule))
	}
	slices.SortFunc(rules, func(a, b ruledata.Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	return ruledata.BuildCustomCatalog(rules)
}

func catalogRuleFromFeed(rule FeedRule) ruledata.Rule {
	var requires *string
	if rule.Requires != nil {
		value := *rule.Requires
		requires = &value
	}
	return ruledata.Rule{
		ID:             rule.ID,
		Family:         rule.Family,
		Confidence:     rule.Confidence,
		Matcher:        rule.Matcher,
		Patterns:       append([]string{}, rule.Patterns...),
		Requires:       requires,
		Keys:           append([]string{}, rule.Keys...),
		Fields:         append([]ruledata.Field{}, rule.Fields...),
		DefaultEnabled: rule.DefaultEnabled,
	}
}
