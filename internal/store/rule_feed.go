package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// RuleFeedHistoryLimit is the number of applied rule snapshots retained for
	// manual rollback.
	RuleFeedHistoryLimit = 5

	RuleFeedSourceNone    = "none"
	RuleFeedSourceFeed    = "feed"
	RuleFeedSourceOffline = "offline"

	RuleFeedChannelFree         = "free"
	RuleFeedChannelSubscription = "subscription"
	RuleFeedChannelOffline      = "offline"

	RuleFeedCheckOK     = "ok"
	RuleFeedCheckFailed = "failed"

	RuleFeedOriginFeed    = "feed"
	RuleFeedOriginOffline = "offline"

	maxRuleFeedURLLength = 4096
	maxRuleFeedMaskLen   = 128
	maxRuleFeedErrorLen  = 1024
)

// RuleFeedConfig is the singleton persisted online rule-feed configuration.
// URLOverride is the control-plane override; an empty value means the manager
// falls back to the configured environment default. Token fields are only
// written by the control plane; the ciphertext and nonce are never returned by
// the HTTP API.
type RuleFeedConfig struct {
	URLOverride         string
	TokenCiphertext     []byte
	TokenNonce          []byte
	TokenMasked         string
	TokenKeyFingerprint string
	TokenKeyVersion     string
	UpdatedAt           string
}

// RuleFeedTokenPatch replaces or clears the encrypted subscription token.
type RuleFeedTokenPatch struct {
	Clear          bool
	Ciphertext     []byte
	Nonce          []byte
	Masked         string
	KeyFingerprint string
	KeyVersion     string
}

// RuleFeedConfigPatch updates the URL override and/or token atomically.
type RuleFeedConfigPatch struct {
	URLOverride *string
	Token       *RuleFeedTokenPatch
	UpdatedAt   string
}

// RuleFeedState is the singleton rule-feed status and anti-rollback state.
// AcceptedSequence is the highest feed sequence ever accepted and never
// decreases on offline import or manual rollback. ActiveSequence identifies
// the feed snapshot currently applied (0 for offline or no feed snapshot).
type RuleFeedState struct {
	AcceptedSequence       int64
	ActiveSequence         int64
	AcceptedRulesetVersion string
	CurrentRulesetVersion  string
	CurrentSource          string
	CurrentChannel         string
	CurrentPackageSHA256   string
	ActiveHistoryID        string
	LastCheckAt            string
	LastCheckStatus        string
	LastError              string
	LastErrorAt            string
	LastAppliedAt          string
	SubscriptionHint       string
	UpdatedAt              string
}

// RuleFeedStateUpdate is a partial state update applied inside a transaction.
// Nil fields are left unchanged.
type RuleFeedStateUpdate struct {
	AcceptedSequence       *int64
	ActiveSequence         *int64
	AcceptedRulesetVersion *string
	CurrentRulesetVersion  *string
	CurrentSource          *string
	CurrentChannel         *string
	CurrentPackageSHA256   *string
	ActiveHistoryID        *string
	LastCheckAt            *string
	LastCheckStatus        *string
	LastError              *string
	LastErrorAt            *string
	LastAppliedAt          *string
	SubscriptionHint       *string
}

// RuleFeedRuleMeta is the per-rule feed metadata persisted for merge and
// anti-downgrade decisions.
type RuleFeedRuleMeta struct {
	RuleID       string `json:"id"`
	Version      int    `json:"version"`
	PublishedAt  string `json:"published_at,omitempty"`
	FreeAt       string `json:"free_at,omitempty"`
	BaselineFree bool   `json:"baseline_free"`
	Deprecated   bool   `json:"deprecated"`
	Origin       string `json:"origin"`
}

// RuleFeedHistoryWrite appends one immutable applied snapshot to the retained
// history. MetadataJSON is the canonical JSON array of RuleFeedRuleMeta.
type RuleFeedHistoryWrite struct {
	ID                 string
	Source             string
	Channel            string
	FeedSequence       int64
	PublishedAt        string
	FeedRulesetVersion string
	RulesetVersion     string
	PackageSHA256      string
	PackageJSON        string
	MetadataJSON       string
	SignedEnvelope     string
	RuleCount          int
	AppliedAt          string
}

// RuleFeedHistorySummary is the bounded history projection returned by GET
// status.
type RuleFeedHistorySummary struct {
	ID             string
	Source         string
	Channel        string
	Sequence       int64
	RulesetVersion string
	PackageSHA256  string
	RuleCount      int
	AppliedAt      string
}

// RuleFeedHistoryEntry is one retained applied snapshot including the full
// rule package, metadata, and signed feed envelope needed for manual rollback.
type RuleFeedHistoryEntry struct {
	Seq                int64
	ID                 string
	Source             string
	Channel            string
	Sequence           int64
	PublishedAt        string
	FeedRulesetVersion string
	RulesetVersion     string
	PackageSHA256      string
	PackageJSON        string
	MetadataJSON       string
	SignedEnvelope     string
	RuleCount          int
	AppliedAt          string
}

// RuleFeedApply atomically commits one applied rule snapshot, its per-rule
// metadata, the updated feed state, optional history entry, and the runtime
// apply record.
type RuleFeedApply struct {
	PackageJSON   string
	PackageSHA256 string
	UpdatedAt     string
	Metadata      []RuleFeedRuleMeta
	State         RuleFeedStateUpdate
	History       *RuleFeedHistoryWrite
}

const ruleFeedConfigColumns = `
	url_override, token_ciphertext, token_nonce, token_masked,
	token_key_fingerprint, token_key_version, updated_at
`

const ruleFeedStateColumns = `
	accepted_sequence, active_sequence,
	accepted_ruleset_version, current_ruleset_version,
	current_source, current_channel, current_package_sha256,
	active_history_id, last_check_at, last_check_status,
	last_error, last_error_at, last_applied_at,
	subscription_hint, updated_at
`

const ruleFeedHistoryColumns = `
	seq, id, source, channel, feed_sequence, published_at,
	feed_ruleset_version, ruleset_version, package_sha256,
	package_json, metadata_json, signed_envelope, rule_count, applied_at
`

func defaultRuleFeedConfig() RuleFeedConfig {
	return RuleFeedConfig{}
}

func defaultRuleFeedState() RuleFeedState {
	return RuleFeedState{CurrentSource: RuleFeedSourceNone}
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func scanRuleFeedConfig(row *sql.Row) (RuleFeedConfig, error) {
	var config RuleFeedConfig
	if err := row.Scan(
		&config.URLOverride,
		&config.TokenCiphertext,
		&config.TokenNonce,
		&config.TokenMasked,
		&config.TokenKeyFingerprint,
		&config.TokenKeyVersion,
		&config.UpdatedAt,
	); err != nil {
		return RuleFeedConfig{}, err
	}
	return config, nil
}

func getRuleFeedConfig(ctx context.Context, q queryRower) (RuleFeedConfig, error) {
	config, err := scanRuleFeedConfig(q.QueryRowContext(ctx, `
		SELECT `+ruleFeedConfigColumns+`
		FROM rule_feed_config
		WHERE id = 1
	`))
	if errors.Is(err, sql.ErrNoRows) {
		return defaultRuleFeedConfig(), nil
	}
	if err != nil {
		return RuleFeedConfig{}, fmt.Errorf("get rule feed config: %w", err)
	}
	return config, nil
}

// GetRuleFeedConfig returns the persisted rule-feed configuration or a zero
// value when no configuration has been saved.
func (s *Store) GetRuleFeedConfig(ctx context.Context) (RuleFeedConfig, error) {
	return getRuleFeedConfig(ctx, s.db)
}

// UpdateRuleFeedConfig atomically patches the URL override and/or encrypted
// token. Validation is performed before any row is modified.
func (s *Store) UpdateRuleFeedConfig(
	ctx context.Context,
	patch RuleFeedConfigPatch,
) (RuleFeedConfig, error) {
	updatedAt, err := normalizeStoredTime(patch.UpdatedAt)
	if err != nil {
		return RuleFeedConfig{}, err
	}
	if patch.URLOverride != nil {
		if err := validateRuleFeedURLOverride(*patch.URLOverride); err != nil {
			return RuleFeedConfig{}, err
		}
	}
	if patch.Token != nil {
		if err := validateRuleFeedTokenPatch(*patch.Token); err != nil {
			return RuleFeedConfig{}, err
		}
	}

	var result RuleFeedConfig
	err = s.withTx(ctx, "rule feed config update", nil, func(tx *sql.Tx) error {
		current, err := getRuleFeedConfig(ctx, tx)
		if err != nil {
			return err
		}
		if patch.URLOverride != nil {
			current.URLOverride = *patch.URLOverride
		}
		if patch.Token != nil {
			if patch.Token.Clear {
				current.TokenCiphertext = nil
				current.TokenNonce = nil
				current.TokenMasked = ""
				current.TokenKeyFingerprint = ""
				current.TokenKeyVersion = ""
			} else {
				current.TokenCiphertext = append([]byte(nil), patch.Token.Ciphertext...)
				current.TokenNonce = append([]byte(nil), patch.Token.Nonce...)
				current.TokenMasked = patch.Token.Masked
				current.TokenKeyFingerprint = patch.Token.KeyFingerprint
				current.TokenKeyVersion = patch.Token.KeyVersion
			}
		}
		current.UpdatedAt = updatedAt
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO rule_feed_config (
				id, url_override, token_ciphertext, token_nonce, token_masked,
				token_key_fingerprint, token_key_version, updated_at
			)
			VALUES (1, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				url_override = excluded.url_override,
				token_ciphertext = excluded.token_ciphertext,
				token_nonce = excluded.token_nonce,
				token_masked = excluded.token_masked,
				token_key_fingerprint = excluded.token_key_fingerprint,
				token_key_version = excluded.token_key_version,
				updated_at = excluded.updated_at
		`,
			current.URLOverride,
			nullableBytes(current.TokenCiphertext),
			nullableBytes(current.TokenNonce),
			current.TokenMasked,
			current.TokenKeyFingerprint,
			current.TokenKeyVersion,
			current.UpdatedAt,
		); err != nil {
			return fmt.Errorf("save rule feed config: %w", err)
		}
		result = current
		return nil
	})
	if err != nil {
		return RuleFeedConfig{}, err
	}
	return result, nil
}

func nullableBytes(value []byte) any {
	if len(value) == 0 {
		return nil
	}
	return value
}

func scanRuleFeedState(row *sql.Row) (RuleFeedState, error) {
	var state RuleFeedState
	if err := row.Scan(
		&state.AcceptedSequence,
		&state.ActiveSequence,
		&state.AcceptedRulesetVersion,
		&state.CurrentRulesetVersion,
		&state.CurrentSource,
		&state.CurrentChannel,
		&state.CurrentPackageSHA256,
		&state.ActiveHistoryID,
		&state.LastCheckAt,
		&state.LastCheckStatus,
		&state.LastError,
		&state.LastErrorAt,
		&state.LastAppliedAt,
		&state.SubscriptionHint,
		&state.UpdatedAt,
	); err != nil {
		return RuleFeedState{}, err
	}
	return state, nil
}

func getRuleFeedState(ctx context.Context, q queryRower) (RuleFeedState, error) {
	state, err := scanRuleFeedState(q.QueryRowContext(ctx, `
		SELECT `+ruleFeedStateColumns+`
		FROM rule_feed_state
		WHERE id = 1
	`))
	if errors.Is(err, sql.ErrNoRows) {
		return defaultRuleFeedState(), nil
	}
	if err != nil {
		return RuleFeedState{}, fmt.Errorf("get rule feed state: %w", err)
	}
	if state.CurrentSource == "" {
		state.CurrentSource = RuleFeedSourceNone
	}
	return state, nil
}

// GetRuleFeedState returns the singleton rule-feed state, defaulting to an
// unconfigured state when no row exists.
func (s *Store) GetRuleFeedState(ctx context.Context) (RuleFeedState, error) {
	return getRuleFeedState(ctx, s.db)
}

func applyRuleFeedStateUpdate(state RuleFeedState, patch RuleFeedStateUpdate) RuleFeedState {
	if patch.AcceptedSequence != nil {
		state.AcceptedSequence = *patch.AcceptedSequence
	}
	if patch.ActiveSequence != nil {
		state.ActiveSequence = *patch.ActiveSequence
	}
	if patch.AcceptedRulesetVersion != nil {
		state.AcceptedRulesetVersion = *patch.AcceptedRulesetVersion
	}
	if patch.CurrentRulesetVersion != nil {
		state.CurrentRulesetVersion = *patch.CurrentRulesetVersion
	}
	if patch.CurrentSource != nil {
		state.CurrentSource = *patch.CurrentSource
	}
	if patch.CurrentChannel != nil {
		state.CurrentChannel = *patch.CurrentChannel
	}
	if patch.CurrentPackageSHA256 != nil {
		state.CurrentPackageSHA256 = *patch.CurrentPackageSHA256
	}
	if patch.ActiveHistoryID != nil {
		state.ActiveHistoryID = *patch.ActiveHistoryID
	}
	if patch.LastCheckAt != nil {
		state.LastCheckAt = *patch.LastCheckAt
	}
	if patch.LastCheckStatus != nil {
		state.LastCheckStatus = *patch.LastCheckStatus
	}
	if patch.LastError != nil {
		state.LastError = *patch.LastError
	}
	if patch.LastErrorAt != nil {
		state.LastErrorAt = *patch.LastErrorAt
	}
	if patch.LastAppliedAt != nil {
		state.LastAppliedAt = *patch.LastAppliedAt
	}
	if patch.SubscriptionHint != nil {
		state.SubscriptionHint = *patch.SubscriptionHint
	}
	if state.CurrentSource == "" {
		state.CurrentSource = RuleFeedSourceNone
	}
	return state
}

func validateRuleFeedState(state RuleFeedState) error {
	if state.AcceptedSequence < 0 || state.ActiveSequence < 0 {
		return fmt.Errorf("%w: rule feed sequence must not be negative", ErrInvalidInput)
	}
	switch state.CurrentSource {
	case RuleFeedSourceNone, RuleFeedSourceFeed, RuleFeedSourceOffline:
	default:
		return fmt.Errorf("%w: invalid rule feed source %q", ErrInvalidInput, state.CurrentSource)
	}
	switch state.CurrentChannel {
	case "", RuleFeedChannelFree, RuleFeedChannelSubscription, RuleFeedChannelOffline:
	default:
		return fmt.Errorf("%w: invalid rule feed channel %q", ErrInvalidInput, state.CurrentChannel)
	}
	if state.CurrentPackageSHA256 != "" && len(state.CurrentPackageSHA256) != 64 {
		return fmt.Errorf("%w: invalid rule feed package sha256", ErrInvalidInput)
	}
	switch state.LastCheckStatus {
	case "", RuleFeedCheckOK, RuleFeedCheckFailed:
	default:
		return fmt.Errorf("%w: invalid rule feed check status %q", ErrInvalidInput, state.LastCheckStatus)
	}
	if len(state.LastError) > maxRuleFeedErrorLen {
		return fmt.Errorf(
			"%w: rule feed last error exceeds %d bytes",
			ErrInvalidInput,
			maxRuleFeedErrorLen,
		)
	}
	for _, value := range []string{
		state.AcceptedRulesetVersion,
		state.CurrentRulesetVersion,
		state.CurrentPackageSHA256,
		state.ActiveHistoryID,
		state.LastCheckAt,
		state.LastCheckStatus,
		state.LastError,
		state.LastErrorAt,
		state.LastAppliedAt,
		state.SubscriptionHint,
		state.UpdatedAt,
	} {
		if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
			return fmt.Errorf("%w: rule feed state contains invalid text", ErrInvalidInput)
		}
	}
	return nil
}

func upsertRuleFeedState(ctx context.Context, tx *sql.Tx, state RuleFeedState) error {
	if err := validateRuleFeedState(state); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO rule_feed_state (
			id, accepted_sequence, active_sequence,
			accepted_ruleset_version, current_ruleset_version,
			current_source, current_channel, current_package_sha256,
			active_history_id, last_check_at, last_check_status,
			last_error, last_error_at, last_applied_at,
			subscription_hint, updated_at
		)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			accepted_sequence = excluded.accepted_sequence,
			active_sequence = excluded.active_sequence,
			accepted_ruleset_version = excluded.accepted_ruleset_version,
			current_ruleset_version = excluded.current_ruleset_version,
			current_source = excluded.current_source,
			current_channel = excluded.current_channel,
			current_package_sha256 = excluded.current_package_sha256,
			active_history_id = excluded.active_history_id,
			last_check_at = excluded.last_check_at,
			last_check_status = excluded.last_check_status,
			last_error = excluded.last_error,
			last_error_at = excluded.last_error_at,
			last_applied_at = excluded.last_applied_at,
			subscription_hint = excluded.subscription_hint,
			updated_at = excluded.updated_at
	`,
		state.AcceptedSequence,
		state.ActiveSequence,
		state.AcceptedRulesetVersion,
		state.CurrentRulesetVersion,
		state.CurrentSource,
		state.CurrentChannel,
		state.CurrentPackageSHA256,
		state.ActiveHistoryID,
		state.LastCheckAt,
		state.LastCheckStatus,
		state.LastError,
		state.LastErrorAt,
		state.LastAppliedAt,
		state.SubscriptionHint,
		state.UpdatedAt,
	); err != nil {
		return fmt.Errorf("save rule feed state: %w", err)
	}
	return nil
}

// UpdateRuleFeedState atomically applies a partial state update without
// touching the runtime catalog or history.
func (s *Store) UpdateRuleFeedState(
	ctx context.Context,
	patch RuleFeedStateUpdate,
	updatedAt string,
) (RuleFeedState, error) {
	normalizedTime, err := normalizeStoredTime(updatedAt)
	if err != nil {
		return RuleFeedState{}, err
	}
	var result RuleFeedState
	err = s.withTx(ctx, "rule feed state update", nil, func(tx *sql.Tx) error {
		current, err := getRuleFeedState(ctx, tx)
		if err != nil {
			return err
		}
		next := applyRuleFeedStateUpdate(current, patch)
		next.UpdatedAt = normalizedTime
		if err := upsertRuleFeedState(ctx, tx, next); err != nil {
			return err
		}
		result = next
		return nil
	})
	if err != nil {
		return RuleFeedState{}, err
	}
	return result, nil
}

func validateRuleFeedRuleMeta(meta RuleFeedRuleMeta) error {
	if strings.TrimSpace(meta.RuleID) == "" || len(meta.RuleID) > 256 {
		return fmt.Errorf("%w: invalid rule feed metadata rule id", ErrInvalidInput)
	}
	if meta.Version < 0 {
		return fmt.Errorf("%w: rule feed metadata version must not be negative", ErrInvalidInput)
	}
	switch meta.Origin {
	case RuleFeedOriginFeed, RuleFeedOriginOffline:
	default:
		return fmt.Errorf("%w: invalid rule feed metadata origin %q", ErrInvalidInput, meta.Origin)
	}
	for _, value := range []string{meta.PublishedAt, meta.FreeAt} {
		if value == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339Nano, value)
		if err != nil || parsed.IsZero() {
			return fmt.Errorf("%w: invalid rule feed metadata timestamp", ErrInvalidInput)
		}
	}
	return nil
}

func validateRuleFeedHistoryWrite(entry RuleFeedHistoryWrite) error {
	if strings.TrimSpace(entry.ID) == "" {
		return fmt.Errorf("%w: rule feed history id is required", ErrInvalidInput)
	}
	switch entry.Source {
	case RuleFeedSourceFeed, RuleFeedSourceOffline:
	default:
		return fmt.Errorf("%w: invalid rule feed history source %q", ErrInvalidInput, entry.Source)
	}
	switch entry.Channel {
	case RuleFeedChannelFree, RuleFeedChannelSubscription, RuleFeedChannelOffline:
	default:
		return fmt.Errorf("%w: invalid rule feed history channel %q", ErrInvalidInput, entry.Channel)
	}
	if entry.FeedSequence < 0 || entry.RuleCount < 0 || entry.RuleCount > 4096 {
		return fmt.Errorf("%w: invalid rule feed history counts", ErrInvalidInput)
	}
	if entry.PackageJSON == "" || entry.MetadataJSON == "" || len(entry.PackageSHA256) != 64 {
		return fmt.Errorf("%w: incomplete rule feed history package", ErrInvalidInput)
	}
	if entry.RulesetVersion == "" {
		return fmt.Errorf("%w: rule feed history ruleset version is required", ErrInvalidInput)
	}
	if !utf8.ValidString(entry.PackageJSON) || !utf8.ValidString(entry.MetadataJSON) ||
		!utf8.ValidString(entry.SignedEnvelope) || !utf8.ValidString(entry.PublishedAt) ||
		!utf8.ValidString(entry.FeedRulesetVersion) {
		return fmt.Errorf("%w: rule feed history contains invalid text", ErrInvalidInput)
	}
	actualSHA, err := resolveDocumentHash(
		entry.PackageJSON,
		entry.PackageSHA256,
		"sha256 does not match rule package JSON",
	)
	if err != nil {
		return err
	}
	if !strings.EqualFold(actualSHA, entry.PackageSHA256) {
		return fmt.Errorf("%w: sha256 does not match rule package JSON", ErrInvalidInput)
	}
	if entry.AppliedAt == "" {
		return fmt.Errorf("%w: rule feed history applied_at is required", ErrInvalidInput)
	}
	if _, err := normalizeStoredTime(entry.AppliedAt); err != nil {
		return err
	}
	return nil
}

// CommitRuleFeedApply atomically saves the runtime rule catalog, per-rule feed
// metadata, feed state, optional retained history snapshot, and optional apply
// record in one SQLite transaction.
func (s *Store) CommitRuleFeedApply(
	ctx context.Context,
	input RuleFeedApply,
	apply *ApplyRecord,
) (RuleFeedState, error) {
	if input.PackageJSON == "" {
		return RuleFeedState{}, fmt.Errorf("%w: rule package JSON is required", ErrInvalidInput)
	}
	packageSHA, err := resolveDocumentHash(
		input.PackageJSON,
		input.PackageSHA256,
		"sha256 does not match rule package JSON",
	)
	if err != nil {
		return RuleFeedState{}, err
	}
	updatedAt, err := normalizeStoredTime(input.UpdatedAt)
	if err != nil {
		return RuleFeedState{}, err
	}
	if input.History != nil {
		if err := validateRuleFeedHistoryWrite(*input.History); err != nil {
			return RuleFeedState{}, err
		}
	}
	seenMetadata := make(map[string]struct{}, len(input.Metadata))
	for _, meta := range input.Metadata {
		if err := validateRuleFeedRuleMeta(meta); err != nil {
			return RuleFeedState{}, err
		}
		if _, exists := seenMetadata[meta.RuleID]; exists {
			return RuleFeedState{}, fmt.Errorf(
				"%w: duplicate rule feed metadata for %q",
				ErrInvalidInput,
				meta.RuleID,
			)
		}
		seenMetadata[meta.RuleID] = struct{}{}
	}

	var result RuleFeedState
	err = s.withTx(ctx, "rule feed apply", apply, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO runtime_rule_catalog (id, package_json, sha256, updated_at)
			VALUES (1, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				package_json = excluded.package_json,
				sha256 = excluded.sha256,
				updated_at = excluded.updated_at
		`, input.PackageJSON, packageSHA, updatedAt); err != nil {
			return fmt.Errorf("save runtime rule catalog: %w", err)
		}

		if input.Metadata != nil {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rule_feed_rules`); err != nil {
				return fmt.Errorf("clear rule feed metadata: %w", err)
			}
			for _, meta := range input.Metadata {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO rule_feed_rules (
						rule_id, version, published_at, free_at,
						baseline_free, deprecated, origin, updated_at
					)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				`,
					meta.RuleID,
					meta.Version,
					meta.PublishedAt,
					meta.FreeAt,
					boolToInt(meta.BaselineFree),
					boolToInt(meta.Deprecated),
					meta.Origin,
					updatedAt,
				); err != nil {
					return fmt.Errorf("save rule feed metadata %q: %w", meta.RuleID, err)
				}
			}
		}

		current, err := getRuleFeedState(ctx, tx)
		if err != nil {
			return err
		}
		next := applyRuleFeedStateUpdate(current, input.State)
		next.UpdatedAt = updatedAt
		if err := upsertRuleFeedState(ctx, tx, next); err != nil {
			return err
		}

		if input.History != nil {
			history := input.History
			appliedAt, err := normalizeStoredTime(history.AppliedAt)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO rule_feed_history (
					id, source, channel, feed_sequence, published_at,
					feed_ruleset_version, ruleset_version, package_sha256,
					package_json, metadata_json, signed_envelope, rule_count, applied_at
				)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`,
				history.ID,
				history.Source,
				history.Channel,
				history.FeedSequence,
				history.PublishedAt,
				history.FeedRulesetVersion,
				history.RulesetVersion,
				packageSHA,
				history.PackageJSON,
				history.MetadataJSON,
				history.SignedEnvelope,
				history.RuleCount,
				appliedAt,
			); err != nil {
				if isUniqueViolation(err) {
					return fmt.Errorf(
						"%w: rule feed history %q",
						ErrConflict,
						history.ID,
					)
				}
				return fmt.Errorf("insert rule feed history: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `
				DELETE FROM rule_feed_history
				WHERE seq NOT IN (
					SELECT seq FROM rule_feed_history
					ORDER BY seq DESC
					LIMIT ?
				)
			`, RuleFeedHistoryLimit); err != nil {
				return fmt.Errorf("trim rule feed history: %w", err)
			}
		}
		result = next
		return nil
	})
	if err != nil {
		return RuleFeedState{}, err
	}
	return result, nil
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// ListRuleFeedRules returns every persisted per-rule feed metadata row sorted
// by rule ID.
func (s *Store) ListRuleFeedRules(ctx context.Context) ([]RuleFeedRuleMeta, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT rule_id, version, published_at, free_at,
			baseline_free, deprecated, origin
		FROM rule_feed_rules
		ORDER BY rule_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list rule feed rules: %w", err)
	}
	defer rows.Close()

	metadata := make([]RuleFeedRuleMeta, 0)
	for rows.Next() {
		var (
			meta         RuleFeedRuleMeta
			baselineFree int
			deprecated   int
		)
		if err := rows.Scan(
			&meta.RuleID,
			&meta.Version,
			&meta.PublishedAt,
			&meta.FreeAt,
			&baselineFree,
			&deprecated,
			&meta.Origin,
		); err != nil {
			return nil, fmt.Errorf("scan rule feed rule metadata: %w", err)
		}
		meta.BaselineFree = baselineFree != 0
		meta.Deprecated = deprecated != 0
		metadata = append(metadata, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list rule feed rules: %w", err)
	}
	return metadata, nil
}

// ListRuleFeedHistorySummaries returns up to limit newest-first history
// summaries without loading the retained package bodies.
func (s *Store) ListRuleFeedHistorySummaries(
	ctx context.Context,
	limit int,
) ([]RuleFeedHistorySummary, error) {
	if limit <= 0 {
		limit = RuleFeedHistoryLimit
	}
	if limit > 50 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, source, channel, feed_sequence, ruleset_version,
			package_sha256, rule_count, applied_at
		FROM rule_feed_history
		ORDER BY seq DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list rule feed history: %w", err)
	}
	defer rows.Close()

	items := make([]RuleFeedHistorySummary, 0, limit)
	for rows.Next() {
		var item RuleFeedHistorySummary
		if err := rows.Scan(
			&item.ID,
			&item.Source,
			&item.Channel,
			&item.Sequence,
			&item.RulesetVersion,
			&item.PackageSHA256,
			&item.RuleCount,
			&item.AppliedAt,
		); err != nil {
			return nil, fmt.Errorf("scan rule feed history summary: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list rule feed history: %w", err)
	}
	return items, nil
}

// ListRuleFeedHistoryEntries returns up to limit newest-first retained
// snapshots including package JSON and metadata.
func (s *Store) ListRuleFeedHistoryEntries(
	ctx context.Context,
	limit int,
) ([]RuleFeedHistoryEntry, error) {
	if limit <= 0 {
		limit = RuleFeedHistoryLimit
	}
	if limit > 50 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+ruleFeedHistoryColumns+`
		FROM rule_feed_history
		ORDER BY seq DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("list rule feed history entries: %w", err)
	}
	defer rows.Close()

	entries := make([]RuleFeedHistoryEntry, 0, limit)
	for rows.Next() {
		entry, err := scanRuleFeedHistoryEntry(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list rule feed history entries: %w", err)
	}
	return entries, nil
}

// GetRuleFeedHistory returns one retained snapshot by history ID.
func (s *Store) GetRuleFeedHistory(
	ctx context.Context,
	id string,
) (RuleFeedHistoryEntry, error) {
	entry, err := scanRuleFeedHistoryEntry(s.db.QueryRowContext(ctx, `
		SELECT `+ruleFeedHistoryColumns+`
		FROM rule_feed_history
		WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return RuleFeedHistoryEntry{}, fmt.Errorf("%w: rule feed history %q", ErrNotFound, id)
	}
	if err != nil {
		return RuleFeedHistoryEntry{}, fmt.Errorf("get rule feed history: %w", err)
	}
	return entry, nil
}

func scanRuleFeedHistoryEntry(row rowScanner) (RuleFeedHistoryEntry, error) {
	var entry RuleFeedHistoryEntry
	if err := row.Scan(
		&entry.Seq,
		&entry.ID,
		&entry.Source,
		&entry.Channel,
		&entry.Sequence,
		&entry.PublishedAt,
		&entry.FeedRulesetVersion,
		&entry.RulesetVersion,
		&entry.PackageSHA256,
		&entry.PackageJSON,
		&entry.MetadataJSON,
		&entry.SignedEnvelope,
		&entry.RuleCount,
		&entry.AppliedAt,
	); err != nil {
		return RuleFeedHistoryEntry{}, fmt.Errorf("scan rule feed history entry: %w", err)
	}
	return entry, nil
}

func validateRuleFeedURLOverride(value string) error {
	if len(value) > maxRuleFeedURLLength {
		return fmt.Errorf("%w: rule feed URL exceeds %d bytes", ErrInvalidInput, maxRuleFeedURLLength)
	}
	if !utf8.ValidString(value) || strings.IndexByte(value, 0) >= 0 {
		return fmt.Errorf("%w: rule feed URL contains invalid text", ErrInvalidInput)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: rule feed URL contains control characters", ErrInvalidInput)
		}
	}
	return nil
}

func validateRuleFeedTokenPatch(patch RuleFeedTokenPatch) error {
	if patch.Clear {
		if len(patch.Ciphertext) != 0 || len(patch.Nonce) != 0 || patch.Masked != "" ||
			patch.KeyFingerprint != "" || patch.KeyVersion != "" {
			return fmt.Errorf("%w: clearing rule feed token must not carry token fields", ErrInvalidInput)
		}
		return nil
	}
	if len(patch.Ciphertext) == 0 {
		return fmt.Errorf("%w: rule feed token ciphertext is required", ErrInvalidInput)
	}
	if len(patch.Nonce) != 12 {
		return fmt.Errorf("%w: rule feed token nonce must be 12 bytes", ErrInvalidInput)
	}
	if patch.Masked == "" || len(patch.Masked) > maxRuleFeedMaskLen {
		return fmt.Errorf("%w: rule feed token mask is invalid", ErrInvalidInput)
	}
	if len(patch.KeyFingerprint) != 64 {
		return fmt.Errorf("%w: rule feed token key fingerprint is invalid", ErrInvalidInput)
	}
	if patch.KeyVersion == "" {
		return fmt.Errorf("%w: rule feed token key version is required", ErrInvalidInput)
	}
	return nil
}
