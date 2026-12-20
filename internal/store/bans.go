package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/0waf/0waf/pkg/ban"
)

// maxBanRuntimeStates matches the module's maximum automatic-ban capacity.
const maxBanRuntimeStates = 262144

const banRuleColumns = `
	id, scope, site_id, cidr, note, enabled, expires_at,
	created_at, updated_at
`

func (s *Store) ListBanRules(ctx context.Context) ([]ban.Rule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+banRuleColumns+`
		FROM ban_rules
		ORDER BY created_at ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list ban rules: %w", err)
	}
	defer rows.Close()

	rules := make([]ban.Rule, 0)
	for rows.Next() {
		rule, err := scanBanRule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ban rule: %w", err)
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list ban rules: %w", err)
	}
	return rules, nil
}

func (s *Store) GetBanRule(ctx context.Context, id string) (ban.Rule, error) {
	return getBanRule(ctx, s.db, id)
}

func (s *Store) CreateBanRule(ctx context.Context, rule ban.Rule) (ban.Rule, error) {
	normalized, err := ban.NormalizeRule(rule)
	if err != nil {
		return ban.Rule{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := setCreateTimestamps(&normalized.CreatedAt, &normalized.UpdatedAt); err != nil {
		return ban.Rule{}, err
	}
	var siteID any
	if normalized.Scope == ban.ScopeSite {
		siteID = normalized.SiteID
	}
	err = s.withTx(ctx, "ban rule create", nil, func(tx *sql.Tx) error {
		if normalized.Scope == ban.ScopeSite {
			if err := requireSite(ctx, tx, normalized.SiteID); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO ban_rules (
				id, scope, site_id, cidr, note, enabled, expires_at,
				created_at, updated_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			normalized.ID,
			string(normalized.Scope),
			siteID,
			normalized.CIDR,
			normalized.Note,
			boolInt(normalized.Enabled),
			nullableString(normalized.ExpiresAt),
			normalized.CreatedAt,
			normalized.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(
				err,
				fmt.Sprintf("ban rule for %s already exists", normalized.CIDR),
			)
		}
		return nil
	})
	if err != nil {
		return ban.Rule{}, err
	}
	return normalized, nil
}

func (s *Store) UpdateBanRule(
	ctx context.Context,
	rule ban.Rule,
	expectedUpdatedAt string,
) (ban.Rule, error) {
	normalized, err := ban.NormalizeRule(rule)
	if err != nil {
		return ban.Rule{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var siteID any
	if normalized.Scope == ban.ScopeSite {
		siteID = normalized.SiteID
	}
	err = s.withTx(ctx, "ban rule update", nil, func(tx *sql.Tx) error {
		current, err := getBanRule(ctx, tx, normalized.ID)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		if normalized.Scope == ban.ScopeSite {
			if err := requireSite(ctx, tx, normalized.SiteID); err != nil {
				return err
			}
		}
		normalized.CreatedAt = current.CreatedAt
		updatedAt, err := normalizeStoredTime(normalized.UpdatedAt)
		if err != nil {
			return err
		}
		if updatedAt == current.UpdatedAt {
			updatedAt = nowStoredTime()
		}
		normalized.UpdatedAt = updatedAt
		result, err := tx.ExecContext(ctx, `
			UPDATE ban_rules
			SET scope = ?, site_id = ?, cidr = ?, note = ?, enabled = ?,
				expires_at = ?, updated_at = ?
			WHERE id = ? AND updated_at = ?
		`,
			string(normalized.Scope),
			siteID,
			normalized.CIDR,
			normalized.Note,
			boolInt(normalized.Enabled),
			nullableString(normalized.ExpiresAt),
			normalized.UpdatedAt,
			normalized.ID,
			current.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(
				err,
				fmt.Sprintf("ban rule for %s already exists", normalized.CIDR),
			)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read ban rule update count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: ban rule %q", ErrPreconditionFailed, normalized.ID)
		}
		return nil
	})
	if err != nil {
		return ban.Rule{}, err
	}
	return normalized, nil
}

func (s *Store) DeleteBanRule(
	ctx context.Context,
	id string,
	expectedUpdatedAt string,
) error {
	return s.withTx(ctx, "ban rule delete", nil, func(tx *sql.Tx) error {
		current, err := getBanRule(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx,
			"DELETE FROM ban_rules WHERE id = ? AND updated_at = ?",
			id,
			current.UpdatedAt,
		)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read ban rule delete count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: ban rule %q", ErrPreconditionFailed, id)
		}
		return nil
	})
}

func getBanRule(ctx context.Context, queryer queryer, id string) (ban.Rule, error) {
	rule, err := scanBanRule(queryer.QueryRowContext(ctx, `
		SELECT `+banRuleColumns+`
		FROM ban_rules
		WHERE id = ?
	`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ban.Rule{}, fmt.Errorf("%w: ban rule %q", ErrNotFound, id)
	}
	if err != nil {
		return ban.Rule{}, fmt.Errorf("get ban rule: %w", err)
	}
	return rule, nil
}

func scanBanRule(scanner rowScanner) (ban.Rule, error) {
	var (
		rule      ban.Rule
		scope     string
		siteID    sql.NullString
		enabled   int
		expiresAt sql.NullString
	)
	if err := scanner.Scan(
		&rule.ID,
		&scope,
		&siteID,
		&rule.CIDR,
		&rule.Note,
		&enabled,
		&expiresAt,
		&rule.CreatedAt,
		&rule.UpdatedAt,
	); err != nil {
		return ban.Rule{}, err
	}
	rule.Scope = ban.Scope(scope)
	if siteID.Valid {
		rule.SiteID = siteID.String
	}
	rule.Enabled = enabled != 0
	if expiresAt.Valid {
		value := expiresAt.String
		rule.ExpiresAt = &value
	}
	return rule, nil
}

func (s *Store) GetBanPolicy(ctx context.Context) (ban.Policy, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ban.Policy{}, fmt.Errorf("begin ban policy read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	defaults := ban.DefaultPolicy()
	tiersJSON, err := json.Marshal(defaults.TiersSeconds)
	if err != nil {
		return ban.Policy{}, fmt.Errorf("encode default ban tiers: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO ban_policy (
			id, enabled, threshold, window_seconds, tiers_json,
			ban_scope, updated_at
		)
		VALUES (1, ?, ?, ?, ?, ?, ?)
	`,
		boolInt(defaults.Enabled),
		defaults.Threshold,
		defaults.WindowSeconds,
		string(tiersJSON),
		string(defaults.BanScope),
		nowStoredTime(),
	); err != nil {
		return ban.Policy{}, fmt.Errorf("initialize ban policy: %w", err)
	}
	policy, err := scanBanPolicy(tx.QueryRowContext(ctx, `
		SELECT enabled, threshold, window_seconds, tiers_json,
		       ban_scope, updated_at
		FROM ban_policy
		WHERE id = 1
	`))
	if err != nil {
		return ban.Policy{}, fmt.Errorf("get ban policy: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return ban.Policy{}, fmt.Errorf("commit ban policy read: %w", err)
	}
	return policy, nil
}

func (s *Store) UpdateBanPolicy(
	ctx context.Context,
	policy ban.Policy,
	expectedUpdatedAt string,
) (ban.Policy, error) {
	policy = ban.NormalizePolicy(policy)
	if err := ban.ValidatePolicy(policy); err != nil {
		return ban.Policy{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	tiersJSON, err := json.Marshal(policy.TiersSeconds)
	if err != nil {
		return ban.Policy{}, fmt.Errorf("encode ban policy tiers: %w", err)
	}
	err = s.withTx(ctx, "ban policy update", nil, func(tx *sql.Tx) error {
		current, err := ensureBanPolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		if err := checkExpectedUpdatedAt(current.UpdatedAt, expectedUpdatedAt); err != nil {
			return err
		}
		updatedAt, err := normalizeStoredTime(policy.UpdatedAt)
		if err != nil {
			return err
		}
		if updatedAt == current.UpdatedAt {
			updatedAt = nowStoredTime()
		}
		policy.UpdatedAt = updatedAt
		result, err := tx.ExecContext(ctx, `
			UPDATE ban_policy
			SET enabled = ?, threshold = ?, window_seconds = ?,
				tiers_json = ?, ban_scope = ?, updated_at = ?
			WHERE id = 1 AND updated_at = ?
		`,
			boolInt(policy.Enabled),
			policy.Threshold,
			policy.WindowSeconds,
			string(tiersJSON),
			string(policy.BanScope),
			policy.UpdatedAt,
			current.UpdatedAt,
		)
		if err != nil {
			return mapResourceWriteError(err, "ban policy update conflict")
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("read ban policy update count: %w", err)
		}
		if affected != 1 {
			return fmt.Errorf("%w: ban policy", ErrPreconditionFailed)
		}
		return nil
	})
	if err != nil {
		return ban.Policy{}, err
	}
	return policy, nil
}

func ensureBanPolicyTx(ctx context.Context, tx *sql.Tx) (ban.Policy, error) {
	defaults := ban.DefaultPolicy()
	tiersJSON, err := json.Marshal(defaults.TiersSeconds)
	if err != nil {
		return ban.Policy{}, fmt.Errorf("encode default ban tiers: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO ban_policy (
			id, enabled, threshold, window_seconds, tiers_json,
			ban_scope, updated_at
		)
		VALUES (1, ?, ?, ?, ?, ?, ?)
	`,
		boolInt(defaults.Enabled),
		defaults.Threshold,
		defaults.WindowSeconds,
		string(tiersJSON),
		string(defaults.BanScope),
		nowStoredTime(),
	); err != nil {
		return ban.Policy{}, fmt.Errorf("initialize ban policy: %w", err)
	}
	policy, err := scanBanPolicy(tx.QueryRowContext(ctx, `
		SELECT enabled, threshold, window_seconds, tiers_json,
		       ban_scope, updated_at
		FROM ban_policy
		WHERE id = 1
	`))
	if err != nil {
		return ban.Policy{}, fmt.Errorf("get ban policy: %w", err)
	}
	return policy, nil
}

func scanBanPolicy(scanner rowScanner) (ban.Policy, error) {
	var (
		policy   ban.Policy
		enabled  int
		tiersRaw string
		scope    string
	)
	if err := scanner.Scan(
		&enabled,
		&policy.Threshold,
		&policy.WindowSeconds,
		&tiersRaw,
		&scope,
		&policy.UpdatedAt,
	); err != nil {
		return ban.Policy{}, err
	}
	policy.Enabled = enabled != 0
	policy.BanScope = ban.Scope(scope)
	if err := json.Unmarshal([]byte(tiersRaw), &policy.TiersSeconds); err != nil {
		return ban.Policy{}, fmt.Errorf("decode ban policy tiers: %w", err)
	}
	return policy, nil
}

func (s *Store) ListBanRuntimeStates(ctx context.Context) ([]ban.RuntimeState, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT scope, site_id, ip, family, day_key, daily_ban_count,
		       tier_index, ban_until_sec, offense_window_start_sec,
		       offense_count, last_trigger_sec, updated_at
		FROM ban_runtime_state
		ORDER BY scope ASC, site_id ASC, ip ASC, family ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list ban runtime states: %w", err)
	}
	defer rows.Close()

	states := make([]ban.RuntimeState, 0)
	for rows.Next() {
		var (
			state ban.RuntimeState
			scope string
		)
		if err := rows.Scan(
			&scope,
			&state.SiteID,
			&state.IP,
			&state.Family,
			&state.DayKey,
			&state.DailyBanCount,
			&state.TierIndex,
			&state.BanUntilSec,
			&state.OffenseWindowStartSec,
			&state.OffenseCount,
			&state.LastTriggerSec,
			&state.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan ban runtime state: %w", err)
		}
		state.Scope = ban.Scope(scope)
		states = append(states, state)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list ban runtime states: %w", err)
	}
	return states, nil
}

// ReplaceBanRuntimeStates atomically replaces the persisted runtime snapshot.
func (s *Store) ReplaceBanRuntimeStates(ctx context.Context, states []ban.RuntimeState) error {
	if len(states) > maxBanRuntimeStates {
		return fmt.Errorf("%w: too many ban runtime states: %d", ErrInvalidInput, len(states))
	}
	return s.withTx(ctx, "ban runtime replace", nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM ban_runtime_state"); err != nil {
			return fmt.Errorf("clear ban runtime states: %w", err)
		}
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO ban_runtime_state (
				scope, site_id, ip, family, day_key, daily_ban_count,
				tier_index, ban_until_sec, offense_window_start_sec,
				offense_count, last_trigger_sec, updated_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`)
		if err != nil {
			return fmt.Errorf("prepare ban runtime insert: %w", err)
		}
		defer stmt.Close()

		now := nowStoredTime()
		for i, state := range states {
			if err := validateRuntimeState(state); err != nil {
				return fmt.Errorf("%w: state[%d]: %v", ErrInvalidInput, i, err)
			}
			siteID := ""
			if state.Scope == ban.ScopeSite {
				siteID = state.SiteID
			}
			updatedAt := state.UpdatedAt
			if updatedAt == "" {
				updatedAt = now
			}
			if _, err := stmt.ExecContext(ctx,
				string(state.Scope),
				siteID,
				state.IP,
				state.Family,
				state.DayKey,
				state.DailyBanCount,
				state.TierIndex,
				state.BanUntilSec,
				state.OffenseWindowStartSec,
				state.OffenseCount,
				state.LastTriggerSec,
				updatedAt,
			); err != nil {
				return mapResourceWriteError(err, "duplicate ban runtime state")
			}
		}
		return nil
	})
}

func validateRuntimeState(state ban.RuntimeState) error {
	if state.Scope != ban.ScopeGlobal && state.Scope != ban.ScopeSite {
		return errors.New("invalid scope")
	}
	if state.Scope == ban.ScopeGlobal && state.SiteID != "" {
		return errors.New("global runtime state must not have site_id")
	}
	if state.Scope == ban.ScopeSite && state.SiteID == "" {
		return errors.New("site runtime state requires site_id")
	}
	ip, family, err := ban.NormalizeIP(state.IP)
	if err != nil {
		return err
	}
	if ip != state.IP || family != state.Family {
		return errors.New("ip/family must be canonical")
	}
	if state.DayKey == "" || len(state.DayKey) != len("2006-01-02") {
		return errors.New("day_key must be YYYY-MM-DD")
	}
	if state.DailyBanCount < 0 || state.TierIndex < 0 || state.OffenseCount < 0 ||
		state.BanUntilSec < 0 || state.OffenseWindowStartSec < 0 || state.LastTriggerSec < 0 {
		return errors.New("negative runtime counters are not allowed")
	}
	return nil
}

func (s *Store) DeleteBanRuntimeState(
	ctx context.Context,
	scope ban.Scope,
	siteID string,
	ip string,
	family int,
) error {
	return s.withTx(ctx, "ban runtime delete", nil, func(tx *sql.Tx) error {
		if scope == ban.ScopeGlobal {
			siteID = ""
		}
		_, err := tx.ExecContext(ctx, `
			DELETE FROM ban_runtime_state
			WHERE scope = ? AND site_id = ? AND ip = ? AND family = ?
		`, string(scope), siteID, ip, family)
		if err != nil {
			return fmt.Errorf("delete ban runtime state: %w", err)
		}
		return nil
	})
}

func (s *Store) DeleteBanRuntimeStatesForSite(ctx context.Context, siteID string) error {
	return s.withTx(ctx, "ban runtime site delete", nil, func(tx *sql.Tx) error {
		return deleteBanRuntimeStatesForSiteTx(ctx, tx, siteID)
	})
}

func deleteBanRuntimeStatesForSiteTx(ctx context.Context, tx *sql.Tx, siteID string) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM ban_runtime_state
		WHERE scope = 'site' AND site_id = ?
	`, siteID); err != nil {
		return fmt.Errorf("delete site ban runtime states: %w", err)
	}
	return nil
}

func (s *Store) ClearBanRuntimeStates(ctx context.Context) error {
	return s.withTx(ctx, "ban runtime clear", nil, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM ban_runtime_state"); err != nil {
			return fmt.Errorf("clear ban runtime states: %w", err)
		}
		return nil
	})
}

func (s *Store) PurgeBanRuntimeStatesBefore(ctx context.Context, dayKey string) (int64, error) {
	var affected int64
	err := s.withTx(ctx, "ban runtime purge", nil, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `
			DELETE FROM ban_runtime_state
			WHERE day_key < ? AND ban_until_sec <= ?
		`, dayKey, time.Now().Unix())
		if err != nil {
			return fmt.Errorf("purge ban runtime states: %w", err)
		}
		affected, err = result.RowsAffected()
		return err
	})
	return affected, err
}

func nullableString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func isBanDayKey(value string) bool {
	_, err := time.Parse("2006-01-02", value)
	return err == nil && !strings.Contains(value, " ")
}
