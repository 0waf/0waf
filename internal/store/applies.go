package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const (
	TriggerKindListener    = "listener"
	TriggerKindSite        = "site"
	TriggerKindRollback    = "rollback"
	TriggerKindCertificate = "certificate"
	TriggerKindException   = "exception"
	TriggerKindRulePolicy  = "rule_policy"
	TriggerKindCustomRule  = "custom_rule"
	TriggerKindRuleCatalog = "rule_catalog"
	TriggerKindBlockPage   = "block_page"
	TriggerKindRuleFeed    = "rule_feed"
	// TriggerKindRuleFeedRollback records a manual rollback to a retained rule
	// feed/offline snapshot.
	TriggerKindRuleFeedRollback = "rule_feed_rollback"

	defaultApplyListLimit = 20
	maxApplyListLimit     = 200
)

// applyTriggerKinds is the single source for accepted trigger kinds. The
// initial schema CHECK constraint is generated from this list.
var applyTriggerKinds = []string{
	TriggerKindListener,
	TriggerKindSite,
	TriggerKindRollback,
	TriggerKindCertificate,
	TriggerKindException,
	TriggerKindRulePolicy,
	TriggerKindCustomRule,
	TriggerKindRuleCatalog,
	TriggerKindBlockPage,
	TriggerKindRuleFeed,
	TriggerKindRuleFeedRollback,
}

var validApplyTriggerKinds = func() map[string]struct{} {
	kinds := make(map[string]struct{}, len(applyTriggerKinds))
	for _, kind := range applyTriggerKinds {
		kinds[kind] = struct{}{}
	}
	return kinds
}()

func applyRecordKindsSQL() string {
	quoted := make([]string, len(applyTriggerKinds))
	for i, kind := range applyTriggerKinds {
		quoted[i] = "'" + strings.ReplaceAll(kind, "'", "''") + "'"
	}
	return strings.Join(quoted, ", ")
}

// ApplyRecord is one immutable successful global runtime apply. The newest
// record is the control plane's authoritative active runtime snapshot for drift
// detection and diagnostics.
type ApplyRecord struct {
	ID                   string `json:"id"`
	Generation           uint64 `json:"generation"`
	TriggerKind          string `json:"trigger_kind"`
	SiteID               string `json:"site_id,omitempty"`
	ListenerID           string `json:"listener_id,omitempty"`
	SiteRevision         int    `json:"site_revision,omitempty"`
	ConfigSHA256         string `json:"config_sha256"`
	PackSHA256           string `json:"pack_sha256"`
	ManifestSHA256       string `json:"manifest_sha256"`
	ConfigPath           string `json:"config_path"`
	PackPath             string `json:"pack_path"`
	ManifestPath         string `json:"manifest_path"`
	ObservedConfigSHA256 string `json:"observed_config_sha256,omitempty"`
	ObservedPackID       string `json:"observed_pack_id,omitempty"`
	CreatedAt            string `json:"created_at"`
}

// applyRecordColumns is the single source for the apply_records column order
// used by both SELECT and INSERT. scanApplyRecord must follow the same order.
const applyRecordColumns = `id, generation, trigger_kind, site_id, listener_id, site_revision,
	config_sha256, pack_sha256, manifest_sha256,
	config_path, pack_path, manifest_path,
	observed_config_sha256, observed_pack_id, created_at`

func scanApplyRecord(row rowScanner) (ApplyRecord, error) {
	var record ApplyRecord
	err := row.Scan(
		&record.ID,
		&record.Generation,
		&record.TriggerKind,
		&record.SiteID,
		&record.ListenerID,
		&record.SiteRevision,
		&record.ConfigSHA256,
		&record.PackSHA256,
		&record.ManifestSHA256,
		&record.ConfigPath,
		&record.PackPath,
		&record.ManifestPath,
		&record.ObservedConfigSHA256,
		&record.ObservedPackID,
		&record.CreatedAt,
	)
	return record, err
}

func nextApplyGeneration(ctx context.Context, q queryer) (uint64, error) {
	var next uint64
	if err := q.QueryRowContext(ctx, `
		SELECT COALESCE(MAX(generation), 0) + 1
		FROM apply_records
	`).Scan(&next); err != nil {
		return 0, fmt.Errorf("read next apply generation: %w", err)
	}
	return next, nil
}

// NextApplyGeneration returns the next monotonically increasing apply
// generation.
func (s *Store) NextApplyGeneration(ctx context.Context) (uint64, error) {
	return nextApplyGeneration(ctx, s.db)
}

// InsertApplyRecord appends one immutable successful apply record.
func (s *Store) InsertApplyRecord(ctx context.Context, record ApplyRecord) (ApplyRecord, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ApplyRecord{}, fmt.Errorf("begin apply record insert: %w", err)
	}
	defer func() {
		_ = tx.Rollback()
	}()
	record, err = insertApplyRecordTx(ctx, tx, record)
	if err != nil {
		return ApplyRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return ApplyRecord{}, fmt.Errorf("commit apply record insert: %w", err)
	}
	return record, nil
}

func insertApplyRecordTx(
	ctx context.Context,
	tx *sql.Tx,
	record ApplyRecord,
) (ApplyRecord, error) {
	if record.ID == "" {
		return ApplyRecord{}, fmt.Errorf("%w: apply id is required", ErrInvalidInput)
	}
	if _, ok := validApplyTriggerKinds[record.TriggerKind]; !ok {
		return ApplyRecord{}, fmt.Errorf(
			"%w: unsupported apply trigger kind %q",
			ErrInvalidInput,
			record.TriggerKind,
		)
	}
	if record.Generation == 0 {
		generation, err := nextApplyGeneration(ctx, tx)
		if err != nil {
			return ApplyRecord{}, err
		}
		record.Generation = generation
	}
	if record.ConfigSHA256 == "" || record.PackSHA256 == "" ||
		record.ManifestSHA256 == "" || record.ConfigPath == "" ||
		record.PackPath == "" || record.ManifestPath == "" {
		return ApplyRecord{}, fmt.Errorf(
			"%w: apply record hashes and artifact paths are required",
			ErrInvalidInput,
		)
	}
	if record.CreatedAt == "" {
		record.CreatedAt = nowStoredTime()
	} else {
		normalized, err := normalizeStoredTime(record.CreatedAt)
		if err != nil {
			return ApplyRecord{}, err
		}
		record.CreatedAt = normalized
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`
		INSERT INTO apply_records (
			%s
		)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, applyRecordColumns),
		record.ID,
		record.Generation,
		record.TriggerKind,
		record.SiteID,
		record.ListenerID,
		record.SiteRevision,
		record.ConfigSHA256,
		record.PackSHA256,
		record.ManifestSHA256,
		record.ConfigPath,
		record.PackPath,
		record.ManifestPath,
		record.ObservedConfigSHA256,
		record.ObservedPackID,
		record.CreatedAt,
	); err != nil {
		if isUniqueViolation(err) {
			return ApplyRecord{}, fmt.Errorf(
				"%w: apply generation %d or id %q already exists",
				ErrConflict,
				record.Generation,
				record.ID,
			)
		}
		return ApplyRecord{}, fmt.Errorf("insert apply record: %w", err)
	}
	return record, nil
}

// LatestApplyRecord returns the newest successful apply record.
func (s *Store) LatestApplyRecord(ctx context.Context) (ApplyRecord, error) {
	record, err := scanApplyRecord(s.db.QueryRowContext(ctx, fmt.Sprintf(`
		SELECT %s
		FROM apply_records
		ORDER BY generation DESC
		LIMIT 1
	`, applyRecordColumns)))
	if errors.Is(err, sql.ErrNoRows) {
		return ApplyRecord{}, fmt.Errorf("%w: apply record", ErrNotFound)
	}
	if err != nil {
		return ApplyRecord{}, fmt.Errorf("get latest apply record: %w", err)
	}
	return record, nil
}

// ListApplyRecords returns newest-first apply records, bounded by limit.
func (s *Store) ListApplyRecords(ctx context.Context, limit int) ([]ApplyRecord, error) {
	if limit <= 0 {
		limit = defaultApplyListLimit
	}
	if limit > maxApplyListLimit {
		limit = maxApplyListLimit
	}
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT %s
		FROM apply_records
		ORDER BY generation DESC
		LIMIT ?
	`, applyRecordColumns), limit)
	if err != nil {
		return nil, fmt.Errorf("list apply records: %w", err)
	}
	defer rows.Close()

	records := make([]ApplyRecord, 0)
	for rows.Next() {
		record, err := scanApplyRecord(rows)
		if err != nil {
			return nil, fmt.Errorf("scan apply record: %w", err)
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list apply records: %w", err)
	}
	return records, nil
}
