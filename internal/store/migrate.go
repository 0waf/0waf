package store

import (
	"context"
	"database/sql"
	"fmt"
)

type migration struct {
	version    int
	statements []string
}

func applyRecordsTableSQL() string {
	return fmt.Sprintf(`CREATE TABLE apply_records (
				id TEXT PRIMARY KEY,
				generation INTEGER NOT NULL UNIQUE CHECK (generation >= 1),
				trigger_kind TEXT NOT NULL
					CHECK (trigger_kind IN (%s)),
				site_id TEXT NOT NULL DEFAULT '',
				listener_id TEXT NOT NULL DEFAULT '',
				site_revision INTEGER NOT NULL DEFAULT 0 CHECK (site_revision >= 0),
				config_sha256 TEXT NOT NULL CHECK (config_sha256 <> ''),
				pack_sha256 TEXT NOT NULL CHECK (pack_sha256 <> ''),
				manifest_sha256 TEXT NOT NULL CHECK (manifest_sha256 <> ''),
				config_path TEXT NOT NULL CHECK (config_path <> ''),
				pack_path TEXT NOT NULL CHECK (pack_path <> ''),
				manifest_path TEXT NOT NULL CHECK (manifest_path <> ''),
				observed_config_sha256 TEXT NOT NULL DEFAULT '',
				observed_pack_id TEXT NOT NULL DEFAULT '',
				created_at TEXT NOT NULL
			)`, applyRecordKindsSQL())
}

func applyRecordsIndexSQL() string {
	return `CREATE INDEX apply_records_generation_idx
				ON apply_records (generation DESC)`
}

func applyRecordsTriggerSQL() []string {
	return []string{
		`CREATE TRIGGER apply_records_immutable_update
				BEFORE UPDATE ON apply_records
				BEGIN
					SELECT RAISE(ABORT, 'apply records are immutable');
				END`,
		`CREATE TRIGGER apply_records_immutable_delete
				BEFORE DELETE ON apply_records
				BEGIN
					SELECT RAISE(ABORT, 'apply records are immutable');
				END`,
	}
}

func applyRecordsCreateStatements() []string {
	statements := []string{
		applyRecordsTableSQL(),
		applyRecordsIndexSQL(),
	}
	return append(statements, applyRecordsTriggerSQL()...)
}

// Pre-release compatibility policy (see AGENTS.md): before the first release
// tag schema changes are folded into this single initial migration. There are
// no legacy data migrations to preserve.
var migrations = []migration{
	{
		version: 1,
		statements: append([]string{
			`CREATE TABLE sites (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL UNIQUE CHECK (name <> ''),
				active_revision INTEGER NOT NULL DEFAULT 0
					CHECK (active_revision >= 0),
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX sites_created_at_idx ON sites (created_at, id)`,

			`CREATE TABLE site_config_revisions (
				site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
				revision INTEGER NOT NULL CHECK (revision >= 1),
				config_json TEXT NOT NULL CHECK (config_json <> ''),
				sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
				created_at TEXT NOT NULL,
				PRIMARY KEY (site_id, revision)
			)`,
			`CREATE TRIGGER site_config_revisions_immutable_update
				BEFORE UPDATE ON site_config_revisions
				BEGIN
					SELECT RAISE(ABORT, 'site config revisions are immutable');
				END`,
			`CREATE TRIGGER site_config_revisions_immutable_delete
				BEFORE DELETE ON site_config_revisions
				WHEN EXISTS (SELECT 1 FROM sites WHERE id = OLD.site_id)
				BEGIN
					SELECT RAISE(ABORT, 'site config revisions are immutable');
				END`,

			`CREATE TABLE listeners (
				id TEXT PRIMARY KEY,
				bind_address TEXT NOT NULL,
				port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
				protocol TEXT NOT NULL CHECK (protocol IN ('http', 'https')),
				http2 INTEGER NOT NULL DEFAULT 0 CHECK (http2 IN (0, 1)),
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				UNIQUE (bind_address, port)
			)`,
			`CREATE INDEX listeners_created_at_idx ON listeners (created_at, id)`,

			`CREATE TABLE certificates (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL UNIQUE CHECK (name <> ''),
				common_name TEXT NOT NULL DEFAULT '',
				sans_json TEXT NOT NULL DEFAULT '{}',
				issuer TEXT NOT NULL DEFAULT '',
				serial TEXT NOT NULL DEFAULT '',
				not_before TEXT NOT NULL,
				not_after TEXT NOT NULL,
				fingerprint_sha256 TEXT NOT NULL
					CHECK (length(fingerprint_sha256) = 64),
				chain_length INTEGER NOT NULL
					CHECK (chain_length BETWEEN 1 AND 32),
				certificate_pem TEXT NOT NULL CHECK (certificate_pem <> ''),
				cert_sha256 TEXT NOT NULL CHECK (length(cert_sha256) = 64),
				private_key_ciphertext BLOB NOT NULL
					CHECK (length(private_key_ciphertext) > 0),
				encryption_nonce BLOB NOT NULL
					CHECK (length(encryption_nonce) = 12),
				encryption_key_fingerprint TEXT NOT NULL
					CHECK (length(encryption_key_fingerprint) = 64),
				encryption_key_version TEXT NOT NULL
					CHECK (encryption_key_version <> ''),
				materialized_dir TEXT NOT NULL CHECK (materialized_dir <> ''),
				certificate_path TEXT NOT NULL CHECK (certificate_path <> ''),
				key_path TEXT NOT NULL CHECK (key_path <> ''),
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX certificates_created_at_idx ON certificates (created_at, id)`,

			`CREATE TABLE certificate_api_key (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				key_hash TEXT NOT NULL CHECK (length(key_hash) = 64),
				updated_at TEXT NOT NULL
			)`,

			`CREATE TABLE admin_sessions (
				token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
				actor TEXT NOT NULL CHECK (actor <> ''),
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL,
				revoked_at TEXT,
				last_seen_at TEXT NOT NULL
			)`,
			`CREATE INDEX admin_sessions_expires_at_idx ON admin_sessions (expires_at)`,

			`CREATE TABLE login_rate_limits (
				client_key TEXT PRIMARY KEY CHECK (length(client_key) BETWEEN 1 AND 128),
				failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
				locked_until TEXT,
				updated_at TEXT NOT NULL
			)`,
			`CREATE INDEX login_rate_limits_locked_until_idx
				ON login_rate_limits (locked_until)`,

			`CREATE TABLE audit_logs (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				ts TEXT NOT NULL,
				actor TEXT NOT NULL CHECK (actor <> ''),
				action TEXT NOT NULL CHECK (action <> ''),
				resource_type TEXT NOT NULL DEFAULT '',
				resource_id TEXT NOT NULL DEFAULT '',
				request_id TEXT NOT NULL DEFAULT '',
				client_ip TEXT NOT NULL DEFAULT '',
				user_agent TEXT NOT NULL DEFAULT '',
				result TEXT NOT NULL CHECK (result IN ('success', 'failure')),
				error_code TEXT NOT NULL DEFAULT '',
				before_hash TEXT NOT NULL DEFAULT '',
				after_hash TEXT NOT NULL DEFAULT '',
				detail_json TEXT NOT NULL DEFAULT '{}'
			)`,
			`CREATE INDEX audit_logs_ts_idx ON audit_logs (ts DESC, id DESC)`,
			`CREATE INDEX audit_logs_action_idx
				ON audit_logs (action, ts DESC, id DESC)`,
			`CREATE INDEX audit_logs_resource_type_idx
				ON audit_logs (resource_type, ts DESC, id DESC)`,
			`CREATE INDEX audit_logs_actor_idx
				ON audit_logs (actor, ts DESC, id DESC)`,
			`CREATE TRIGGER audit_logs_immutable_update
				BEFORE UPDATE ON audit_logs
				BEGIN
					SELECT RAISE(ABORT, 'audit logs are immutable');
				END`,
			`CREATE TRIGGER audit_logs_immutable_delete
				BEFORE DELETE ON audit_logs
				BEGIN
					SELECT RAISE(ABORT, 'audit logs are immutable');
				END`,

			`CREATE TABLE rule_protection_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				config_json TEXT NOT NULL CHECK (config_json <> ''),
				sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
				updated_at TEXT NOT NULL
			)`,

			`CREATE TABLE block_page_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				config_json TEXT NOT NULL CHECK (config_json <> ''),
				sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
				updated_at TEXT NOT NULL
			)`,

			`CREATE TABLE runtime_rule_catalog (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				package_json TEXT NOT NULL CHECK (package_json <> ''),
				sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
				updated_at TEXT NOT NULL
			)`,

			`CREATE TABLE ban_rules (
				id TEXT PRIMARY KEY,
				scope TEXT NOT NULL CHECK (scope IN ('global', 'site')),
				site_id TEXT REFERENCES sites(id) ON DELETE CASCADE,
				cidr TEXT NOT NULL,
				note TEXT NOT NULL DEFAULT '',
				enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
				expires_at TEXT,
				created_at TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				CHECK ((scope = 'global' AND site_id IS NULL)
					OR (scope = 'site' AND site_id IS NOT NULL))
			)`,
			`CREATE UNIQUE INDEX ban_rules_global_cidr_idx
				ON ban_rules (cidr) WHERE scope = 'global'`,
			`CREATE UNIQUE INDEX ban_rules_site_cidr_idx
				ON ban_rules (site_id, cidr) WHERE scope = 'site'`,
			`CREATE INDEX ban_rules_site_idx ON ban_rules (site_id)`,

			`CREATE TABLE ban_policy (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
				threshold INTEGER NOT NULL CHECK (threshold BETWEEN 1 AND 100000),
				window_seconds INTEGER NOT NULL CHECK (window_seconds BETWEEN 1 AND 86400),
				tiers_json TEXT NOT NULL,
				ban_scope TEXT NOT NULL DEFAULT 'site'
					CHECK (ban_scope IN ('site', 'global')),
				updated_at TEXT NOT NULL
			)`,

			`CREATE TABLE ban_runtime_state (
				scope TEXT NOT NULL CHECK (scope IN ('global', 'site')),
				site_id TEXT NOT NULL DEFAULT '',
				ip TEXT NOT NULL,
				family INTEGER NOT NULL CHECK (family IN (4, 6)),
				day_key TEXT NOT NULL,
				daily_ban_count INTEGER NOT NULL DEFAULT 0 CHECK (daily_ban_count >= 0),
				tier_index INTEGER NOT NULL DEFAULT 0 CHECK (tier_index >= 0),
				ban_until_sec INTEGER NOT NULL DEFAULT 0,
				offense_window_start_sec INTEGER NOT NULL DEFAULT 0,
				offense_count INTEGER NOT NULL DEFAULT 0,
				last_trigger_sec INTEGER NOT NULL DEFAULT 0,
				updated_at TEXT NOT NULL,
				PRIMARY KEY (scope, site_id, ip, family)
			)`,
			`CREATE INDEX ban_runtime_state_ban_until_idx
				ON ban_runtime_state (ban_until_sec)`,

			`CREATE TABLE rule_feed_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				url_override TEXT NOT NULL DEFAULT '',
				token_ciphertext BLOB,
				token_nonce BLOB,
				token_masked TEXT NOT NULL DEFAULT '',
				token_key_fingerprint TEXT NOT NULL DEFAULT '',
				token_key_version TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL DEFAULT ''
			)`,

			`CREATE TABLE rule_feed_state (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				accepted_sequence INTEGER NOT NULL DEFAULT 0
					CHECK (accepted_sequence >= 0),
				active_sequence INTEGER NOT NULL DEFAULT 0
					CHECK (active_sequence >= 0),
				accepted_ruleset_version TEXT NOT NULL DEFAULT '',
				current_ruleset_version TEXT NOT NULL DEFAULT '',
				current_source TEXT NOT NULL DEFAULT 'none'
					CHECK (current_source IN ('none', 'feed', 'offline')),
				current_channel TEXT NOT NULL DEFAULT ''
					CHECK (current_channel IN ('', 'free', 'subscription', 'offline')),
				current_package_sha256 TEXT NOT NULL DEFAULT ''
					CHECK (current_package_sha256 = '' OR length(current_package_sha256) = 64),
				active_history_id TEXT NOT NULL DEFAULT '',
				last_check_at TEXT NOT NULL DEFAULT '',
				last_check_status TEXT NOT NULL DEFAULT ''
					CHECK (last_check_status IN ('', 'ok', 'failed')),
				last_error TEXT NOT NULL DEFAULT '',
				last_error_at TEXT NOT NULL DEFAULT '',
				last_applied_at TEXT NOT NULL DEFAULT '',
				subscription_hint TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL DEFAULT ''
			)`,

			`CREATE TABLE rule_feed_rules (
				rule_id TEXT PRIMARY KEY CHECK (rule_id <> ''),
				version INTEGER NOT NULL DEFAULT 0 CHECK (version >= 0),
				published_at TEXT NOT NULL DEFAULT '',
				free_at TEXT NOT NULL DEFAULT '',
				baseline_free INTEGER NOT NULL DEFAULT 0
					CHECK (baseline_free IN (0, 1)),
				deprecated INTEGER NOT NULL DEFAULT 0
					CHECK (deprecated IN (0, 1)),
				origin TEXT NOT NULL DEFAULT 'feed'
					CHECK (origin IN ('feed', 'offline')),
				updated_at TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX rule_feed_rules_version_idx
				ON rule_feed_rules (version DESC, rule_id)`,

			`CREATE TABLE rule_feed_history (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE CHECK (id <> ''),
				source TEXT NOT NULL CHECK (source IN ('feed', 'offline')),
				channel TEXT NOT NULL
					CHECK (channel IN ('free', 'subscription', 'offline')),
				feed_sequence INTEGER NOT NULL DEFAULT 0
					CHECK (feed_sequence >= 0),
				published_at TEXT NOT NULL DEFAULT '',
				feed_ruleset_version TEXT NOT NULL DEFAULT '',
				ruleset_version TEXT NOT NULL DEFAULT '',
				package_sha256 TEXT NOT NULL CHECK (length(package_sha256) = 64),
				package_json TEXT NOT NULL CHECK (package_json <> ''),
				metadata_json TEXT NOT NULL CHECK (metadata_json <> ''),
				signed_envelope TEXT NOT NULL DEFAULT '',
				rule_count INTEGER NOT NULL DEFAULT 0 CHECK (rule_count >= 0),
				applied_at TEXT NOT NULL CHECK (applied_at <> '')
			)`,
			`CREATE INDEX rule_feed_history_applied_idx
				ON rule_feed_history (seq DESC)`,
			`CREATE TRIGGER rule_feed_history_immutable_update
				BEFORE UPDATE ON rule_feed_history
				BEGIN
					SELECT RAISE(ABORT, 'rule feed history is immutable');
				END`,
		}, applyRecordsCreateStatements()...),
	},
	{
		version: 2,
		statements: []string{
			`ALTER TABLE login_rate_limits
				ADD COLUMN pending_attempts INTEGER NOT NULL DEFAULT 0
				CHECK (pending_attempts >= 0)`,
		},
	},
	{
		version: 3,
		statements: []string{
			`CREATE TABLE audit_logs_retention_guard (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				pruning INTEGER NOT NULL DEFAULT 0 CHECK (pruning IN (0, 1))
			)`,
			`INSERT INTO audit_logs_retention_guard (id, pruning) VALUES (1, 0)`,
			`DROP TRIGGER IF EXISTS audit_logs_immutable_delete`,
			`CREATE TRIGGER audit_logs_immutable_delete
				BEFORE DELETE ON audit_logs
				WHEN COALESCE((
					SELECT pruning FROM audit_logs_retention_guard WHERE id = 1
				), 0) = 0
				BEGIN
					SELECT RAISE(ABORT, 'audit logs are immutable');
				END`,
		},
	},
	{
		version: 4,
		statements: []string{
			`CREATE TABLE syslog_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				config_json TEXT NOT NULL CHECK (config_json <> ''),
				sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
				updated_at TEXT NOT NULL
			)`,
		},
	},
	{
		version: 5,
		statements: []string{
			`CREATE TABLE event_retention_config (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				retention_days INTEGER NOT NULL CHECK (retention_days >= 0),
				archive_retention_days INTEGER NOT NULL
					CHECK (archive_retention_days >= 0),
				updated_at TEXT NOT NULL
			)`,
		},
	},
	{
		version: 6,
		statements: []string{
			`CREATE TABLE traffic_buckets (
				bucket_start_unix INTEGER PRIMARY KEY
					CHECK (bucket_start_unix >= 0 AND bucket_start_unix % 60 = 0),
				requests INTEGER NOT NULL DEFAULT 0 CHECK (requests >= 0),
				blocked INTEGER NOT NULL DEFAULT 0 CHECK (blocked >= 0),
				observed INTEGER NOT NULL DEFAULT 0 CHECK (observed >= 0),
				allowed INTEGER NOT NULL DEFAULT 0 CHECK (allowed >= 0),
				samples INTEGER NOT NULL DEFAULT 0 CHECK (samples >= 0)
			)`,
			`CREATE TABLE traffic_sampler_state (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				first_success_at TEXT NOT NULL DEFAULT '',
				last_sample_at TEXT NOT NULL DEFAULT '',
				last_success_at TEXT NOT NULL DEFAULT '',
				last_error TEXT NOT NULL DEFAULT ''
					CHECK (length(last_error) <= 512),
				consecutive_failures INTEGER NOT NULL DEFAULT 0
					CHECK (consecutive_failures >= 0),
				updated_at TEXT NOT NULL DEFAULT ''
			)`,
		},
	},
}

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at TEXT NOT NULL
		)
	`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	var current int
	if err := db.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
	).Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}

	latest := 0
	if len(migrations) > 0 {
		latest = migrations[len(migrations)-1].version
	}
	if current > latest {
		return fmt.Errorf("database schema version %d is newer than supported version %d", current, latest)
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		if err := applyMigration(ctx, db, m); err != nil {
			return err
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration %d: %w", m.version, err)
	}
	defer func() {
		_ = tx.Rollback()
	}()

	for _, stmt := range m.statements {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply migration %d: %w", m.version, err)
		}
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
		m.version, nowStoredTime(),
	); err != nil {
		return fmt.Errorf("record migration %d: %w", m.version, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration %d: %w", m.version, err)
	}
	return nil
}
