export type RuleFeedSource = 'none' | 'feed' | 'offline';
export type RuleFeedChannel = '' | 'free' | 'subscription' | 'offline';
export type RuleFeedCheckStatus = '' | 'ok' | 'failed';

/** One retained applied rule snapshot returned by `GET /api/v1/rule-feed`. */
export interface RuleFeedHistoryEntry {
  id: string;
  sequence: number;
  ruleset_version: string;
  channel: RuleFeedChannel;
  source: RuleFeedSource;
  rule_count: number;
  package_sha256: string;
  applied_at: string;
  active: boolean;
}

/** Non-secret feed configuration, applied state, and recent history. */
export interface RuleFeedStatus {
  url: string;
  url_override: string;
  configured: boolean;
  has_token: boolean;
  token_masked: string;
  token_available: boolean;
  token_error?: string;
  public_key_configured: boolean;
  key_ids: string[];
  interval: string;
  allow_insecure: boolean;
  last_check_at: string;
  last_status: RuleFeedCheckStatus;
  last_error: string;
  last_error_at?: string;
  current_sequence: number;
  active_sequence: number;
  current_ruleset_version: string;
  accepted_ruleset_version?: string;
  source: RuleFeedSource;
  channel: RuleFeedChannel;
  last_applied_at: string;
  active_history_id?: string;
  subscription_hint?: string;
  history: RuleFeedHistoryEntry[];
}

/** `PUT /api/v1/rule-feed`; token is write-only and `""` clears it. */
export interface RuleFeedUpdateInput {
  url?: string;
  token?: string;
}

/** `POST /api/v1/rule-feed/check` response. */
export interface RuleFeedCheckResult {
  changed: boolean;
  sequence: number;
  ruleset_version: string;
  channel: RuleFeedChannel;
  source: RuleFeedSource;
  rule_count: number;
  history_id?: string;
  checked_at: string;
  subscription_hint?: string;
}

/** `POST /api/v1/rule-feed/rollback` request. */
export interface RuleFeedRollbackInput {
  history_id?: string;
  sequence?: number;
}

/** `POST /api/v1/rule-feed/rollback` response. */
export interface RuleFeedRollbackResult {
  restored: RuleFeedHistoryEntry;
  status: RuleFeedStatus;
}

/** Minimal rule package accepted by `PUT /api/v1/rule-catalog`. */
export interface RuleCatalogPackageRule {
  id: string;
  family: string;
  confidence: string;
  matcher: string;
  patterns: string[];
  requires: string | null;
  keys: string[];
  fields: string[];
  default_enabled: boolean;
}

export interface RuleCatalogPackage {
  schema_version: number;
  rules: RuleCatalogPackageRule[];
}

/** Runtime rule catalog summary returned by `GET`/`PUT /api/v1/rule-catalog`. */
export interface RuleCatalogSnapshot {
  schema_version: number;
  rule_count: number;
  ruleset_version: string;
  sha256: string;
  imported: boolean;
  package: RuleCatalogPackage;
}
