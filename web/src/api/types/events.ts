export type EventAction = 'allow' | 'block';

export type EventConfidence = 'high' | 'medium' | 'low';

/** Query parameters accepted by `GET /api/v1/events`. */
export interface EventQuery {
  site_id?: string;
  /** Inclusive RFC3339 lower bound. */
  from?: string;
  /** Exclusive RFC3339 upper bound. */
  to?: string;
  action?: EventAction | string;
  rule_id?: string;
  event_type?: string;
  event_id?: string;
  /** Lowercase event stage token (max 64 bytes: [a-z0-9_.-]). */
  stage?: string;
  /** Lowercase event family token (max 64 bytes: [a-z0-9_.-]). */
  family?: string;
  /** IPv4 or IPv6 literal matched against trusted_client_ip. */
  client_ip?: string;
  /** Exact request_id (max 128 bytes safe identifier). */
  request_id?: string;
  /** Opaque cursor from a previous page's `next_cursor`. */
  cursor?: string;
  /** 1–200; the control plane defaults to 50 when omitted. */
  limit?: number;
}

/** `GET /api/v1/sites/{site_id}/events` does not accept a site_id query. */
export type SiteEventQuery = Omit<EventQuery, 'site_id'>;

export interface WafEventHit {
  rule_id?: string;
  /** Human-readable rule name resolved by the control plane when available. */
  rule_name?: string;
  family?: string;
  confidence?: EventConfidence | string;
  field?: string;
  stage?: string;
  decode_path?: string[];
  /** Byte/character offset where the match starts in the decoded field. */
  offset?: number;
  /** Bounded, redacted excerpt around the match for operator inspection. */
  matched_text?: string;
}

export interface WafEventRequestHeader {
  name: string;
  value: string;
}

/**
 * Safe request context captured for an event. Sensitive headers such as
 * Authorization and Cookie are never present; credentials in query/body are
 * redacted by logd before persistence and are returned already redacted.
 */
export interface WafEventRequest {
  scheme?: string;
  http_version?: string;
  method?: string;
  host?: string;
  path?: string;
  query?: string;
  user_agent?: string;
  referer?: string;
  content_type?: string;
  content_length?: number;
  client_ip?: string;
  country?: string;
  headers?: WafEventRequestHeader[];
  body_excerpt?: string;
  body_bytes?: number;
  body_truncated?: boolean;
  truncated?: boolean;
}

/** One schema version 1 event returned by the read-only Go event API. */
export interface WafEvent {
  schema_version: number;
  event_id: string;
  ts: string;
  event_type?: string;
  request_id?: string;
  site_id: string;
  exception_id?: string;
  policy_revision?: number;
  pack_id?: string;
  host?: string;
  method?: string;
  path?: string;
  trusted_client_ip?: string;
  country?: string;
  action: EventAction | string;
  would_block?: boolean;
  status?: number;
  stage?: string;
  rule_set?: string;
  rule_id?: string;
  family?: string;
  field?: string;
  field_offset?: number;
  confidence?: EventConfidence | string;
  decode_path?: string[];
  bytes_inspected?: number;
  window_seconds?: number;
  window_hits?: number;
  body_window_bytes?: number;
  body_overlap_bytes?: number;
  body_mode?: string;
  stream_forward?: boolean;
  bytes_forwarded_before_block?: number;
  hits_truncated?: number;
  hits?: WafEventHit[];
  decision_reason?: string;
  /** Structured safe request details captured for this event. */
  request?: WafEventRequest;
  /** Optional server-side display name enrichment. */
  site_name?: string;
  /** Optional primary rule display name enrichment. */
  rule_name?: string;
}

export interface EventFeedbackHit {
  rule_id?: string;
  family?: string;
  confidence?: string;
  field?: string;
  stage?: string;
  decode_path?: string[];
  offset?: number;
  matched_text?: string;
}

export interface EventFeedbackPayload {
  schema_version: number;
  waf_version: string;
  pack_id?: string;
  rule_set?: string;
  event_type?: string;
  action: string;
  would_block?: boolean;
  status?: number;
  stage?: string;
  rule_id?: string;
  family?: string;
  field?: string;
  confidence?: string;
  decode_path?: string[];
  field_offset?: number;
  hits?: EventFeedbackHit[];
  request: {
    method?: string;
    path?: string;
    query?: string;
    body_excerpt?: string;
    body_bytes?: number;
    body_truncated?: boolean;
    truncated?: boolean;
  };
  body: {
    mode?: string;
    window_bytes?: number;
    overlap_bytes?: number;
    stream_forward?: boolean;
  };
  contact_email?: string;
}

export interface EventFeedbackPreview {
  payload: EventFeedbackPayload;
  preview_digest: string;
  destination: string;
  host_removed: boolean;
}

export interface EventFeedbackResult {
  id: string;
  received_at: string;
}

/** One newest-first page of events from `GET /api/v1/events`. */
export interface EventPage {
  events: WafEvent[];
  /** Total matching events across all pages (excluding cursor pagination). */
  total?: number;
  next_cursor?: string;
  has_more: boolean;
}

export interface RuleDisplayFamily {
  id: string;
  name: string;
}

export interface RuleDisplayCommon {
  id: string;
  name: string;
  family: string;
  family_name: string;
  description?: string;
}

export interface RuleDisplayVuln {
  id: string;
  name: string;
  family: string;
  family_name: string;
  confidence?: string;
  matcher?: string;
  fields?: string[];
  default_enabled?: boolean;
  pattern_preview?: string;
}

/** Read-only rule display metadata returned by `GET /api/v1/rules`. */
export interface RuleCatalog {
  common: RuleDisplayCommon[];
  vuln: RuleDisplayVuln[];
  families: RuleDisplayFamily[];
}

export type EventExportFormat = 'csv' | 'jsonl';

/** Bounded export response from `GET /api/v1/events/export`. */
export interface EventExportResult {
  format: EventExportFormat;
  content: string;
  contentType: string;
  /** Filename parsed from `Content-Disposition`, or `waf-events.<format>`. */
  filename: string;
}

export type EventStatsBucketSize = 'hour' | 'day';

/** Query parameters accepted by `GET /api/v1/events/stats`. */
export interface EventStatsQuery {
  /** RFC3339 lower bound; defaults to to-24h. */
  from?: string;
  /** RFC3339 exclusive upper bound; defaults to server now. */
  to?: string;
  /** UTC bucket size; defaults to hour. */
  bucket?: EventStatsBucketSize;
}

export interface EventStatsCount {
  key: string;
  count: number;
}

export interface EventStatsBucket {
  /** UTC-aligned bucket start (RFC3339). */
  start: string;
  total: number;
  blocked: number;
  observed: number;
  allowed: number;
  would_block: number;
}

/** Per-site aggregate in `GET /api/v1/events/stats` (top 10 by event count). */
export interface EventSiteStatsCount {
  key: string;
  total: number;
  blocked: number;
  observed: number;
  allowed: number;
  would_block: number;
}

/** Totals for the equal-length window immediately before an event stats query. */
export interface EventStatsPrevious {
  from: string;
  to: string;
  total_events: number;
  blocked: number;
  observed: number;
  allowed: number;
  would_block: number;
}

/**
 * Event-based summary derived from stored WAF events, not total NGINX
 * traffic. `metric_source` and `notice` make that scope explicit.
 */
export interface EventStats {
  from: string;
  to: string;
  bucket: EventStatsBucketSize | string;
  metric_source?: string;
  notice?: string;
  total_events: number;
  blocked: number;
  observed: number;
  allowed: number;
  would_block: number;
  by_stage: EventStatsCount[];
  by_family: EventStatsCount[];
  top_rules: EventStatsCount[];
  buckets: EventStatsBucket[];
  /** Present on current backends; optional for backward-compatible fixtures. */
  previous?: EventStatsPrevious;
  /** Top 10 sites by recorded events; present on current backends. */
  by_site?: EventSiteStatsCount[];
}

/** One persisted per-site/per-UTC-day JSONL.zst attack-log archive. */
export interface EventArchiveFile {
  site_id: string;
  /** UTC date in YYYY-MM-DD form. */
  date: string;
  filename: string;
  size_bytes: number;
  modified_at: string;
}

/** Query parameters accepted by `GET /api/v1/events/archives`. */
export interface EventArchiveQuery {
  site_id?: string;
  /** 1-based page number; defaults to 1. */
  page?: number;
  /** 1–100; server defaults to 20. */
  limit?: number;
}

/** One page of archive files from `GET /api/v1/events/archives`. */
export interface EventArchivePage {
  files: EventArchiveFile[];
  page: number;
  limit: number;
  total: number;
  has_more: boolean;
}

/** Downloaded archive blob returned by `GET /api/v1/events/archives/{site}/{file}`. */
export interface EventArchiveDownload {
  filename: string;
  contentType: string;
  content: Blob;
}

/** Runtime-configurable attack-log retention settings. */
export interface EventRetentionConfig {
  retention_days: number;
  archive_retention_days: number;
}

export interface EventRetentionRuntime {
  available: boolean;
  retention_days: number;
  archive_retention_days: number;
  last_error?: string;
}

/** `GET/PUT/DELETE /api/v1/events/retention` response. */
export interface EventRetentionResponse {
  config: EventRetentionConfig;
  source: 'config' | 'override' | 'override_invalid' | string;
  has_override: boolean;
  override_error?: string;
  updated_at?: string;
  baseline: EventRetentionConfig;
  runtime: EventRetentionRuntime;
}
