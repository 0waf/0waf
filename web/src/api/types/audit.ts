/** One append-only audit log entry from `GET /api/v1/audit-logs`. */
export interface AuditLogEntry {
  id: number;
  ts: string;
  actor: string;
  action: string;
  resource_type: string;
  resource_id: string;
  request_id: string;
  client_ip: string;
  user_agent: string;
  result: string;
  error_code: string;
  before_hash: string;
  after_hash: string;
  /** Server-side redacted JSON detail; guests must not assume keys exist. */
  detail: unknown;
}

/** Query parameters accepted by `GET /api/v1/audit-logs`. */
export interface AuditQuery {
  action?: string;
  resource_type?: string;
  actor?: string;
  /** Inclusive RFC3339 lower bound. */
  from?: string;
  /** Inclusive RFC3339 upper bound. */
  to?: string;
  /** Opaque cursor from a previous page's `next_cursor`. */
  cursor?: string;
  /** 1–200; the control plane defaults to 50 when omitted. */
  limit?: number;
}

/** One newest-first page of audit logs from `GET /api/v1/audit-logs`. */
export interface AuditLogPage {
  audit_logs: AuditLogEntry[];
  /** Total matching audit entries across all pages (excluding cursor pagination). */
  total?: number;
  next_cursor?: string;
  has_more: boolean;
}

export type AuditExportFormat = 'csv' | 'jsonl';

/** Bounded export response from `GET /api/v1/audit-logs/export`. */
export interface AuditExportResult {
  format: AuditExportFormat;
  content: string;
  contentType: string;
  /** Filename parsed from `Content-Disposition`, or `audit-logs.<format>`. */
  filename: string;
}
