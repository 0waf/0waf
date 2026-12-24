import type { SyslogStatus } from './syslog';

export interface HealthResponse {
  status: string;
  service: string;
  role: string;
  time: string;
}

export interface StorageStatus {
  driver: string;
  status: string;
  journal_mode: string;
}

export interface PackStatus {
  format_version: number;
  status: string;
}

export interface DeployerStatus {
  transport: string;
  status: string;
  applying: boolean;
  detail?: string;
  /** Read-only drift summary from `/api/v1/system/status`. */
  drift: DeployerDriftSummary;
}

/** `in_sync`, `propagating`, `drifted`, or `unknown`; future server states stay visible. */
export interface DeployerDriftSummary {
  state: string;
  detail: string;
}

/** Full read-only drift inspection from `GET /api/v1/system/deployer`. */
export interface DeployerDrift extends DeployerDriftSummary {
  reason?: string;
  observed_config_sha256: string;
  observed_pack_id: string;
  active_apply_id: string;
  active_config_sha256: string;
  active_pack_sha256: string;
  checked_at: string;
}

export interface DeployerDetail {
  transport: string;
  status: string;
  applying: boolean;
  detail?: string;
  drift: DeployerDrift;
}

export interface PublishStatus {
  /** `automatic` when save-and-apply is wired, otherwise `unconfigured`. */
  status: string;
  artifacts_root?: string;
  applied: boolean;
  reloaded: boolean;
  detail: string;
}

export interface EventsStatus {
  /** `ok` when event queries are available, otherwise `unavailable`. */
  status: string;
  detail: string;
}

export interface AuthStatus {
  enabled: boolean;
  available: boolean;
  /** `disabled`, `unavailable`, or `enabled`. */
  status: string;
  detail: string;
}

export interface AuditStatus {
  available: boolean;
  status: string;
  detail: string;
}

export interface CertificateStatus {
  configured: boolean;
  available: boolean;
  materialization_configured: boolean;
  status: string;
  detail: string;
}

export interface SystemStatus {
  service: string;
  role: string;
  version: string;
  status: string;
  time: string;
  uptime_seconds: number;
  storage: StorageStatus;
  pack: PackStatus;
  deployer: DeployerStatus;
  events: EventsStatus;
  publish: PublishStatus;
  auth?: AuthStatus;
  audit?: AuditStatus;
  certificates: CertificateStatus;
  syslog?: SyslogStatus;
}

/** `GET /api/v1/auth/session` and `POST /api/v1/auth/login` response. */
export interface AuthSession {
  auth_enabled: boolean;
  authenticated: boolean;
  actor?: string;
  expires_at?: string;
  /** Present only when authenticated; kept in memory, never in storage. */
  csrf_token?: string;
}

/** `POST /api/v1/auth/login` request body. */
export interface LoginInput {
  username: string;
  password: string;
}

/** `GET /api/v1/auth/csrf` response. */
export interface CsrfResponse {
  csrf_token: string;
}

/** RFC 9457 `application/problem+json`. */
export interface Problem {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
}
