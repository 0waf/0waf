export type SyslogTransport = '' | 'udp' | 'tcp' | 'tls';
export type SyslogOpsLevel = 'debug' | 'info' | 'warn' | 'error';

export interface SyslogTLSConfig {
  server_name: string;
  ca_file: string;
  client_cert_file: string;
  client_key_file: string;
  insecure_skip_verify: boolean;
}

export interface SyslogOpsConfig {
  enabled: boolean;
  min_level: SyslogOpsLevel;
  wafd: boolean;
  nginx: boolean;
  entrypoint: boolean;
  nginx_log_file: string;
}

export interface SyslogSourcesConfig {
  events: boolean;
  audit: boolean;
  ops: SyslogOpsConfig;
}

export interface SyslogConfig {
  enabled: boolean;
  transport: SyslogTransport;
  address: string;
  facility: string;
  hostname: string;
  max_message_bytes: number;
  timeout: string;
  queue_capacity: number;
  queue_max_bytes: number;
  sources: SyslogSourcesConfig;
  tls: SyslogTLSConfig;
}

export interface SyslogLaneStatus {
  enabled: boolean;
  sent: number;
  failed: number;
  queue_dropped: number;
  oversized_dropped: number;
  queue_depth: number;
  queue_capacity: number;
  queue_bytes: number;
  queue_max_bytes: number;
}

export interface SyslogRuntimeStatus {
  available: boolean;
  enabled: boolean;
  connected: boolean;
  transport?: string;
  address?: string;
  config_sha256?: string;
  applied_at?: string;
  reconnects: number;
  last_error?: string;
  last_error_at?: string;
  tls_insecure_skip_verify?: boolean;
  lanes: {
    events: SyslogLaneStatus;
    audit: SyslogLaneStatus;
    ops: SyslogLaneStatus;
  };
  ingest_rejected: number;
  config_change_dropped: number;
}

export interface SyslogResponse {
  config: SyslogConfig;
  source: 'config' | 'override' | 'override_invalid' | string;
  has_override: boolean;
  override_error?: string;
  baseline: SyslogConfig;
  runtime: SyslogRuntimeStatus;
}

export interface SyslogTestResult {
  ok: boolean;
  tested_at: string;
}

export interface SyslogStatus {
  status: string;
  detail: string;
  configured: boolean;
  enabled: boolean;
  connected: boolean;
  has_override: boolean;
  dropped: number;
}
