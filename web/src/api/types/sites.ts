import type {
  PolicyDocument,
  SiteBlockLevel,
  SiteFailMode,
  SiteMode,
} from './policy';
import type { BlockPageOverride } from './blockPage';

/** Summary returned by `GET /api/v1/sites`. */
export interface Site {
  id: string;
  name: string;
  active_revision: number;
  config_sha256: string;
  mode: SiteMode;
  fail_mode: SiteFailMode;
  block_level: SiteBlockLevel;
  host?: string;
  /** Browser-openable address derived from the host and bound listener. */
  url?: string;
  created_at: string;
  updated_at: string;
}

export interface SiteUpstream {
  address: string;
  weight: number;
  enabled: boolean;
}

export interface SiteRequestHeader {
  name: string;
  value: string;
}

export type UpstreamAlgorithm = 'round_robin' | 'least_conn' | 'ip_hash' | 'hash';
export type UpstreamProtocol = 'http' | 'https';

export interface HealthCheck {
  max_fails?: number;
  fail_timeout?: string;
}

export interface SiteUpstreamPool {
  algorithm: UpstreamAlgorithm;
  hash_key?: string;
  health_check?: HealthCheck;
  protocol?: UpstreamProtocol;
  proxy_ssl_server_name?: boolean;
  proxy_ssl_verify?: boolean;
  proxy_ssl_name?: string;
  servers: SiteUpstream[];
}

export interface SiteWriteInput {
  name?: string;
  listener_ids: string[];
  host: string;
  upstream_host?: string;
  certificate_id?: string;
  custom_config?: string;
  request_headers?: SiteRequestHeader[];
  client_max_body_size?: number;
  block_page?: BlockPageOverride;
  upstream: SiteUpstreamPool;
  policy: PolicyDocument;
}

export interface CreateSiteInput extends SiteWriteInput {
  name: string;
}

/** Full site configuration returned by `GET /api/v1/sites/{id}` and writes. */
export interface SiteDetail extends Site {
  listener_ids: string[];
  host: string;
  upstream_host?: string;
  certificate_id?: string;
  custom_config?: string;
  request_headers?: SiteRequestHeader[];
  client_max_body_size?: number;
  block_page?: BlockPageOverride;
  upstream: SiteUpstreamPool;
  policy: PolicyDocument;
  restored_from_revision?: number;
}

/** Site detail plus the strong ETag from the response header. */
export interface SiteRecord extends SiteDetail {
  etag: string | null;
}

export interface SiteRevision {
  revision: number;
  sha256: string;
  created_at: string;
}

export interface SiteRevisionList {
  site_id: string;
  active_revision: number;
  revisions: SiteRevision[];
}

export interface SiteRevisionDetail {
  site_id: string;
  revision: number;
  active: boolean;
  sha256: string;
  created_at: string;
  listener_ids: string[];
  host: string;
  upstream_host?: string;
  certificate_id?: string;
  custom_config?: string;
  request_headers?: SiteRequestHeader[];
  client_max_body_size?: number;
  block_page?: BlockPageOverride;
  upstream: SiteUpstreamPool;
  policy: PolicyDocument;
}

export interface SiteNginxConfig {
  site_id: string;
  revision: number;
  filename: string;
  sha256: string;
  content: string;
}

export type ListenerProtocol = 'http' | 'https';

export interface Listener {
  id: string;
  bind_address: string;
  port: number;
  protocol: ListenerProtocol;
  http2: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateListenerInput {
  bind_address: string;
  port: number;
  protocol: ListenerProtocol;
  http2: boolean;
}

export type PatchListenerInput = Partial<CreateListenerInput>;

export interface ListenerRecord extends Listener {
  /** Strong ETag captured from the response header. */
  etag: string | null;
}
