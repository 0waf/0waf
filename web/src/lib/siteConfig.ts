import type {
  BlockPageOverride,
  CreateSiteInput,
  HealthCheck,
  Listener,
  PolicyDocument,
  SiteRequestHeader,
  SiteDetail,
  SiteUpstream,
  SiteUpstreamPool,
  SiteWriteInput,
  UpstreamAlgorithm,
  UpstreamProtocol,
} from '../api/types';
import {
  blockPageOverrideDraftFrom,
  blockPageOverrideFingerprint,
  emptyBlockPageOverrideDraft,
  validateBlockPageOverrideDraft,
  type BlockPageDraftValidation,
  type BlockPageOverrideDraft,
} from './blockPage';
import {
  DEFAULT_UPSTREAM_WEIGHT,
  MAX_HEALTH_MAX_FAILS,
  MAX_UPSTREAM_WEIGHT,
  UPSTREAM_ALGORITHMS,
  certificateIDError,
  isValidFailTimeout,
  isValidHashKey,
  normalizeSiteHost,
  normalizeUpstreamAddress,
  normalizeUpstreamHost,
  parseMaxFails,
  parseWeight,
} from './resources';
import {
  defaultPolicyDocument,
  normalizePolicyDocument,
  policyForWrite,
  stableStringify,
  validatePolicyForEditing,
  type PolicyEditingValidation,
} from './policy';
import { normalizeCustomConfig, validateCustomConfig } from './customConfig';
import {
  DEFAULT_REQUEST_HEADERS,
  MAX_CLIENT_MAX_BODY_SIZE_BYTES,
  MAX_REQUEST_HEADERS,
  MAX_REQUEST_HEADERS_TOTAL_BYTES,
  MAX_REQUEST_HEADER_NAME_BYTES,
  MAX_REQUEST_HEADER_VALUE_BYTES,
  RESERVED_REQUEST_HEADERS,
  cloneDefaultRequestHeaders,
  isValidRequestHeaderName,
  utf8ByteLength,
} from './requestHeaders';

export interface SiteRequestHeaderDraft {
  key: string;
  name: string;
  value: string;
}

export interface SiteRequestHeaderRowErrors {
  name?: string;
  value?: string;
}

export interface SiteServerDraft {
  key: string;
  address: string;
  weight: string;
  enabled: boolean;
}

export interface SiteUpstreamDraft {
  algorithm: UpstreamAlgorithm;
  hash_key: string;
  protocol: UpstreamProtocol;
  proxy_ssl_server_name: boolean;
  proxy_ssl_verify: boolean;
  proxy_ssl_name: string;
  health_enabled: boolean;
  max_fails: string;
  fail_timeout: string;
  servers: SiteServerDraft[];
}

export interface SiteConfigForm {
  name: string;
  listener_ids: string[];
  host: string;
  upstream_host: string;
  certificate_id: string;
  custom_config: string;
  request_headers: SiteRequestHeaderDraft[];
  client_max_body_size: string;
  block_page: BlockPageOverrideDraft;
  upstream: SiteUpstreamDraft;
  policy: PolicyDocument;
}

export interface SiteUpstreamValidation {
  algorithm?: string;
  hash_key?: string;
  protocol?: string;
  proxy_ssl_name?: string;
  max_fails?: string;
  fail_timeout?: string;
  health_check?: string;
  servers?: string;
}

export interface SiteConfigValidation {
  valid: boolean;
  nameError?: string;
  listenerError?: string;
  hostError?: string;
  upstreamHostError?: string;
  certificateError?: string;
  customConfigError?: string;
  requestHeadersError?: string;
  requestHeaderErrors: Record<string, SiteRequestHeaderRowErrors>;
  clientMaxBodySizeError?: string;
  upstreamErrors: SiteUpstreamValidation;
  serverErrors: Record<string, Record<string, string>>;
  policy: PolicyEditingValidation;
  blockPage: BlockPageDraftValidation<BlockPageOverride>;
  hasHTTPSListener: boolean;
  input: CreateSiteInput | null;
}

let draftKeyCounter = 1;

export function nextDraftKey(prefix: string): string {
  const key = `${prefix}-${draftKeyCounter}`;
  draftKeyCounter += 1;
  return key;
}

export function emptyServerDraft(seed: Partial<SiteServerDraft> = {}): SiteServerDraft {
  return {
    key: nextDraftKey('server'),
    address: seed.address ?? '',
    weight: seed.weight ?? String(DEFAULT_UPSTREAM_WEIGHT),
    enabled: seed.enabled ?? true,
  };
}

export function emptyRequestHeaderDraft(
  seed: Partial<SiteRequestHeader> = {},
): SiteRequestHeaderDraft {
  return {
    key: nextDraftKey('header'),
    name: seed.name ?? '',
    value: seed.value ?? '',
  };
}

export function defaultRequestHeaderDrafts(): SiteRequestHeaderDraft[] {
  return cloneDefaultRequestHeaders().map((header) => emptyRequestHeaderDraft(header));
}

export function emptyUpstreamDraft(): SiteUpstreamDraft {
  return {
    algorithm: 'round_robin',
    hash_key: '',
    protocol: 'http',
    proxy_ssl_server_name: true,
    proxy_ssl_verify: true,
    proxy_ssl_name: '',
    health_enabled: false,
    max_fails: '0',
    fail_timeout: '',
    servers: [emptyServerDraft()],
  };
}

export function defaultSiteConfigForm(
  listeners: Listener[] = [],
  defaultPolicy?: unknown,
): SiteConfigForm {
  const policy = defaultPolicy === undefined
    ? defaultPolicyDocument()
    : normalizePolicyDocument(defaultPolicy);
  return {
    name: '',
    listener_ids: listeners.length > 0 ? [listeners[0].id] : [],
    host: '',
    upstream_host: '',
    certificate_id: '',
    custom_config: '',
    request_headers: defaultRequestHeaderDrafts(),
    client_max_body_size: String(policy.waf.body.stream_limit),
    block_page: emptyBlockPageOverrideDraft(),
    upstream: emptyUpstreamDraft(),
    policy,
  };
}

export function siteConfigFormFromDetail(detail: SiteDetail): SiteConfigForm {
  const upstream = detail.upstream;
  const headers = detail.request_headers ?? DEFAULT_REQUEST_HEADERS;
  return {
    name: detail.name,
    listener_ids: [...detail.listener_ids],
    host: detail.host,
    upstream_host: detail.upstream_host ?? '',
    certificate_id: detail.certificate_id ?? '',
    custom_config: detail.custom_config ?? '',
    request_headers: headers.map((header) => emptyRequestHeaderDraft(header)),
    client_max_body_size: String(
      detail.client_max_body_size ?? detail.policy.waf.body.stream_limit,
    ),
    block_page: blockPageOverrideDraftFrom(detail.block_page),
    upstream: {
      algorithm: upstream?.algorithm ?? 'round_robin',
      hash_key: upstream?.hash_key ?? '',
      protocol: upstream?.protocol === 'https' ? 'https' : 'http',
      proxy_ssl_server_name: upstream?.proxy_ssl_server_name ?? true,
      proxy_ssl_verify: upstream?.proxy_ssl_verify ?? true,
      proxy_ssl_name: upstream?.proxy_ssl_name ?? '',
      health_enabled: Boolean(upstream?.health_check),
      max_fails: String(upstream?.health_check?.max_fails ?? 0),
      fail_timeout: upstream?.health_check?.fail_timeout ?? '',
      servers: upstream?.servers?.length
        ? upstream.servers.map((server) => emptyServerDraft({
            address: server.address,
            weight: String(server.weight),
            enabled: server.enabled,
          }))
        : [emptyServerDraft()],
    },
    policy: normalizePolicyDocument(detail.policy),
  };
}

export function siteWriteInputFromDetail(
  detail: Pick<
    SiteDetail,
    | 'listener_ids'
    | 'host'
    | 'upstream_host'
    | 'certificate_id'
    | 'custom_config'
    | 'request_headers'
    | 'client_max_body_size'
    | 'block_page'
    | 'upstream'
    | 'policy'
  >,
  patch: Partial<SiteWriteInput> = {},
): SiteWriteInput {
  return {
    listener_ids: [...detail.listener_ids],
    host: detail.host,
    ...(detail.upstream_host ? { upstream_host: detail.upstream_host } : {}),
    ...(detail.certificate_id
      ? { certificate_id: detail.certificate_id }
      : {}),
    ...(detail.custom_config
      ? { custom_config: detail.custom_config }
      : {}),
    ...(detail.request_headers !== undefined
      ? { request_headers: detail.request_headers }
      : {}),
    ...(detail.client_max_body_size !== undefined
      ? { client_max_body_size: detail.client_max_body_size }
      : {}),
    ...(detail.block_page
      ? {
          block_page: validateBlockPageOverrideDraft(
            blockPageOverrideDraftFrom(detail.block_page),
          ).value,
        }
      : {}),
    upstream: detail.upstream,
    policy: detail.policy,
    ...patch,
  };
}

export function cloneSiteConfigForm(form: SiteConfigForm): SiteConfigForm {
  return JSON.parse(JSON.stringify(form)) as SiteConfigForm;
}

interface NormalizedUpstreamDraft {
  hashKey: string;
  proxySSLName: string;
  proxySSLNameFingerprint: string;
  proxySSLServerName: boolean;
  proxySSLVerify: boolean;
  healthEnabled: boolean;
  maxFailsRaw: string;
  failTimeout: string;
  healthCheck: HealthCheck | undefined;
  rawServers: Array<{ address: string; weight: string; enabled: boolean }>;
  servers: SiteUpstream[];
  upstreamErrors: SiteUpstreamValidation;
  serverErrors: Record<string, Record<string, string>>;
}

function normalizeUpstreamDraft(
  upstream: SiteUpstreamDraft,
): NormalizedUpstreamDraft {
  const upstreamErrors: SiteUpstreamValidation = {};
  const serverErrors: Record<string, Record<string, string>> = {};
  const knownAlgorithm = UPSTREAM_ALGORITHMS.some(
    (item) => item.value === upstream.algorithm,
  );
  if (!knownAlgorithm) {
    upstreamErrors.algorithm = '请选择有效的负载均衡算法。';
  }
  const hashKey = upstream.algorithm === 'hash' ? upstream.hash_key.trim() : '';
  if (upstream.algorithm === 'hash' && !isValidHashKey(hashKey)) {
    upstreamErrors.hash_key = '按变量哈希时请填写变量名，例如 $request_uri。';
  }
  if (upstream.protocol !== 'http' && upstream.protocol !== 'https') {
    upstreamErrors.protocol = '请选择有效的回源协议。';
  }
  const proxySSLNameRaw = upstream.protocol === 'https'
    ? upstream.proxy_ssl_name.trim()
    : '';
  const normalizedProxySSLName = proxySSLNameRaw
    ? normalizeSiteHost(proxySSLNameRaw) ?? ''
    : '';
  if (upstream.protocol === 'https' && proxySSLNameRaw && !normalizedProxySSLName) {
    upstreamErrors.proxy_ssl_name = 'SSL Name 必须是域名或 IP，不能包含端口。';
  }

  const healthEnabled = upstream.health_enabled;
  const maxFailsRaw = healthEnabled ? upstream.max_fails.trim() : '0';
  const failTimeout = healthEnabled ? upstream.fail_timeout.trim() : '';
  let maxFails: number | null = null;
  let healthCheck: HealthCheck | undefined;
  if (healthEnabled) {
    maxFails = parseMaxFails(upstream.max_fails);
    if (maxFails === null) {
      upstreamErrors.max_fails = `失败次数必须为 0-${MAX_HEALTH_MAX_FAILS} 的整数。`;
    }
    if (failTimeout && !isValidFailTimeout(failTimeout)) {
      upstreamErrors.fail_timeout = '失败超时必须是正整数，可带 ms/s/m/h/d/w/M/y 单位，例如 10s。';
    }
    if (maxFails === 0 && !failTimeout) {
      upstreamErrors.health_check = '启用健康检查时，失败次数与失败超时至少填写一项。';
    }
    if (
      upstreamErrors.max_fails === undefined
      && upstreamErrors.fail_timeout === undefined
      && upstreamErrors.health_check === undefined
    ) {
      healthCheck = {
        max_fails: maxFails ?? 0,
        fail_timeout: failTimeout,
      };
    }
  }

  if (upstream.servers.length === 0) {
    upstreamErrors.servers = '上游至少需要一台服务器。';
  }
  const seenAddresses = new Set<string>();
  const rawServers: Array<{ address: string; weight: string; enabled: boolean }> = [];
  const servers: SiteUpstream[] = [];
  let enabledCount = 0;
  for (const server of upstream.servers) {
    const fieldErrors: Record<string, string> = {};
    rawServers.push({
      address: server.address.trim(),
      weight: server.weight.trim(),
      enabled: server.enabled,
    });
    const address = normalizeUpstreamAddress(server.address);
    if (!address) {
      fieldErrors.address = '地址必须为 host:port；IPv6 使用 [地址]:端口形式。';
    } else if (seenAddresses.has(address)) {
      fieldErrors.address = '同一站点内不能重复地址。';
    } else {
      seenAddresses.add(address);
    }
    const weight = parseWeight(server.weight);
    if (weight === null) {
      fieldErrors.weight = `权重必须为 1-${MAX_UPSTREAM_WEIGHT} 的整数。`;
    }
    if (server.enabled) enabledCount += 1;
    if (Object.keys(fieldErrors).length > 0) {
      serverErrors[server.key] = fieldErrors;
    }
    servers.push({
      address: address ?? server.address.trim(),
      weight: weight ?? DEFAULT_UPSTREAM_WEIGHT,
      enabled: server.enabled,
    });
  }
  if (upstream.servers.length > 0 && enabledCount === 0) {
    upstreamErrors.servers = '至少启用一台上游服务器。';
  }

  return {
    hashKey,
    proxySSLName: normalizedProxySSLName,
    proxySSLNameFingerprint:
      normalizedProxySSLName || proxySSLNameRaw.toLowerCase(),
    proxySSLServerName:
      upstream.protocol === 'https' ? upstream.proxy_ssl_server_name : true,
    proxySSLVerify:
      upstream.protocol === 'https' ? upstream.proxy_ssl_verify : true,
    healthEnabled,
    maxFailsRaw,
    failTimeout,
    healthCheck,
    rawServers,
    servers,
    upstreamErrors,
    serverErrors,
  };
}

export function siteConfigFormFingerprint(
  form: SiteConfigForm,
  includeName: boolean,
): string {
  const listeners = [...form.listener_ids].sort();
  const normalizedUpstream = normalizeUpstreamDraft(form.upstream);
  return stableStringify({
    name: includeName ? form.name.trim() : undefined,
    listener_ids: listeners,
    host: form.host.trim().toLowerCase(),
    upstream_host: form.upstream_host.trim().toLowerCase(),
    certificate_id: form.certificate_id.trim(),
    custom_config: normalizeCustomConfig(form.custom_config),
    request_headers: form.request_headers.map((header) => ({
      name: header.name.trim(),
      value: header.value.trim(),
    })),
    client_max_body_size: form.client_max_body_size.trim(),
    block_page: blockPageOverrideFingerprint(form.block_page),
    upstream: {
      algorithm: form.upstream.algorithm,
      hash_key: normalizedUpstream.hashKey,
      protocol: form.upstream.protocol,
      proxy_ssl_server_name: normalizedUpstream.proxySSLServerName,
      proxy_ssl_verify: normalizedUpstream.proxySSLVerify,
      proxy_ssl_name: normalizedUpstream.proxySSLNameFingerprint,
      health_enabled: normalizedUpstream.healthEnabled,
      max_fails: normalizedUpstream.maxFailsRaw,
      fail_timeout: normalizedUpstream.failTimeout,
      servers: normalizedUpstream.rawServers,
    },
    policy: form.policy,
  });
}

function validateRequestHeaderRows(
  rows: SiteRequestHeaderDraft[],
): {
  error?: string;
  rowErrors: Record<string, SiteRequestHeaderRowErrors>;
} {
  const rowErrors: Record<string, SiteRequestHeaderRowErrors> = {};
  const seenNames = new Map<string, string[]>();
  let totalBytes = 0;
  for (const row of rows) {
    const errors: SiteRequestHeaderRowErrors = {};
    const name = row.name.trim();
    const value = row.value.trim();
    if (!name) {
      errors.name = '请求头名称不能为空。';
    } else if (utf8ByteLength(name) > MAX_REQUEST_HEADER_NAME_BYTES) {
      errors.name = `请求头名称不能超过 ${MAX_REQUEST_HEADER_NAME_BYTES} 字节。`;
    } else if (!isValidRequestHeaderName(name)) {
      errors.name = '请求头名称包含非法字符。';
    } else if (RESERVED_REQUEST_HEADERS.has(name.toLowerCase())) {
      errors.name = '该请求头为系统保留，不能覆盖。';
    } else {
      const lower = name.toLowerCase();
      const keys = seenNames.get(lower) ?? [];
      keys.push(row.key);
      seenNames.set(lower, keys);
    }
    if (utf8ByteLength(value) > MAX_REQUEST_HEADER_VALUE_BYTES) {
      errors.value = `请求头值不能超过 ${MAX_REQUEST_HEADER_VALUE_BYTES} 字节。`;
    } else {
      for (let index = 0; index < value.length; index += 1) {
        const code = value.charCodeAt(index);
        if (code < 0x20 || code === 0x7f) {
          errors.value = '请求头值不能包含控制字符。';
          break;
        }
      }
    }
    totalBytes += utf8ByteLength(name) + utf8ByteLength(value);
    if (Object.keys(errors).length > 0) {
      rowErrors[row.key] = errors;
    }
  }
  for (const keys of seenNames.values()) {
    if (keys.length <= 1) continue;
    for (const key of keys) {
      rowErrors[key] = { ...rowErrors[key], name: '请求头名称不能重复。' };
    }
  }
  let error: string | undefined;
  if (rows.length > MAX_REQUEST_HEADERS) {
    error = `最多配置 ${MAX_REQUEST_HEADERS} 个请求头。`;
  } else if (totalBytes > MAX_REQUEST_HEADERS_TOTAL_BYTES) {
    error = `请求头名称与值总大小不能超过 ${MAX_REQUEST_HEADERS_TOTAL_BYTES} 字节。`;
  }
  return { error, rowErrors };
}

function parseClientMaxBodySize(raw: string): {
  value?: number;
  error?: string;
} {
  const candidate = raw.trim();
  if (!/^\d+$/.test(candidate)) {
    return { error: '客户端请求体上限必须为非负整数（0 表示不限制）。' };
  }
  const value = Number(candidate);
  if (!Number.isSafeInteger(value) || value > MAX_CLIENT_MAX_BODY_SIZE_BYTES) {
    return {
      error: `客户端请求体上限必须为 0 或不超过 ${MAX_CLIENT_MAX_BODY_SIZE_BYTES} 字节。`,
    };
  }
  return { value };
}

export function validateSiteConfigForm(
  form: SiteConfigForm,
  listeners: Listener[],
): SiteConfigValidation {
  const upstreamDraft = normalizeUpstreamDraft(form.upstream);
  const upstreamErrors = upstreamDraft.upstreamErrors;
  const serverErrors = upstreamDraft.serverErrors;
  let nameError: string | undefined;
  let listenerError: string | undefined;
  let hostError: string | undefined;
  let upstreamHostError: string | undefined;
  let certificateError: string | undefined;
  const customConfigError = validateCustomConfig(form.custom_config) ?? undefined;
  const normalizedCustomConfig = normalizeCustomConfig(form.custom_config);
  const requestHeadersValidation = validateRequestHeaderRows(form.request_headers);
  const requestHeadersError = requestHeadersValidation.error;
  const requestHeaderErrors = requestHeadersValidation.rowErrors;
  const clientMaxBodySizeValidation = parseClientMaxBodySize(
    form.client_max_body_size,
  );
  const clientMaxBodySizeError = clientMaxBodySizeValidation.error;

  const name = form.name.trim();
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
    nameError = '名称必须为 1-64 个字符，只允许字母、数字、-、_、.。';
  }

  const policyValidation = validatePolicyForEditing(form.policy);
  const blockPageValidation = validateBlockPageOverrideDraft(form.block_page);

  const listenerByID = new Map(listeners.map((listener) => [listener.id, listener]));
  const seenListeners = new Set<string>();
  const selectedListeners: Listener[] = [];
  for (const listenerID of form.listener_ids) {
    if (seenListeners.has(listenerID)) {
      listenerError = '监听器不能重复选择。';
      continue;
    }
    seenListeners.add(listenerID);
    const listener = listenerByID.get(listenerID);
    if (!listener) {
      listenerError = '所选监听器不存在，请重新选择。';
      continue;
    }
    selectedListeners.push(listener);
  }
  const hasHTTPSListener = selectedListeners.some(
    (listener) => listener.protocol === 'https',
  );

  const host = normalizeSiteHost(form.host);
  if (!host) {
    hostError = '请输入精确域名或 IP：不能包含端口、通配符或路径。';
  }
  const upstreamHost = normalizeUpstreamHost(form.upstream_host);
  if (upstreamHost === null) {
    upstreamHostError = '回源 Host 必须是域名、IP 或 host:port，不能包含路径或通配符。';
  }

  const certificateID = form.certificate_id.trim();
  if (hasHTTPSListener) {
    if (!certificateID) {
      certificateError = '已选择 HTTPS 监听器，请选择证书。';
    } else {
      const error = certificateIDError(certificateID);
      if (error) certificateError = error;
    }
  } else if (certificateID) {
    certificateError = '只有选择 HTTPS 监听器后才能配置证书。';
  }

  const normalizedUpstream: SiteUpstreamPool = {
    algorithm: form.upstream.algorithm,
    ...(upstreamDraft.hashKey ? { hash_key: upstreamDraft.hashKey } : {}),
    ...(form.upstream.protocol === 'https'
      ? {
          protocol: 'https' as const,
          proxy_ssl_server_name: upstreamDraft.proxySSLServerName,
          proxy_ssl_verify: upstreamDraft.proxySSLVerify,
          ...(upstreamDraft.proxySSLName
            ? { proxy_ssl_name: upstreamDraft.proxySSLName }
            : {}),
        }
      : { protocol: 'http' as const }),
    ...(upstreamDraft.healthCheck
      ? { health_check: upstreamDraft.healthCheck }
      : {}),
    servers: upstreamDraft.servers,
  };

  const valid = nameError === undefined
    && listenerError === undefined
    && hostError === undefined
    && upstreamHostError === undefined
    && certificateError === undefined
    && customConfigError === undefined
    && requestHeadersError === undefined
    && Object.keys(requestHeaderErrors).length === 0
    && clientMaxBodySizeError === undefined
    && Object.keys(upstreamErrors).length === 0
    && Object.keys(serverErrors).length === 0
    && policyValidation.valid
    && blockPageValidation.valid;

  return {
    valid,
    nameError,
    listenerError,
    hostError,
    upstreamHostError,
    certificateError,
    customConfigError,
    requestHeadersError,
    requestHeaderErrors,
    clientMaxBodySizeError,
    upstreamErrors,
    serverErrors,
    policy: policyValidation,
    blockPage: blockPageValidation,
    hasHTTPSListener,
    input: valid && host
      ? {
          name,
          listener_ids: [...new Set(form.listener_ids)].sort(),
          host,
          ...(upstreamHost ? { upstream_host: upstreamHost } : {}),
          ...(hasHTTPSListener ? { certificate_id: certificateID } : {}),
          ...(normalizedCustomConfig ? { custom_config: normalizedCustomConfig } : {}),
          request_headers: form.request_headers.map((header) => ({
            name: header.name.trim(),
            value: header.value.trim(),
          })),
          ...(clientMaxBodySizeValidation.value !== undefined
            ? { client_max_body_size: clientMaxBodySizeValidation.value }
            : {}),
          block_page: blockPageValidation.value,
          upstream: normalizedUpstream,
          policy: policyForWrite(form.policy),
        }
      : null,
  };
}
