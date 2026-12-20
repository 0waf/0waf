import type { WafEvent, WafEventHit, WafEventRequestHeader } from '../api/types';
import { formatBytes } from './format';
import {
  eventFieldLabel,
  formatDecodePath,
  resolveEventPrimaryRule,
  resolveRuleDisplay,
  type RuleCatalogIndex,
} from './eventLabels';

export function formatFieldOffset(offset: number | undefined): string {
  return offset === undefined ? '—' : String(offset);
}

export function formatByteSize(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} 字节`;
  const compact = formatBytes(bytes).replace(/^(\d+)\.0 /, '$1 ');
  return `${compact}（${bytes} 字节）`;
}

export function truncateDisplayText(value: string, maxLength = 72): string {
  const chars = Array.from(value);
  if (chars.length <= maxLength) return value;
  return `${chars.slice(0, Math.max(1, maxLength - 1)).join('')}…`;
}

export interface NormalizedEventRequest {
  scheme?: string;
  httpVersion?: string;
  method?: string;
  host?: string;
  path?: string;
  query?: string;
  userAgent?: string;
  referer?: string;
  contentType?: string;
  contentLength?: number;
  clientIp?: string;
  country?: string;
  headers: WafEventRequestHeader[];
  bodyExcerpt?: string;
  bodyBytes?: number;
  bodyTruncated: boolean;
  truncated: boolean;
}

const SENSITIVE_REQUEST_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
]);

function isSafeRequestHeader(header: WafEventRequestHeader): boolean {
  if (!header || typeof header.name !== 'string') return false;
  return !SENSITIVE_REQUEST_HEADERS.has(header.name.trim().toLowerCase());
}

export function normalizedEventRequest(event: WafEvent): NormalizedEventRequest {
  const request = event.request;
  const requestPath = request?.path?.trim() ? request.path : undefined;
  let path = requestPath ?? event.path;
  let embeddedQuery: string | undefined;
  if (path) {
    const queryIndex = path.indexOf('?');
    if (queryIndex >= 0) {
      embeddedQuery = path.slice(queryIndex + 1);
      path = path.slice(0, queryIndex);
    }
  }
  const rawQuery = request?.query ?? embeddedQuery;
  const queryWithoutMarker = rawQuery?.replace(/^\?/, '');
  const query = queryWithoutMarker?.trim() ? queryWithoutMarker : undefined;

  return {
    scheme: request?.scheme?.trim() || undefined,
    httpVersion: request?.http_version?.trim() || undefined,
    method: request?.method?.trim() || event.method?.trim() || undefined,
    host: request?.host?.trim() || event.host?.trim() || undefined,
    path: path?.trim() || undefined,
    query,
    userAgent: request?.user_agent?.trim() || undefined,
    referer: request?.referer?.trim() || undefined,
    contentType: request?.content_type?.trim() || undefined,
    contentLength: request?.content_length,
    clientIp: request?.client_ip?.trim() || event.trusted_client_ip?.trim() || undefined,
    country: request?.country?.trim() || event.country?.trim() || undefined,
    headers: Array.isArray(request?.headers)
      ? request.headers.filter(isSafeRequestHeader)
      : [],
    bodyExcerpt: request?.body_excerpt,
    bodyBytes: request?.body_bytes,
    bodyTruncated: Boolean(request?.body_truncated),
    truncated: Boolean(request?.truncated),
  };
}

export function formatHttpVersion(version: string | undefined): string {
  const trimmed = version?.trim();
  if (!trimmed) return '';
  return /^HTTP\//i.test(trimmed) ? `HTTP/${trimmed.slice(5)}` : `HTTP/${trimmed}`;
}

export function formatRequestTarget(request: NormalizedEventRequest): string {
  if (!request.path && !request.query) return '';
  const path = request.path || '/';
  return request.query ? `${path}?${request.query}` : path;
}

export function formatRequestLine(event: WafEvent): string {
  const request = normalizedEventRequest(event);
  const target = formatRequestTarget(request);
  const version = formatHttpVersion(request.httpVersion);
  return [request.method, target, version].filter(Boolean).join(' ') || '—';
}

export function formatRequestSummary(
  event: WafEvent,
  options: { includeScheme?: boolean } = {},
): string {
  return formatRequestSummaryFromRequest(normalizedEventRequest(event), options);
}

export function formatRequestSummaryFromRequest(
  request: NormalizedEventRequest,
  options: { includeScheme?: boolean } = {},
): string {
  const target = formatRequestTarget(request);
  if (!request.method && !request.host && !target) return '—';
  const absoluteTarget = /^[a-z][a-z0-9+.-]*:\/\//i.test(target);
  if (absoluteTarget) {
    return [request.method, target].filter(Boolean).join(' ') || '—';
  }
  if (options.includeScheme && request.scheme && request.host) {
    const destination = `${request.scheme}://${request.host}${
      target ? (target.startsWith('/') ? target : `/${target}`) : ''
    }`;
    return [request.method, destination].filter(Boolean).join(' ') || '—';
  }
  return [request.method, request.host, target].filter(Boolean).join(' ') || '—';
}

export interface QueryParameter {
  name: string;
  value: string;
}

export function decodeQueryComponent(value: string): string {
  const normalized = value.replace(/\+/g, ' ');
  try {
    return decodeURIComponent(normalized);
  } catch {
    return normalized;
  }
}

export function parseQueryParameters(query: string | undefined): QueryParameter[] {
  if (!query) return [];
  const trimmed = query.replace(/^\?/, '');
  if (!trimmed) return [];
  const params: QueryParameter[] = [];
  for (const part of trimmed.split('&')) {
    if (!part) continue;
    const separator = part.indexOf('=');
    const rawName = separator >= 0 ? part.slice(0, separator) : part;
    const rawValue = separator >= 0 ? part.slice(separator + 1) : '';
    params.push({
      name: decodeQueryComponent(rawName),
      value: decodeQueryComponent(rawValue),
    });
  }
  return params;
}

export interface EventHitDisplay {
  ruleId?: string;
  ruleName?: string;
  family?: string;
  familyName: string;
  confidence?: string;
  field?: string;
  fieldLabel: string;
  offset?: number;
  decodePath: string[];
  decodePathLabel: string;
  matchedText?: string;
  isPrimary: boolean;
}

function buildHitDisplay(
  index: RuleCatalogIndex,
  hit: WafEventHit,
  fallback: {
    ruleId?: string;
    ruleName?: string;
    family?: string;
    confidence?: string;
    field?: string;
    offset?: number;
    decodePath?: string[];
  },
  isPrimary = false,
): EventHitDisplay {
  const hitRuleId = hit.rule_id?.trim();
  const fallbackRuleId = fallback.ruleId?.trim();
  const sameRule = hitRuleId
    ? (!fallbackRuleId || hitRuleId === fallbackRuleId)
    : !fallbackRuleId;
  const resolved = resolveRuleDisplay(index, {
    ruleId: hitRuleId || fallbackRuleId,
    ruleName: hit.rule_name?.trim()
      || (sameRule ? fallback.ruleName : undefined),
    family: hit.family?.trim() || (sameRule ? fallback.family : undefined),
  });
  const confidence = hit.confidence || (sameRule ? fallback.confidence : undefined);
  const field = hit.field || (sameRule ? fallback.field : undefined);
  const offset = hit.offset ?? (sameRule ? fallback.offset : undefined);
  const decodePath = (hit.decode_path && hit.decode_path.length > 0
    ? hit.decode_path
    : (sameRule ? fallback.decodePath : undefined)) ?? [];
  return {
    ruleId: resolved.ruleId,
    ruleName: resolved.ruleName,
    family: resolved.family,
    familyName: resolved.familyName,
    confidence,
    field,
    fieldLabel: eventFieldLabel(field),
    offset,
    decodePath,
    decodePathLabel: formatDecodePath(decodePath),
    matchedText: hit.matched_text,
    isPrimary,
  };
}

function primaryHitDisplay(
  event: WafEvent,
  index: RuleCatalogIndex,
): EventHitDisplay {
  const resolved = resolveEventPrimaryRule(event, index);
  return {
    ruleId: resolved.ruleId,
    ruleName: resolved.ruleName,
    family: resolved.family,
    familyName: resolved.familyName,
    confidence: event.confidence,
    field: event.field,
    fieldLabel: eventFieldLabel(event.field),
    offset: event.field_offset,
    decodePath: event.decode_path ?? [],
    decodePathLabel: formatDecodePath(event.decode_path),
    matchedText: undefined,
    isPrimary: true,
  };
}

export function eventHitsDisplay(
  event: WafEvent,
  index: RuleCatalogIndex,
): EventHitDisplay[] {
  const fallback = {
    ruleId: event.rule_id,
    ruleName: event.rule_name,
    family: event.family,
    confidence: event.confidence,
    field: event.field,
    offset: event.field_offset,
    decodePath: event.decode_path,
  };
  const hasPrimary = Boolean(
    event.rule_id
    || event.rule_name
    || event.family
    || event.field
    || event.confidence
    || event.field_offset !== undefined
    || (event.decode_path && event.decode_path.length > 0),
  );
  const rawHits = event.hits ?? [];
  if (rawHits.length === 0) {
    return hasPrimary ? [primaryHitDisplay(event, index)] : [];
  }

  const displays = rawHits.map((hit) => buildHitDisplay(index, hit, fallback));
  if (!hasPrimary) return displays;

  let primaryIndex = -1;
  if (event.rule_id) {
    primaryIndex = displays.findIndex(
      (hit) =>
        hit.ruleId === event.rule_id
        && (!event.field || !hit.field || hit.field === event.field),
    );
    if (primaryIndex < 0) {
      primaryIndex = displays.findIndex((hit) => hit.ruleId === event.rule_id);
    }
  } else if (event.rule_name) {
    primaryIndex = displays.findIndex((hit) => hit.ruleName === event.rule_name);
  }
  if (primaryIndex < 0 && (event.rule_id || event.rule_name)) {
    return [primaryHitDisplay(event, index), ...displays];
  }
  if (primaryIndex < 0) primaryIndex = 0;

  const hit = displays[primaryIndex];
  const nextRuleId = hit.ruleId || fallback.ruleId;
  const resolved = resolveRuleDisplay(index, {
    ruleId: nextRuleId,
    ruleName: hit.ruleName || fallback.ruleName,
    family: hit.family || fallback.family,
  });
  const nextDecodePath = hit.decodePath.length > 0
    ? hit.decodePath
    : (event.decode_path ?? []);
  displays[primaryIndex] = {
    ...hit,
    ruleId: resolved.ruleId,
    ruleName: resolved.ruleName || hit.ruleName,
    family: resolved.family ?? hit.family,
    familyName: resolved.familyName !== '—' ? resolved.familyName : hit.familyName,
    confidence: hit.confidence ?? event.confidence,
    field: hit.field ?? event.field,
    fieldLabel: eventFieldLabel(hit.field ?? event.field),
    offset: hit.offset ?? event.field_offset,
    decodePath: nextDecodePath,
    decodePathLabel: formatDecodePath(nextDecodePath),
    isPrimary: true,
  };
  return displays;
}
