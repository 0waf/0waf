import type { AuditQuery } from '../api/types';
import { createListQueryCodec } from './listQuery';
import {
  parseExportLimit,
  queryEntries,
  trimFilterValues,
  validateExportLimit,
} from './listQuery';

export interface AuditFilterValues {
  action: string;
  resource_type: string;
  actor: string;
  from: string;
  to: string;
  limit: string;
}

const AUDIT_QUERY_FIELDS = [
  'action',
  'resource_type',
  'actor',
  'from',
  'to',
] as const;

export const AUDIT_FILTER_KEYS: Array<keyof AuditFilterValues> = [
  ...AUDIT_QUERY_FIELDS,
  'limit',
];

export const AUDIT_LIST_QUERY_FIELDS: readonly string[] = [
  ...AUDIT_QUERY_FIELDS,
  'cursor',
  'limit',
];

export const AUDIT_EXPORT_QUERY_FIELDS: readonly string[] = [
  'format',
  ...AUDIT_QUERY_FIELDS,
  'cursor',
  'limit',
];

export const EMPTY_AUDIT_FILTERS: AuditFilterValues = {
  action: '',
  resource_type: '',
  actor: '',
  from: '',
  to: '',
  limit: '',
};

export const AUDIT_LIMIT_DEFAULT = 50;
export const AUDIT_LIMIT_OPTIONS = [20, 50, 100, 200] as const;

export const AUDIT_EXPORT_LIMIT_MIN = 1;
export const AUDIT_EXPORT_DEFAULT_LIMIT = 1000;
export const AUDIT_EXPORT_LIMIT_MAX = 10000;

const auditCodec = createListQueryCodec<AuditFilterValues, AuditQuery>(
  AUDIT_FILTER_KEYS,
  AUDIT_QUERY_FIELDS,
);

export function readAuditFilters(params: URLSearchParams): AuditFilterValues {
  return auditCodec.readFilters(params);
}

/**
 * Projects ordered query entries from a field list, omitting undefined and
 * empty string values. Shared by the page builders and API request URLs.
 */
export function auditQueryEntries(
  source: object,
  fields: readonly string[],
): Array<[string, string]> {
  return queryEntries(source, fields);
}

function trimAuditFilterValues(
  filters: AuditFilterValues,
): Record<keyof AuditFilterValues, string> {
  return trimFilterValues(filters, AUDIT_FILTER_KEYS);
}

export function buildAuditSearchParams(
  filters: AuditFilterValues,
  cursor = '',
): URLSearchParams {
  return auditCodec.searchParams(filters, cursor);
}

export function auditQueryFromFilters(
  filters: AuditFilterValues,
  cursor = '',
): AuditQuery {
  return auditCodec.queryFromFilters(filters, cursor);
}

export function auditQueryFromSearchParams(params: URLSearchParams): AuditQuery {
  return auditQueryFromFilters(readAuditFilters(params), params.get('cursor') ?? '');
}

/**
 * Export applies the currently applied filter fields, not the list page's
 * pagination cursor or 1–200 page-size limit. The export bound is separate
 * and defaults to 1000, capped at 10000.
 */
export function buildAuditExportQuery(
  filters: AuditFilterValues,
  exportLimit: number = AUDIT_EXPORT_DEFAULT_LIMIT,
): AuditQuery {
  const trimmed = trimAuditFilterValues(filters);
  const query = Object.fromEntries(
    auditQueryEntries(trimmed, AUDIT_QUERY_FIELDS),
  ) as AuditQuery;
  query.limit = exportLimit;
  return query;
}

export function countAuditFilters(filters: AuditFilterValues): number {
  return AUDIT_FILTER_KEYS.filter((key) => filters[key].trim() !== '').length;
}

export function validateAuditExportLimit(value: string): string | null {
  return validateExportLimit(
    value,
    AUDIT_EXPORT_LIMIT_MIN,
    AUDIT_EXPORT_LIMIT_MAX,
  );
}

export function parseAuditExportLimit(value: string): number {
  return parseExportLimit(value, AUDIT_EXPORT_DEFAULT_LIMIT);
}
