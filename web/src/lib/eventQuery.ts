import type { EventQuery, SiteEventQuery } from '../api/types';
import { createListQueryCodec } from './listQuery';
import {
  parseExportLimit,
  queryEntries,
  trimFilterValues,
  validateExportLimit,
} from './listQuery';

export interface EventFilterValues {
  site_id: string;
  from: string;
  to: string;
  action: string;
  rule_id: string;
  event_type: string;
  event_id: string;
  stage: string;
  family: string;
  client_ip: string;
  request_id: string;
  limit: string;
}

const EVENT_QUERY_FIELDS = [
  'site_id',
  'from',
  'to',
  'action',
  'rule_id',
  'event_type',
  'event_id',
  'stage',
  'family',
  'client_ip',
  'request_id',
] as const;

export const EVENT_FILTER_KEYS: Array<keyof EventFilterValues> = [
  ...EVENT_QUERY_FIELDS,
  'limit',
];

export const EVENT_LIST_QUERY_FIELDS: readonly string[] = [
  ...EVENT_QUERY_FIELDS,
  'cursor',
  'limit',
];

const EVENT_SITE_QUERY_FIELDS = EVENT_QUERY_FIELDS.filter(
  (field) => field !== 'site_id',
);

export const EVENT_SITE_LIST_QUERY_FIELDS: readonly string[] = [
  ...EVENT_SITE_QUERY_FIELDS,
  'cursor',
  'limit',
];

export const EVENT_EXPORT_QUERY_FIELDS: readonly string[] = [
  ...EVENT_QUERY_FIELDS,
  'cursor',
  'format',
  'limit',
];

export const EVENT_SITE_EXPORT_QUERY_FIELDS: readonly string[] = [
  ...EVENT_SITE_QUERY_FIELDS,
  'cursor',
  'format',
  'limit',
];

export const EVENT_STATS_QUERY_FIELDS: readonly string[] = [
  'from',
  'to',
  'bucket',
];

export const EMPTY_EVENT_FILTERS: EventFilterValues = {
  site_id: '',
  from: '',
  to: '',
  action: '',
  rule_id: '',
  event_type: '',
  event_id: '',
  stage: '',
  family: '',
  client_ip: '',
  request_id: '',
  limit: '',
};

export const EVENT_LIMIT_DEFAULT = 50;
export const EVENT_LIMIT_OPTIONS = [20, 50, 100, 200] as const;
export const EVENT_EXPORT_LIMIT_MIN = 1;
export const EVENT_EXPORT_DEFAULT_LIMIT = 1000;
export const EVENT_EXPORT_LIMIT_MAX = 10000;

const eventCodec = createListQueryCodec<EventFilterValues, EventQuery>(
  EVENT_FILTER_KEYS,
  EVENT_QUERY_FIELDS,
);

export function readEventFilters(params: URLSearchParams): EventFilterValues {
  return eventCodec.readFilters(params);
}

/**
 * Projects ordered query entries from a field list, omitting undefined and
 * empty string values. Shared by the page builders and API request URLs.
 */
export function eventQueryEntries(
  source: object,
  fields: readonly string[],
): Array<[string, string]> {
  return queryEntries(source, fields);
}

function trimEventFilterValues(
  filters: EventFilterValues,
): Record<keyof EventFilterValues, string> {
  return trimFilterValues(filters, EVENT_FILTER_KEYS);
}

export function buildEventSearchParams(
  filters: EventFilterValues,
  cursor = '',
): URLSearchParams {
  return eventCodec.searchParams(filters, cursor);
}

export function eventQueryFromFilters(
  filters: EventFilterValues,
  cursor = '',
): EventQuery {
  return eventCodec.queryFromFilters(filters, cursor);
}

export function eventQueryFromSearchParams(params: URLSearchParams): EventQuery {
  return eventQueryFromFilters(readEventFilters(params), params.get('cursor') ?? '');
}

export function withoutSiteId(query: EventQuery): SiteEventQuery {
  const siteQuery: EventQuery = { ...query };
  delete siteQuery.site_id;
  return siteQuery;
}

/**
 * Export applies the currently applied filter fields, not the list page's
 * pagination cursor or 1–200 page-size limit. The export bound is separate
 * and defaults to 1000, capped at 10000.
 */
export function buildEventExportQuery(
  filters: EventFilterValues,
  exportLimit: number = EVENT_EXPORT_DEFAULT_LIMIT,
): EventQuery {
  const trimmed = trimEventFilterValues(filters);
  const query = Object.fromEntries(
    eventQueryEntries(trimmed, EVENT_QUERY_FIELDS),
  ) as EventQuery;
  query.limit = exportLimit;
  return query;
}

export function buildEventExportSiteQuery(
  filters: EventFilterValues,
  exportLimit: number = EVENT_EXPORT_DEFAULT_LIMIT,
): SiteEventQuery {
  return withoutSiteId(buildEventExportQuery({ ...filters, site_id: '' }, exportLimit));
}

export function validateEventExportLimit(value: string): string | null {
  return validateExportLimit(
    value,
    EVENT_EXPORT_LIMIT_MIN,
    EVENT_EXPORT_LIMIT_MAX,
  );
}

export function parseEventExportLimit(value: string): number {
  return parseExportLimit(value, EVENT_EXPORT_DEFAULT_LIMIT);
}

export function countEventFilters(filters: EventFilterValues): number {
  return EVENT_FILTER_KEYS.filter((key) => filters[key].trim() !== '').length;
}
