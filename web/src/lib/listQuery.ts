export type QueryParamValue = string | number | undefined;

/**
 * Projects ordered query entries from a field list, omitting undefined and
 * empty string values. Shared by list page builders and API request URLs.
 */
export function queryEntries(
  source: object,
  fields: readonly string[],
): Array<[string, string]> {
  const values = source as Record<string, QueryParamValue>;
  const entries: Array<[string, string]> = [];
  for (const field of fields) {
    const value = values[field];
    if (value === undefined || value === '') continue;
    entries.push([field, String(value)]);
  }
  return entries;
}

export function trimFilterValues<T extends object>(
  filters: T,
  keys: readonly (keyof T)[],
): T {
  const source = filters as Record<string, string>;
  const trimmed = {} as T;
  for (const key of keys) {
    const name = String(key);
    (trimmed as Record<string, string>)[name] = source[name].trim();
  }
  return trimmed;
}

export function validateExportLimit(
  value: string,
  min: number,
  max: number,
): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (!/^\d+$/.test(trimmed)) {
    return `导出条数必须是 ${min}–${max} 之间的整数。`;
  }
  const limit = Number(trimmed);
  if (!Number.isSafeInteger(limit) || limit < min || limit > max) {
    return `导出条数必须是 ${min}–${max} 之间的整数。`;
  }
  return null;
}

export type ExportLimitResolution =
  | { limit: number }
  | { error: string };

export function resolveExportLimit(
  value: string,
  bounds: { min: number; max: number; defaultLimit: number },
): ExportLimitResolution {
  const trimmed = value.trim();
  if (!trimmed) return { limit: bounds.defaultLimit };
  if (!/^\d+$/.test(trimmed)) {
    return { error: `导出条数必须是 ${bounds.min}–${bounds.max} 之间的整数。` };
  }
  const limit = Number(trimmed);
  if (
    !Number.isSafeInteger(limit)
    || limit < bounds.min
    || limit > bounds.max
  ) {
    return { error: `导出条数必须是 ${bounds.min}–${bounds.max} 之间的整数。` };
  }
  return { limit };
}

export function parseExportLimit(value: string, fallback: number): number {
  const trimmed = value.trim();
  if (!trimmed) return fallback;
  return Number(trimmed);
}

/** Build the filter/query plumbing shared by the audit and event lists. */
export function createListQueryCodec<T extends object, Q extends object>(
  filterKeys: readonly (keyof T)[],
  queryFields: readonly string[],
) {
  const readFilters = (params: URLSearchParams): T => {
    const filters = {} as Record<string, string>;
    for (const key of filterKeys) {
      filters[String(key)] = params.get(String(key)) ?? '';
    }
    return filters as T;
  };
  const trim = (filters: T): T => trimFilterValues(filters, filterKeys);
  const entries = (source: object, fields: readonly string[]) =>
    queryEntries(source, fields);
  const searchParams = (filters: T, cursor = ''): URLSearchParams => {
    const trimmed = trim(filters) as Record<string, string>;
    return new URLSearchParams(
      entries({ ...trimmed, cursor: cursor.trim() },
        [...filterKeys.map(String), 'cursor']),
    );
  };
  const queryFromFilters = (filters: T, cursor = ''): Q => {
    const trimmed = trim(filters) as Record<string, string>;
    const query = Object.fromEntries(entries(trimmed, queryFields)) as Q;
    const record = query as Record<string, unknown>;
    const nextCursor = cursor.trim();
    if (nextCursor) record.cursor = nextCursor;
    if (trimmed.limit) record.limit = Number(trimmed.limit);
    return query;
  };
  return { readFilters, trim, entries, searchParams, queryFromFilters };
}
