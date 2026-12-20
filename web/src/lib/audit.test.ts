import { describe, expect, it } from 'vitest';
import {
  AUDIT_EXPORT_DEFAULT_LIMIT,
  EMPTY_AUDIT_FILTERS,
  auditQueryEntries,
  auditQueryFromFilters,
  auditQueryFromSearchParams,
  buildAuditExportQuery,
  buildAuditSearchParams,
  countAuditFilters,
  parseAuditExportLimit,
  readAuditFilters,
  validateAuditExportLimit,
  type AuditFilterValues,
} from './auditQuery';

const filters: AuditFilterValues = {
  action: ' site.create ',
  resource_type: ' site ',
  actor: ' admin ',
  from: ' 2026-12-15T10:00:00Z ',
  to: ' 2026-12-15T11:00:00Z ',
  limit: ' 25 ',
};

describe('audit filter, export, and query helpers', () => {
  it('reads audit filters from URL search params', () => {
    const params = new URLSearchParams({
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      limit: '25',
      cursor: 'cursor_1',
    });
    expect(readAuditFilters(params)).toEqual({
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      limit: '25',
    });
    expect(countAuditFilters(filters)).toBe(6);
  });

  it('serializes shared audit query fields in stable order and omits empty values', () => {
    const params = buildAuditSearchParams(filters, ' cursor_1 ');
    expect(Array.from(params.entries())).toEqual([
      ['action', 'site.create'],
      ['resource_type', 'site'],
      ['actor', 'admin'],
      ['from', '2026-12-15T10:00:00Z'],
      ['to', '2026-12-15T11:00:00Z'],
      ['limit', '25'],
      ['cursor', 'cursor_1'],
    ]);

    const query = auditQueryFromFilters(filters, ' cursor_1 ');
    expect(Object.keys(query)).toEqual([
      'action',
      'resource_type',
      'actor',
      'from',
      'to',
      'cursor',
      'limit',
    ]);
    expect(query).toEqual({
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      cursor: 'cursor_1',
      limit: 25,
    });
    expect(auditQueryFromFilters(EMPTY_AUDIT_FILTERS, '  ')).toEqual({});

    const fromUrl = auditQueryFromSearchParams(
      new URLSearchParams('actor=admin&action=site.create&limit=10&cursor=c2'),
    );
    expect(fromUrl).toEqual({
      action: 'site.create',
      actor: 'admin',
      cursor: 'c2',
      limit: 10,
    });

    expect(auditQueryEntries(
      { limit: 0, empty: '', blank: ' ', missing: undefined, actor: 'admin' },
      ['missing', 'empty', 'limit', 'blank', 'actor'],
    )).toEqual([
      ['limit', '0'],
      ['blank', ' '],
      ['actor', 'admin'],
    ]);
  });

  it('builds bounded export queries without list cursor or page limit', () => {
    const query = buildAuditExportQuery(filters);
    expect(Object.keys(query)).toEqual([
      'action',
      'resource_type',
      'actor',
      'from',
      'to',
      'limit',
    ]);
    expect(query).toEqual({
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      limit: AUDIT_EXPORT_DEFAULT_LIMIT,
    });
    expect(buildAuditExportQuery(filters, 2500).limit).toBe(2500);
  });

  it('validates and parses bounded export limits', () => {
    expect(validateAuditExportLimit('')).toBeNull();
    expect(validateAuditExportLimit('1')).toBeNull();
    expect(validateAuditExportLimit('10000')).toBeNull();
    expect(validateAuditExportLimit('0')).toBe(
      '导出条数必须是 1–10000 之间的整数。',
    );
    expect(validateAuditExportLimit('abc')).toBe(
      '导出条数必须是 1–10000 之间的整数。',
    );
    expect(parseAuditExportLimit('')).toBe(AUDIT_EXPORT_DEFAULT_LIMIT);
    expect(parseAuditExportLimit(' 2500 ')).toBe(2500);
  });
});
