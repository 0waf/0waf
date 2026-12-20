import { describe, expect, it } from 'vitest';
import type { RuleCatalog, Site, WafEvent } from '../api/types';
import {
  EMPTY_EVENT_FILTERS,
  EVENT_ACTION_OPTIONS,
  EVENT_EXCEPTION_PATH_MAX_BYTES,
  EVENT_EXPORT_DEFAULT_LIMIT,
  EVENT_EXPORT_LIMIT_MAX,
  buildEventExportQuery,
  buildEventExportSiteQuery,
  buildEventSearchParams,
  buildRuleCatalogIndex,
  countEventFilters,
  decodeQueryComponent,
  eventActionLabel,
  eventActionTone,
  eventConfidenceLabel,
  eventConfidenceTone,
  eventExceptionDraftPlan,
  eventFamilyLabel,
  buildEventFamilyOptions,
  eventFieldLabel,
  eventHitsDisplay,
  eventQueryFromFilters,
  eventQueryFromSearchParams,
  eventQueryEntries,
  eventStageLabel,
  formatByteSize,
  formatDecodePath,
  formatFieldOffset,
  formatHttpVersion,
  formatRequestLine,
  formatRequestSummary,
  isValidEventExceptionPath,
  normalizedEventRequest,
  parseEventExportLimit,
  parseQueryParameters,
  readEventFilters,
  resolveEventPrimaryRule,
  resolveEventSiteName,
  resolveRuleDisplay,
  truncateDisplayText,
  validateEventExportLimit,
  withoutSiteId,
  type EventFilterValues,
} from './events';

const baseEvent: WafEvent = {
  schema_version: 1,
  event_id: 'evt_1',
  ts: '2026-12-15T10:00:00Z',
  site_id: 'site_1',
  action: 'block',
  rule_id: 'semantic.sqli.union_select',
  family: 'sqli',
  method: 'POST',
  path: '/api/login',
};

describe('event exception draft planning', () => {
  it('prefers rule_id and keeps a valid exact path and standard method', () => {
    expect(eventExceptionDraftPlan(baseEvent)).toEqual({
      exceptionId: 'exc_evt_evt_1',
      target: { kind: 'rule_id', value: 'semantic.sqli.union_select' },
      path: { type: 'exact', value: '/api/login' },
      methods: ['POST'],
    });
  });

  it('falls back to family and leaves the method unrestricted when the method is not standard uppercase', () => {
    expect(eventExceptionDraftPlan({
      ...baseEvent,
      rule_id: '',
      family: 'xss',
      method: 'post',
      path: '/search',
    })).toEqual({
      exceptionId: 'exc_evt_evt_1',
      target: { kind: 'family', value: 'xss' },
      path: { type: 'exact', value: '/search' },
      methods: [],
    });
  });

  it('uses any path for empty, relative, query, fragment, control, or oversized paths', () => {
    expect(isValidEventExceptionPath(undefined)).toBe(false);
    expect(isValidEventExceptionPath('')).toBe(false);
    expect(isValidEventExceptionPath('api/login')).toBe(false);
    expect(isValidEventExceptionPath('/api/login?next=1')).toBe(false);
    expect(isValidEventExceptionPath('/api/login#top')).toBe(false);
    expect(isValidEventExceptionPath('/api/\u0000login')).toBe(false);
    expect(
      isValidEventExceptionPath(`/${'a'.repeat(EVENT_EXCEPTION_PATH_MAX_BYTES)}`),
    ).toBe(false);
    expect(
      isValidEventExceptionPath(`/${'a'.repeat(EVENT_EXCEPTION_PATH_MAX_BYTES - 1)}`),
    ).toBe(true);

    expect(eventExceptionDraftPlan({ ...baseEvent, path: '/api/login?x=1' })).toMatchObject({
      path: { type: 'any' },
    });
  });

  it('returns null when neither rule_id nor family is present', () => {
    expect(eventExceptionDraftPlan({
      ...baseEvent,
      rule_id: undefined,
      family: undefined,
    })).toBeNull();
    expect(eventExceptionDraftPlan({
      ...baseEvent,
      rule_id: '',
      family: '',
    })).toBeNull();
  });
});

describe('event filter, export, and query helpers', () => {
  it('reads, builds, and counts the extended filters including stage, family, client_ip, and request_id', () => {
    const params = new URLSearchParams({
      site_id: 'site_1',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'semantic.sqli.union_select',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '203.0.113.9',
      request_id: 'req_1',
      limit: '25',
      cursor: 'cursor_1',
    });
    const filters = readEventFilters(params);
    expect(filters).toEqual({
      site_id: 'site_1',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'semantic.sqli.union_select',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '203.0.113.9',
      request_id: 'req_1',
      limit: '25',
    });
    expect(countEventFilters(filters)).toBe(12);

    const rebuilt = buildEventSearchParams(
      { ...filters, stage: '  waf_common  ', family: ' sqli ' },
      'cursor_2',
    );
    expect(rebuilt.get('stage')).toBe('waf_common');
    expect(rebuilt.get('family')).toBe('sqli');
    expect(rebuilt.get('client_ip')).toBe('203.0.113.9');
    expect(rebuilt.get('request_id')).toBe('req_1');
    expect(rebuilt.get('cursor')).toBe('cursor_2');

    const query = eventQueryFromFilters(filters, 'cursor_1');
    expect(query).toMatchObject({
      site_id: 'site_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '203.0.113.9',
      request_id: 'req_1',
      cursor: 'cursor_1',
      limit: 25,
    });
    expect(withoutSiteId(query)).toEqual({
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'semantic.sqli.union_select',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '203.0.113.9',
      request_id: 'req_1',
      cursor: 'cursor_1',
      limit: 25,
    });
  });

  it('builds bounded export queries from applied filters without cursor or list limit', () => {
    const filters = {
      site_id: 'site_1',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'r1',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      limit: '25',
    };
    expect(buildEventExportQuery(filters)).toEqual({
      site_id: 'site_1',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'r1',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      limit: EVENT_EXPORT_DEFAULT_LIMIT,
    });
    expect(buildEventExportQuery(filters, 2500).limit).toBe(2500);
    expect(buildEventExportSiteQuery(filters, 2500)).toEqual({
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'r1',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      limit: 2500,
    });
  });

  it('validates and parses bounded export limits', () => {
    expect(validateEventExportLimit('')).toBeNull();
    expect(validateEventExportLimit('1')).toBeNull();
    expect(validateEventExportLimit(String(EVENT_EXPORT_LIMIT_MAX))).toBeNull();
    expect(validateEventExportLimit('0')).toBe(
      `导出条数必须是 1–${EVENT_EXPORT_LIMIT_MAX} 之间的整数。`,
    );
    expect(validateEventExportLimit('10001')).toBe(
      `导出条数必须是 1–${EVENT_EXPORT_LIMIT_MAX} 之间的整数。`,
    );
    expect(validateEventExportLimit('abc')).toBe(
      `导出条数必须是 1–${EVENT_EXPORT_LIMIT_MAX} 之间的整数。`,
    );
    expect(parseEventExportLimit('')).toBe(EVENT_EXPORT_DEFAULT_LIMIT);
    expect(parseEventExportLimit(' 2500 ')).toBe(2500);
  });

  it('serializes shared event query fields in stable order and omits empty values', () => {
    const filters: EventFilterValues = {
      site_id: ' site_1 ',
      from: ' 2026-12-15T10:00:00Z ',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: ' r1 ',
      event_type: 'attack',
      event_id: '  ',
      stage: 'waf_common',
      family: 'sqli',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      limit: ' 25 ',
    };
    const params = buildEventSearchParams(filters, ' cursor_1 ');
    expect(Array.from(params.entries())).toEqual([
      ['site_id', 'site_1'],
      ['from', '2026-12-15T10:00:00Z'],
      ['to', '2026-12-15T11:00:00Z'],
      ['action', 'block'],
      ['rule_id', 'r1'],
      ['event_type', 'attack'],
      ['stage', 'waf_common'],
      ['family', 'sqli'],
      ['client_ip', '2001:db8::1'],
      ['request_id', 'req_1'],
      ['limit', '25'],
      ['cursor', 'cursor_1'],
    ]);

    const query = eventQueryFromFilters(filters, ' cursor_1 ');
    expect(Object.keys(query)).toEqual([
      'site_id',
      'from',
      'to',
      'action',
      'rule_id',
      'event_type',
      'stage',
      'family',
      'client_ip',
      'request_id',
      'cursor',
      'limit',
    ]);
    expect(query.limit).toBe(25);
    expect(eventQueryFromFilters(EMPTY_EVENT_FILTERS, '  ')).toEqual({});

    const fromUrl = eventQueryFromSearchParams(
      new URLSearchParams('family=sqli&site_id=site_1&limit=10&cursor=c2'),
    );
    expect(fromUrl).toEqual({
      site_id: 'site_1',
      family: 'sqli',
      cursor: 'c2',
      limit: 10,
    });

    const exportQuery = buildEventExportQuery(filters, 2500);
    expect(Object.keys(exportQuery)).toEqual([
      'site_id',
      'from',
      'to',
      'action',
      'rule_id',
      'event_type',
      'stage',
      'family',
      'client_ip',
      'request_id',
      'limit',
    ]);

    expect(eventQueryEntries(
      { limit: 0, empty: '', blank: ' ', missing: undefined, family: 'vuln' },
      ['missing', 'empty', 'limit', 'blank', 'family'],
    )).toEqual([
      ['limit', '0'],
      ['blank', ' '],
      ['family', 'vuln'],
    ]);
  });
});

const catalog: RuleCatalog = {
  common: [{
    id: 'semantic.sqli.union_select',
    name: '联合查询注入',
    family: 'sqli',
    family_name: 'SQL 注入',
    description: 'UNION SELECT 注入',
  }],
  vuln: [{
    id: 'vendor.xss.script',
    name: '脚本标签注入',
    family: 'xss',
    family_name: '跨站脚本',
  }],
  families: [
    { id: 'sqli', name: 'SQL 注入' },
    { id: 'xss', name: '跨站脚本' },
  ],
};

const sites: Site[] = [{
  id: 'site_1',
  name: 'shop.example',
  active_revision: 1,
  config_sha256: 'a'.repeat(64),
  mode: 'enforce',
  fail_mode: 'open',
  block_level: 'high',
  created_at: '2026-12-14T10:00:00Z',
  updated_at: '2026-12-14T10:00:00Z',
}];

describe('event display helpers', () => {
  it('humanizes actions, confidence, families, stages, fields, and decode paths', () => {
    expect(EVENT_ACTION_OPTIONS.map((option) => option.value))
      .toEqual(['allow', 'block', 'observe']);
    expect(eventActionLabel('block')).toBe('阻断');
    expect(eventActionLabel('allow')).toBe('允许');
    expect(eventActionLabel('observe')).toBe('观察');
    expect(eventActionLabel('unknown-action')).toBe('未知动作');
    expect(eventActionTone('allow')).toBe('ok');
    expect(eventActionTone('block')).toBe('danger');
    expect(eventActionTone('observe')).toBe('warn');
    expect(eventActionTone('unknown-action')).toBe('neutral');

    expect(eventConfidenceLabel('high')).toBe('高');
    expect(eventConfidenceLabel('medium')).toBe('中');
    expect(eventConfidenceLabel('low')).toBe('低');
    expect(eventConfidenceLabel(undefined)).toBe('—');
    expect(eventConfidenceLabel('unexpected')).toBe('未知');
    expect(eventConfidenceTone('high')).toBe('warn');
    expect(eventConfidenceTone('medium')).toBe('info');
    expect(eventConfidenceTone('low')).toBe('neutral');

    const familyOptions = buildEventFamilyOptions(buildRuleCatalogIndex(undefined));
    expect(familyOptions).toContainEqual({ value: 'bot', label: '爬虫' });

    expect(eventFamilyLabel('sqli')).toBe('SQL 注入');
    expect(eventFamilyLabel('xss')).toBe('跨站脚本');
    expect(eventFamilyLabel('vuln')).toBe('漏洞防护规则');
    expect(eventFamilyLabel('sqli', '注入攻击')).toBe('注入攻击');
    expect(eventFamilyLabel('sqli', 'SQL Injection')).toBe('SQL 注入');
    expect(eventFamilyLabel(undefined)).toBe('—');

    expect(eventStageLabel('waf_common')).toBe('通用规则检测');
    expect(eventStageLabel('waf_vuln')).toBe('漏洞防护规则检测');
    expect(eventStageLabel('custom_stage')).toBe('custom_stage');
    expect(eventStageLabel(undefined)).toBe('—');

    expect(eventFieldLabel('method')).toBe('请求方法');
    expect(eventFieldLabel('target')).toBe('请求目标');
    expect(eventFieldLabel('path')).toBe('路径');
    expect(eventFieldLabel('query')).toBe('查询串');
    expect(eventFieldLabel('query_pair')).toBe('查询参数');
    expect(eventFieldLabel('header_name')).toBe('请求头名称');
    expect(eventFieldLabel('header_value')).toBe('请求头值');
    expect(eventFieldLabel('cookie_name')).toBe('Cookie 名称');
    expect(eventFieldLabel('cookie_value')).toBe('Cookie 值');
    expect(eventFieldLabel('user_agent')).toBe('User-Agent');
    expect(eventFieldLabel('referer')).toBe('Referer');
    expect(eventFieldLabel('content_type')).toBe('Content-Type');
    expect(eventFieldLabel('body')).toBe('请求体');
    expect(eventFieldLabel('form_pair')).toBe('表单参数');
    expect(eventFieldLabel(undefined)).toBe('—');

    expect(formatDecodePath(['url', 'html'])).toBe('URL 解码 → HTML 解码');
    expect(formatDecodePath(['unicode', 'ctrlstrip', 'hex'])).toBe(
      'Unicode 解码 → 控制字符清理 → 十六进制解码',
    );
    expect(formatDecodePath(undefined)).toBe('—');

    expect(formatFieldOffset(0)).toBe('0');
    expect(formatFieldOffset(12)).toBe('12');
    expect(formatFieldOffset(undefined)).toBe('—');
    expect(formatByteSize(512)).toBe('512 字节');
    expect(formatByteSize(2048)).toBe('2 KiB（2048 字节）');
    expect(formatByteSize(undefined)).toBe('—');
    expect(truncateDisplayText('abcdef', 4)).toBe('abc…');
    expect(truncateDisplayText('abc', 4)).toBe('abc');
    expect(formatHttpVersion('1.1')).toBe('HTTP/1.1');
    expect(formatHttpVersion('HTTP/2')).toBe('HTTP/2');
    expect(formatHttpVersion(undefined)).toBe('');
  });

  it('builds a rule catalog index and resolves rule names, families, and site names', () => {
    const index = buildRuleCatalogIndex(catalog);
    expect(index.rules.get('semantic.sqli.union_select')?.name).toBe('联合查询注入');
    expect(index.rules.get('vendor.xss.script')?.name).toBe('脚本标签注入');

    expect(resolveRuleDisplay(index, {
      ruleId: 'semantic.sqli.union_select',
    })).toEqual({
      ruleId: 'semantic.sqli.union_select',
      ruleName: '联合查询注入',
      family: 'sqli',
      familyName: 'SQL 注入',
    });
    expect(resolveRuleDisplay(index, {
      ruleId: 'semantic.sqli.union_select',
      ruleName: '服务端规则名',
    }).ruleName).toBe('服务端规则名');
    expect(resolveRuleDisplay(index, {
      ruleId: 'missing.rule',
    })).toMatchObject({
      ruleId: 'missing.rule',
      ruleName: 'missing.rule',
      familyName: '—',
    });
    expect(resolveRuleDisplay(buildRuleCatalogIndex(undefined), {
      ruleId: 'semantic.sqli.union_select',
      family: 'sqli',
    })).toEqual({
      ruleId: 'semantic.sqli.union_select',
      ruleName: 'semantic.sqli.union_select',
      family: 'sqli',
      familyName: 'SQL 注入',
    });

    const primary = resolveEventPrimaryRule({
      ...baseEvent,
      rule_id: undefined,
      rule_name: undefined,
      family: undefined,
      hits: [{
        rule_id: 'vendor.xss.script',
        family: 'xss',
        confidence: 'low',
      }],
    }, index);
    expect(primary.ruleName).toBe('脚本标签注入');
    expect(primary.familyName).toBe('跨站脚本');

    expect(resolveEventSiteName({ ...baseEvent, site_name: '服务端站点' }, sites))
      .toBe('服务端站点');
    expect(resolveEventSiteName(baseEvent, sites)).toBe('shop.example');
    expect(resolveEventSiteName({ ...baseEvent, site_id: 'site_missing' }, sites))
      .toBe('未知站点');
  });

  it('normalizes request context with event.request and top-level fallbacks', () => {
    const fullEvent: WafEvent = {
      ...baseEvent,
      request: {
        scheme: 'https',
        http_version: 'HTTP/1.1',
        method: 'POST',
        host: 'shop.example',
        path: '/api/login',
        query: 'next=%2Fdashboard&user=admin',
        user_agent: 'TestAgent/1.0',
        referer: 'https://shop.example/login',
        content_type: 'application/x-www-form-urlencoded',
        content_length: 42,
        client_ip: '203.0.113.9',
        country: 'SG',
        headers: [{ name: 'Accept', value: 'application/json' }],
        body_excerpt: 'user=admin',
        body_bytes: 42,
        body_truncated: true,
        truncated: false,
      },
    };
    expect(formatRequestLine(fullEvent)).toBe(
      'POST /api/login?next=%2Fdashboard&user=admin HTTP/1.1',
    );
    expect(formatRequestSummary(fullEvent)).toBe(
      'POST shop.example /api/login?next=%2Fdashboard&user=admin',
    );
    expect(formatRequestSummary(fullEvent, { includeScheme: true })).toBe(
      'POST https://shop.example/api/login?next=%2Fdashboard&user=admin',
    );
    expect(normalizedEventRequest(fullEvent)).toMatchObject({
      method: 'POST',
      host: 'shop.example',
      path: '/api/login',
      query: 'next=%2Fdashboard&user=admin',
      clientIp: '203.0.113.9',
      country: 'SG',
      bodyTruncated: true,
    });

    const sensitiveHeadersEvent: WafEvent = {
      ...fullEvent,
      request: {
        ...fullEvent.request,
        headers: [
          { name: 'Accept', value: 'application/json' },
          { name: 'Authorization', value: 'Bearer secret' },
          { name: 'Cookie', value: 'session=secret' },
          { name: 'X-Request-Id', value: 'req_1' },
        ],
      },
    };
    expect(normalizedEventRequest(sensitiveHeadersEvent).headers).toEqual([
      { name: 'Accept', value: 'application/json' },
      { name: 'X-Request-Id', value: 'req_1' },
    ]);

    const fallbackEvent: WafEvent = {
      ...baseEvent,
      method: 'GET',
      host: 'fallback.example',
      path: '/search?q=hello%20world&x=1',
      trusted_client_ip: '198.51.100.2',
      country: 'US',
    };
    expect(formatRequestLine(fallbackEvent)).toBe(
      'GET /search?q=hello%20world&x=1',
    );
    expect(formatRequestSummary(fallbackEvent)).toBe(
      'GET fallback.example /search?q=hello%20world&x=1',
    );
    expect(normalizedEventRequest(fallbackEvent)).toMatchObject({
      method: 'GET',
      host: 'fallback.example',
      path: '/search',
      query: 'q=hello%20world&x=1',
      clientIp: '198.51.100.2',
      country: 'US',
      headers: [],
    });
  });

  it('decodes query parameters safely including malformed sequences', () => {
    expect(decodeQueryComponent('hello+world%21')).toBe('hello world!');
    expect(decodeQueryComponent('%E0%A4%A')).toBe('%E0%A4%A');
    expect(parseQueryParameters('next=%2Fdashboard&user=admin&note=hello+world&bad=%E0%A4%A&flag'))
      .toEqual([
        { name: 'next', value: '/dashboard' },
        { name: 'user', value: 'admin' },
        { name: 'note', value: 'hello world' },
        { name: 'bad', value: '%E0%A4%A' },
        { name: 'flag', value: '' },
      ]);
    expect(parseQueryParameters('?a=1&&b=2')).toEqual([
      { name: 'a', value: '1' },
      { name: 'b', value: '2' },
    ]);
    expect(parseQueryParameters(undefined)).toEqual([]);
    expect(parseQueryParameters('')).toEqual([]);
  });

  it('normalizes every hit with matched evidence and falls back to the primary hit', () => {
    const index = buildRuleCatalogIndex(catalog);
    const eventWithHits: WafEvent = {
      ...baseEvent,
      field_offset: 12,
      confidence: 'high',
      decode_path: ['url', 'html'],
      hits_truncated: 2,
      hits: [
        {
          rule_id: 'semantic.sqli.union_select',
          family: 'sqli',
          confidence: 'high',
          field: 'query_pair',
          decode_path: ['url', 'html'],
          offset: 12,
          matched_text: "' UNION SELECT password FROM users --",
        },
        {
          rule_id: 'vendor.xss.script',
          family: 'xss',
          confidence: 'low',
          field: 'body',
          decode_path: ['html'],
          offset: 0,
          matched_text: '',
        },
      ],
    };
    const hits = eventHitsDisplay(eventWithHits, index);
    expect(hits).toHaveLength(2);
    expect(hits[0]).toMatchObject({
      ruleId: 'semantic.sqli.union_select',
      ruleName: '联合查询注入',
      familyName: 'SQL 注入',
      confidence: 'high',
      field: 'query_pair',
      fieldLabel: '查询参数',
      offset: 12,
      decodePathLabel: 'URL 解码 → HTML 解码',
      matchedText: "' UNION SELECT password FROM users --",
      isPrimary: true,
    });
    expect(hits[1]).toMatchObject({
      ruleId: 'vendor.xss.script',
      ruleName: '脚本标签注入',
      familyName: '跨站脚本',
      confidence: 'low',
      field: 'body',
      fieldLabel: '请求体',
      offset: 0,
      decodePathLabel: 'HTML 解码',
      matchedText: '',
      isPrimary: false,
    });

    const fallbackHits = eventHitsDisplay({
      ...baseEvent,
      rule_name: undefined,
      family: 'sqli',
      field: 'query',
      confidence: 'medium',
      field_offset: 0,
      decode_path: ['url'],
    }, index);
    expect(fallbackHits).toHaveLength(1);
    expect(fallbackHits[0]).toMatchObject({
      ruleId: 'semantic.sqli.union_select',
      ruleName: '联合查询注入',
      familyName: 'SQL 注入',
      confidence: 'medium',
      fieldLabel: '查询串',
      offset: 0,
      decodePathLabel: 'URL 解码',
      matchedText: undefined,
      isPrimary: true,
    });

    const missingCatalogHits = eventHitsDisplay(eventWithHits, buildRuleCatalogIndex(undefined));
    expect(missingCatalogHits[0].ruleName).toBe('semantic.sqli.union_select');
    expect(eventHitsDisplay({
      ...baseEvent,
      rule_id: undefined,
      family: undefined,
      hits: undefined,
    }, index)).toEqual([]);
  });
});
