import { describe, expect, it } from 'vitest';
import type {
  ActiveBanList,
  Certificate,
  EventStats,
  RuleCatalog,
  RuleFeedStatus,
  Site,
  SystemStatus,
  TrafficStats,
} from '../api/types';
import {
  axisLabelIndices,
  buildAttentionItems,
  buildEventChartRows,
  buildEventFamilyItems,
  buildEventStageItems,
  buildEventsOverviewUrl,
  buildSiteAttackRows,
  buildTopRuleItems,
  buildTrafficChartRows,
  eventDelta,
  formatCertificateDeadline,
  formatSharePercent,
  niceChartScale,
  overviewRangeWindow,
  overviewSummaryText,
  parseOverviewRange,
  summarizeBans,
  summarizeCertificates,
  summarizeRuleFeed,
  summarizeSites,
  foldContributions,
} from './overviewPresentation';

const NOW = new Date('2026-12-15T12:00:00Z');

function baseEventStats(overrides: Partial<EventStats> = {}): EventStats {
  return {
    from: '2026-12-14T12:00:00Z',
    to: '2026-12-15T12:00:00Z',
    bucket: 'hour',
    metric_source: 'stored_waf_events',
    notice: 'stored events only',
    total_events: 42,
    blocked: 12,
    observed: 5,
    allowed: 25,
    would_block: 7,
    previous: {
      from: '2026-12-13T12:00:00Z',
      to: '2026-12-14T12:00:00Z',
      total_events: 30,
      blocked: 9,
      observed: 4,
      allowed: 17,
      would_block: 5,
    },
    by_site: [
      {
        key: 'site_shop',
        total: 30,
        blocked: 10,
        observed: 4,
        allowed: 16,
        would_block: 5,
      },
    ],
    by_stage: [
      { key: 'waf_common', count: 30 },
      { key: 'ban', count: 2 },
    ],
    by_family: [
      { key: 'sqli', count: 8 },
      { key: 'xss', count: 4 },
    ],
    top_rules: [
      { key: 'semantic.sqli.union_select', count: 6 },
      { key: 'unknown.rule', count: 2 },
    ],
    buckets: [
      {
        start: '2026-12-15T10:00:00Z',
        total: 20,
        blocked: 6,
        observed: 3,
        allowed: 11,
        would_block: 4,
      },
      {
        start: '2026-12-15T11:00:00Z',
        total: 22,
        blocked: 6,
        observed: 2,
        allowed: 14,
        would_block: 3,
      },
    ],
    ...overrides,
  };
}

function baseTrafficStats(overrides: Partial<TrafficStats> = {}): TrafficStats {
  return {
    from: '2026-12-14T12:00:00Z',
    to: '2026-12-15T12:00:00Z',
    bucket: 'hour',
    metric_source: 'nginx_waf_requests_total',
    notice: 'sampled traffic',
    total_requests: 1000,
    blocked: 120,
    observed: 10,
    allowed: 870,
    samples: 24,
    previous: {
      from: '2026-12-13T12:00:00Z',
      to: '2026-12-14T12:00:00Z',
      total_requests: 800,
      blocked: 80,
      observed: 8,
      allowed: 712,
      samples: 24,
    },
    sampler: {
      status: 'ok',
      interval_seconds: 15,
      retention_seconds: 2764800,
      first_success_at: '2026-12-14T12:00:00Z',
      last_sample_at: '2026-12-15T12:00:00Z',
      last_success_at: '2026-12-15T12:00:00Z',
      last_error: '',
      consecutive_failures: 0,
    },
    buckets: [
      {
        start: '2026-12-15T10:00:00Z',
        requests: 400,
        blocked: 50,
        observed: 5,
        allowed: 345,
        samples: 4,
      },
      {
        start: '2026-12-15T11:00:00Z',
        requests: 0,
        blocked: 0,
        observed: 0,
        allowed: 0,
        samples: 0,
      },
    ],
    ...overrides,
  };
}

function site(overrides: Partial<Site> = {}): Site {
  return {
    id: 'site_shop',
    name: 'shop.example',
    active_revision: 2,
    config_sha256: 'a'.repeat(64),
    mode: 'enforce',
    fail_mode: 'open',
    block_level: 'high',
    created_at: '2026-12-14T09:00:00Z',
    updated_at: '2026-12-15T09:00:00Z',
    ...overrides,
  };
}

function certificate(overrides: Partial<Certificate> = {}): Certificate {
  return {
    id: 'cert_1',
    name: 'shop.example',
    common_name: 'shop.example',
    sans: { dns_names: [], ip_addresses: [], email_addresses: [], uris: [] },
    issuer: 'issuer',
    serial: '01',
    not_before: '2026-01-01T00:00:00Z',
    not_after: '2027-03-01T00:00:00Z',
    fingerprint_sha256: 'b'.repeat(64),
    cert_sha256: 'c'.repeat(64),
    chain_length: 1,
    expired: false,
    not_yet_valid: false,
    status: 'valid',
    key_fingerprint: 'd'.repeat(64),
    key_version: '1',
    certificate_path: '/etc/waf/certs/cert.pem',
    key_path: '/etc/waf/certs/key.pem',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

function ruleCatalog(): RuleCatalog {
  return {
    common: [],
    vuln: [
      {
        id: 'semantic.sqli.union_select',
        name: 'SQL 注入联合查询',
        family: 'sqli',
        family_name: 'SQL 注入',
      },
    ],
    families: [{ id: 'sqli', name: 'SQL 注入' }],
  };
}

function baseRuleFeed(overrides: Partial<RuleFeedStatus> = {}): RuleFeedStatus {
  return {
    url: 'https://example.invalid/feed',
    url_override: '',
    configured: true,
    has_token: false,
    token_masked: '',
    token_available: false,
    public_key_configured: true,
    key_ids: ['v1'],
    interval: '24h',
    allow_insecure: false,
    last_check_at: '2026-12-15T10:00:00Z',
    last_status: 'ok',
    last_error: '',
    current_sequence: 3,
    active_sequence: 3,
    current_ruleset_version: 'sha256:abc',
    accepted_ruleset_version: 'sha256:abc',
    source: 'feed',
    channel: 'free',
    last_applied_at: '2026-12-15T10:00:00Z',
    active_history_id: 'hist_1',
    history: [
      {
        id: 'hist_1',
        sequence: 3,
        ruleset_version: 'sha256:abc',
        channel: 'free',
        source: 'feed',
        rule_count: 102,
        package_sha256: 'e'.repeat(64),
        applied_at: '2026-12-15T10:00:00Z',
        active: true,
      },
    ],
    ...overrides,
  };
}

function baseSystem(overrides: Partial<SystemStatus> = {}): SystemStatus {
  return {
    service: 'wafd',
    role: 'control',
    version: '0.1.8',
    status: 'ok',
    time: '2026-12-15T12:00:00Z',
    uptime_seconds: 1000,
    storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
    pack: { format_version: 2, status: 'compiler_ready' },
    deployer: {
      transport: 'unix',
      status: 'available',
      applying: false,
      drift: { state: 'in_sync', detail: 'ok' },
    },
    events: { status: 'ok', detail: 'ok' },
    publish: {
      status: 'automatic',
      applied: true,
      reloaded: true,
      detail: 'ok',
    },
    certificates: {
      configured: true,
      available: true,
      materialization_configured: true,
      status: 'ok',
      detail: 'ok',
    },
    ...overrides,
  };
}

describe('overview range and formatting helpers', () => {
  it('parses ranges and computes UTC windows', () => {
    expect(parseOverviewRange(null)).toBe('24h');
    expect(parseOverviewRange('7d')).toBe('7d');
    expect(parseOverviewRange('30d')).toBe('30d');
    expect(parseOverviewRange('bogus')).toBe('24h');

    expect(overviewRangeWindow('24h', NOW)).toEqual({
      from: '2026-12-14T12:00:00Z',
      to: '2026-12-15T12:00:00Z',
      bucket: 'hour',
      label: '近 24 小时',
    });
    expect(overviewRangeWindow('7d', NOW).bucket).toBe('day');
    expect(overviewRangeWindow('30d', NOW).from).toBe('2026-11-15T12:00:00Z');
  });

  it('formats shares and deltas without fake values', () => {
    expect(formatSharePercent(0, 0)).toBe('—');
    expect(formatSharePercent(1, 100000)).toBe('<0.1%');
    expect(formatSharePercent(12, 42)).toBe('28.6%');
    expect(eventDelta(42, 30)).toMatchObject({ direction: 'up', text: '较上期 +40%' });
    expect(eventDelta(30, 42)).toMatchObject({ direction: 'down', text: '较上期 -28.6%' });
    expect(eventDelta(0, 0)).toMatchObject({ direction: 'flat', text: '与上期持平' });
    expect(eventDelta(2, 0)).toMatchObject({ direction: 'up', text: '上期 0' });
    expect(eventDelta(2, undefined).direction).toBe('none');
  });

  it('computes nice chart scales and axis labels', () => {
    expect(niceChartScale(42)).toEqual({ max: 60, ticks: [0, 20, 40, 60] });
    expect(niceChartScale(3)).toEqual({ max: 3, ticks: [0, 1, 2, 3] });
    expect(niceChartScale(0)).toEqual({ max: 0, ticks: [] });
    expect(axisLabelIndices(4)).toEqual([0, 1, 2, 3]);
    expect(axisLabelIndices(24)).toEqual([0, 5, 9, 14, 18, 23]);
  });

  it('builds deterministic events drill-down URLs', () => {
    expect(buildEventsOverviewUrl({
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      family: 'sqli',
    })).toBe('/events?from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z&action=block&family=sqli');
    expect(buildEventsOverviewUrl({})).toBe('/events');
  });

  it('builds overview summary copy for states', () => {
    expect(overviewSummaryText({
      anyLoading: true,
      hasErrors: false,
      serviceLabel: '检查中',
    })).toBe('正在检查服务与采样状态…');
    expect(overviewSummaryText({
      anyLoading: false,
      hasErrors: true,
      serviceLabel: '异常',
    })).toContain('部分状态暂不可用');
    expect(overviewSummaryText({
      anyLoading: false,
      hasErrors: false,
      serviceLabel: '正常',
      driftState: 'in_sync',
      sitesSummary: { total: 3, enforce: 2, observe: 1, other: 0 },
    })).toBe('服务正常 · 配置已同步 · 2 个站点阻断防护，1 个仅观察');
  });
});

describe('overview chart and summary transformations', () => {
  it('folds top contributions and keeps unknown labels safe', () => {
    const folded = foldContributions(
      [
        { key: 'a', label: 'A', count: 6 },
        { key: 'b', label: 'B', count: 2 },
        { key: 'c', label: 'C', count: 1 },
      ],
      10,
      2,
    );
    expect(folded).toEqual([
      { key: 'a', label: 'A', count: 6, share: 0.6 },
      { key: 'b', label: 'B', count: 2, share: 0.2 },
      { key: '__other__', label: '其他 / 未分类', count: 2, share: 0.2 },
    ]);

    const familyStats = baseEventStats({
      total_events: 4,
      by_family: [{ key: 'future_family', count: 3 }, { key: '', count: 1 }],
    });
    const stageStats = baseEventStats({
      total_events: 3,
      by_stage: [{ key: 'ban', count: 2 }, { key: 'future_stage', count: 1 }],
    });
    expect(buildEventFamilyItems(familyStats).map((item) => item.label)).toEqual([
      '其他类型',
      '未分类',
    ]);
    expect(buildEventStageItems(stageStats).map((item) => item.label)).toEqual([
      '封禁检查',
      '其他阶段',
    ]);

    const rules = buildTopRuleItems(baseEventStats(), ruleCatalog());
    expect(rules[0].label).toBe('SQL 注入联合查询');
    expect(rules[1].label).toBe('未命名规则');
  });

  it('builds bucket chart rows with gaps and links', () => {
    const eventRows = buildEventChartRows(baseEventStats());
    expect(eventRows).toHaveLength(2);
    expect(eventRows[0].fullLabel).toContain('—');
    expect(eventRows[0].linkTo).toContain('/events?from=2026-12-15T10%3A00%3A00Z');
    expect(eventRows[1].end).toBe('2026-12-15T12:00:00Z');

    const trafficRows = buildTrafficChartRows(baseTrafficStats());
    expect(trafficRows[0].hasData).toBe(true);
    expect(trafficRows[0].samples).toBe(4);
    expect(trafficRows[1].hasData).toBe(false);
    expect(trafficRows[1].samples).toBe(0);
  });

  it('summarizes sites and maps attack rows without raw unknown IDs', () => {
    const sites = [
      site(),
      site({ id: 'site_api', name: 'api.example', mode: 'observe' }),
    ];
    expect(summarizeSites(sites)).toEqual({
      total: 2,
      enforce: 1,
      observe: 1,
      other: 0,
    });
    expect(buildSiteAttackRows(baseEventStats().by_site, sites)).toEqual([
      {
        siteId: 'site_shop',
        name: 'shop.example',
        mode: 'enforce',
        total: 30,
        blocked: 10,
        observed: 4,
        allowed: 16,
      },
    ]);
    expect(buildSiteAttackRows([
      { key: 'site_deleted', total: 2, blocked: 1, observed: 0, allowed: 1 },
    ], sites)).toEqual([
      {
        siteId: 'site_deleted',
        name: '未知站点',
        mode: 'unknown',
        total: 2,
        blocked: 1,
        observed: 0,
        allowed: 1,
      },
    ]);
    const bans: ActiveBanList = {
      manual: [],
      auto: [],
      next_cursor: 0,
      auto_total: 4,
    };
    expect(summarizeBans(bans)).toEqual({ manual: 0, auto: 4, total: 4 });
  });

  it('buckets certificates, bans, and rule feed summaries', () => {
    const certificates = [
      certificate({ id: 'expired', name: 'old.example', not_after: '2026-12-14T12:00:00Z', expired: true }),
      certificate({ id: 'soon', name: 'soon.example', not_after: '2026-12-20T12:00:00Z' }),
      certificate({ id: 'valid', name: 'ok.example', not_after: '2027-03-01T12:00:00Z' }),
      certificate({
        id: 'future',
        name: 'future.example',
        not_before: '2026-12-20T12:00:00Z',
        not_after: '2027-03-01T12:00:00Z',
        not_yet_valid: true,
      }),
    ];
    const summary = summarizeCertificates(certificates, NOW);
    expect(summary).toMatchObject({
      total: 4,
      valid: 1,
      expiring: 1,
      expired: 1,
      notYetValid: 1,
    });
    expect(summary.expiredItems[0].name).toBe('old.example');
    expect(summary.expiringItems[0].daysLeft).toBe(5);
    expect(summary.nearest.map((item) => item.name)).toEqual(['old.example', 'soon.example']);
    expect(formatCertificateDeadline(summary.expiredItems[0])).toBe('已过期');
    expect(formatCertificateDeadline(summary.expiringItems[0])).toBe('5 天后到期');

    expect(summarizeRuleFeed(ruleCatalog(), baseRuleFeed())).toMatchObject({
      ruleCount: 1,
      sourceLabel: '免费规则',
      stateLabel: '已同步',
      stateTone: 'ok',
      sequence: 3,
    });
    expect(summarizeRuleFeed(undefined, baseRuleFeed({
      last_status: 'failed',
      history: [{ ...baseRuleFeed().history[0], active: true }],
    }))).toMatchObject({
      ruleCount: 102,
      stateLabel: '更新失败',
      stateTone: 'danger',
    });
    expect(summarizeRuleFeed(ruleCatalog(), baseRuleFeed({
      configured: true,
      public_key_configured: false,
      last_status: '',
      last_check_at: '',
      source: 'none',
      channel: '',
    }))).toMatchObject({
      stateLabel: '待配置公钥',
      stateTone: 'warn',
    });
  });
});

describe('attention items', () => {
  it('returns no items when all clear', () => {
    const items = buildAttentionItems({
      system: baseSystem(),
      sites: [site()],
      certificates: [certificate()],
      bans: { manual: [], auto: [], next_cursor: 0, auto_total: 0 },
      rules: ruleCatalog(),
      ruleFeed: baseRuleFeed(),
      trafficStats: baseTrafficStats(),
      now: NOW,
    });
    expect(items).toEqual([]);
  });

  it('surfaces risks in severity order with operator copy', () => {
    const items = buildAttentionItems({
      system: baseSystem({
        deployer: {
          transport: 'unix',
          status: 'available',
          applying: false,
          drift: { state: 'drifted', detail: 'config mismatch' },
        },
        auth: {
          enabled: false,
          available: true,
          status: 'disabled',
          detail: '',
        },
        syslog: {
          status: 'degraded',
          detail: 'disconnected',
          configured: true,
          enabled: true,
          connected: false,
          has_override: false,
          dropped: 3,
        },
      }),
      sites: [
        site({ id: 'site_api', name: 'api.example', mode: 'observe' }),
      ],
      certificates: [
        certificate({ id: 'expired', name: 'old.example', expired: true }),
        certificate({ id: 'soon', name: 'soon.example', not_after: '2026-12-20T12:00:00Z' }),
      ],
      bans: { manual: [], auto: [], next_cursor: 0, auto_total: 0 },
      rules: { common: [], vuln: [], families: [] },
      ruleFeed: baseRuleFeed({ last_status: 'failed' }),
      trafficStats: baseTrafficStats({
        sampler: { ...baseTrafficStats().sampler, status: 'degraded' },
      }),
      now: NOW,
    });
    const codes = items.map((item) => item.code);
    expect(codes).toContain('deployer_drifted');
    expect(codes).toContain('cert_expired');
    expect(codes).toContain('rule_feed_failed');
    expect(codes).toContain('sites_observe');
    expect(codes).toContain('auth_disabled');
    expect(codes).toContain('syslog_degraded');
    expect(codes).toContain('traffic_degraded');
    expect(items[0].severity).toBe('danger');
    expect(items.find((item) => item.code === 'sites_observe')?.detail).toContain('api.example');
    expect(items.find((item) => item.code === 'syslog_degraded')?.detail).toContain('3 条');
    expect(items.findIndex((item) => item.severity === 'danger'))
      .toBeLessThan(items.findIndex((item) => item.severity === 'warn'));
  });

  it('reports unavailable sources without fabricating clear status', () => {
    const items = buildAttentionItems({
      sitesError: new Error('down'),
      certificatesError: new Error('down'),
      bansError: new Error('down'),
      rulesError: new Error('down'),
      ruleFeedError: new Error('down'),
      eventStatsError: new Error('down'),
      trafficStatsError: new Error('down'),
    });
    const codes = new Set(items.map((item) => item.code));
    expect(codes).toContain('sites_unavailable');
    expect(codes).toContain('certificates_unavailable');
    expect(codes).toContain('bans_unavailable');
    expect(codes).toContain('rules_unavailable');
    expect(codes).toContain('events_unavailable');
    expect(codes).toContain('traffic_unavailable');
  });
});
