import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { OverviewPage } from './OverviewPage';
import { jsonResponse as json, problemResponse } from '../test/http';

const fetchMock = vi.fn();

const DAY_MS = 24 * 60 * 60 * 1000;

function isoFromNow(days: number): string {
  return new Date(Date.now() + days * DAY_MS).toISOString();
}

const health = {
  status: 'ok',
  service: 'wafd',
  role: 'control',
  time: '2026-12-15T12:00:00Z',
};

function baseSystemStatus(overrides: Record<string, unknown> = {}) {
  return {
    service: 'wafd',
    role: 'control',
    version: '1.2.3',
    status: 'ok',
    time: '2026-12-15T12:00:00Z',
    uptime_seconds: 3600,
    storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
    pack: { format_version: 2, status: 'compiler_ready' },
    deployer: {
      transport: 'unix',
      status: 'available',
      applying: false,
      drift: { state: 'in_sync', detail: 'ok' },
    },
    events: { status: 'ok', detail: 'event query ok' },
    publish: {
      status: 'automatic',
      applied: true,
      reloaded: true,
      detail: 'automatic',
    },
    auth: { enabled: true, available: true, status: 'enabled', detail: '' },
    audit: { available: true, status: 'ok', detail: '' },
    certificates: {
      configured: true,
      available: true,
      materialization_configured: true,
      status: 'ok',
      detail: '',
    },
    syslog: {
      status: 'disabled',
      detail: 'disabled',
      configured: false,
      enabled: false,
      connected: false,
      has_override: false,
      dropped: 0,
    },
    ...overrides,
  };
}

function baseEventStats(overrides: Record<string, unknown> = {}) {
  return {
    from: '2026-12-14T12:00:00Z',
    to: '2026-12-15T12:00:00Z',
    bucket: 'hour',
    metric_source: 'stored_waf_events',
    notice: 'Derived from events stored in the WAF event database; not total NGINX traffic.',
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
      {
        key: 'site_api',
        total: 12,
        blocked: 2,
        observed: 1,
        allowed: 9,
        would_block: 2,
      },
    ],
    by_stage: [
      { key: 'waf_common', count: 30 },
      { key: 'waf_vuln', count: 12 },
    ],
    by_family: [
      { key: 'sqli', count: 8 },
      { key: 'xss', count: 4 },
    ],
    top_rules: [
      { key: 'semantic.sqli.union_select', count: 6 },
      { key: 'owaf.base.xss', count: 2 },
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

function baseTrafficStats(overrides: Record<string, unknown> = {}) {
  return {
    from: '2026-12-14T12:00:00Z',
    to: '2026-12-15T12:00:00Z',
    bucket: 'hour',
    metric_source: 'nginx_waf_requests_total',
    notice: 'Sampled from loopback /__waf/metrics (waf_requests_total).',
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
      retention_seconds: 32 * 24 * 3600,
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
        requests: 600,
        blocked: 70,
        observed: 5,
        allowed: 525,
        samples: 20,
      },
    ],
    ...overrides,
  };
}

const ruleCatalog = {
  common: [],
  vuln: [
    {
      id: 'semantic.sqli.union_select',
      name: 'SQL 注入联合查询',
      family: 'sqli',
      family_name: 'SQL 注入',
    },
    {
      id: 'owaf.base.xss',
      name: '跨站脚本标签注入',
      family: 'xss',
      family_name: '跨站脚本',
    },
  ],
  families: [
    { id: 'sqli', name: 'SQL 注入' },
    { id: 'xss', name: '跨站脚本' },
  ],
};

function baseRuleFeed(overrides: Record<string, unknown> = {}) {
  return {
    url: 'https://feed.example.invalid/latest',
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
        package_sha256: 'f'.repeat(64),
        applied_at: '2026-12-15T10:00:00Z',
        active: true,
      },
    ],
    ...overrides,
  };
}

const sites = [
  {
    id: 'site_shop',
    name: 'shop.example',
    active_revision: 2,
    config_sha256: 'a'.repeat(64),
    mode: 'enforce',
    fail_mode: 'open',
    block_level: 'high',
    created_at: '2026-12-14T09:00:00Z',
    updated_at: '2026-12-15T09:00:00Z',
  },
  {
    id: 'site_api',
    name: 'api.example',
    active_revision: 1,
    config_sha256: 'b'.repeat(64),
    mode: 'observe',
    fail_mode: 'closed',
    block_level: 'medium',
    created_at: '2026-12-14T10:00:00Z',
    updated_at: '2026-12-15T09:00:00Z',
  },
];

function certificates() {
  return [
    {
      id: 'cert_shop',
      name: 'shop.example',
      common_name: 'shop.example',
      sans: { dns_names: [], ip_addresses: [], email_addresses: [], uris: [] },
      issuer: 'issuer',
      serial: '01',
      not_before: isoFromNow(-30),
      not_after: isoFromNow(60),
      fingerprint_sha256: 'c'.repeat(64),
      cert_sha256: 'd'.repeat(64),
      chain_length: 1,
      expired: false,
      not_yet_valid: false,
      status: 'valid',
      key_fingerprint: 'e'.repeat(64),
      key_version: '1',
      certificate_path: '/etc/waf/certs/cert.pem',
      key_path: '/etc/waf/certs/key.pem',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
    {
      id: 'cert_api',
      name: 'api.example',
      common_name: 'api.example',
      sans: { dns_names: [], ip_addresses: [], email_addresses: [], uris: [] },
      issuer: 'issuer',
      serial: '02',
      not_before: isoFromNow(-30),
      not_after: isoFromNow(10),
      fingerprint_sha256: 'f'.repeat(64),
      cert_sha256: '1'.repeat(64),
      chain_length: 1,
      expired: false,
      not_yet_valid: false,
      status: 'valid',
      key_fingerprint: '2'.repeat(64),
      key_version: '1',
      certificate_path: '/etc/waf/certs/cert2.pem',
      key_path: '/etc/waf/certs/key2.pem',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
  ];
}

function renderOverview(initialEntry = '/') {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <OverviewPage />
      </MemoryRouter>
    </ApiProvider>,
  );
}

function primaryText(root: HTMLElement): string {
  const clone = root.cloneNode(true) as HTMLElement;
  clone.querySelectorAll('details.advanced-details').forEach((element) => element.remove());
  return clone.textContent ?? '';
}

function advancedText(root: HTMLElement): string {
  return Array.from(root.querySelectorAll('details.advanced-details'))
    .map((element) => element.textContent ?? '')
    .join(' ');
}

function kpiCard(root: HTMLElement, title: string): HTMLElement {
  const label = within(root).getByText(title, { selector: '.overview-kpi .metric-head span' });
  return label.closest('.overview-kpi') as HTMLElement;
}

function panelByHeading(root: HTMLElement, heading: string): HTMLElement {
  return within(root).getByRole('heading', { name: heading }).closest('section') as HTMLElement;
}

function mockOverviewResponses(overrides: {
  eventStats?: () => Response;
  trafficStats?: () => Response;
  certificates?: () => Response;
  bans?: () => Response;
  sites?: () => Response;
  rules?: () => Response;
  ruleFeed?: () => Response;
  system?: () => Response;
} = {}) {
  fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/healthz') return json(health);
    if (url === '/api/v1/system/status') {
      return overrides.system ? overrides.system() : json(baseSystemStatus());
    }
    if (url === '/api/v1/sites') return overrides.sites ? overrides.sites() : json(sites);
    if (url.startsWith('/api/v1/events/stats')) {
      return overrides.eventStats ? overrides.eventStats() : json(baseEventStats());
    }
    if (url.startsWith('/api/v1/traffic/stats')) {
      return overrides.trafficStats ? overrides.trafficStats() : json(baseTrafficStats());
    }
    if (url === '/api/v1/rules') return overrides.rules ? overrides.rules() : json(ruleCatalog);
    if (url === '/api/v1/certificates') {
      return overrides.certificates ? overrides.certificates() : json(certificates());
    }
    if (url === '/api/v1/bans/active?limit=1') {
      return overrides.bans
        ? overrides.bans()
        : json({ manual: [], auto: [], next_cursor: 0, auto_total: 2 });
    }
    if (url === '/api/v1/rule-feed') {
      return overrides.ruleFeed ? overrides.ruleFeed() : json(baseRuleFeed());
    }
    throw new Error(`unexpected request ${url}`);
  });
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('OverviewPage redesigned dashboard', () => {
  it('renders real traffic, event charts, risks, and operator copy', async () => {
    mockOverviewResponses();
    const { container } = renderOverview();

    expect(await screen.findByRole('heading', { name: '总览' })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('请求与拦截趋势')).toBeInTheDocument());

    const systemCard = kpiCard(container, '系统健康');
    expect(within(systemCard).getByText('正常')).toBeInTheDocument();
    expect(systemCard).toHaveTextContent('配置已同步 · v1.2.3');

    const sitesCard = kpiCard(container, '防护站点');
    expect(sitesCard).toHaveTextContent('2');
    expect(sitesCard).toHaveTextContent('阻断防护 1 · 仅观察 1');

    const trafficCard = kpiCard(container, '请求总数');
    expect(trafficCard).toHaveTextContent('1,000');
    expect(trafficCard).toHaveTextContent('较上期 +25%');
    expect(trafficCard).toHaveTextContent('采样覆盖 2/2 时段');

    const rateCard = kpiCard(container, '拦截率');
    expect(rateCard).toHaveTextContent('12%');
    expect(rateCard).toHaveTextContent('已阻断 120 · 仅观察 10');

    const eventCard = kpiCard(container, '攻击事件');
    expect(eventCard).toHaveTextContent('42');
    expect(eventCard).toHaveTextContent('较上期 +40%');
    expect(eventCard).toHaveTextContent('仅观察 5');

    const rulesCard = kpiCard(container, '规则更新');
    expect(rulesCard).toHaveTextContent('2 条');
    expect(rulesCard).toHaveTextContent('已同步');

    const trafficPanel = panelByHeading(container, '请求与拦截趋势');
    expect(within(trafficPanel).getByText(/采样状态：采样正常/)).toBeInTheDocument();
    expect(trafficPanel).toHaveTextContent('数据来自本机数据面真实请求计数');
    expect(trafficPanel.querySelector('.trend-bars')).not.toBeNull();

    const eventPanel = panelByHeading(container, '攻击事件趋势');
    expect(eventPanel).toHaveTextContent('数据来自已记录的攻击事件，不是全部访问流量；仅观察表示命中但未实际阻断。');
    expect(eventPanel.querySelector('.trend-bars')).not.toBeNull();

    const familyPanel = panelByHeading(container, '攻击类型分布');
    expect(within(familyPanel).getByText('SQL 注入')).toBeInTheDocument();
    expect(within(familyPanel).getByText('跨站脚本')).toBeInTheDocument();

    const rulesPanel = panelByHeading(container, '高频命中规则');
    expect(within(rulesPanel).getByText('SQL 注入联合查询')).toBeInTheDocument();
    expect(within(rulesPanel).getByText('跨站脚本标签注入')).toBeInTheDocument();

    const sitePanel = panelByHeading(container, '站点防护态势');
    expect(within(sitePanel).getByText('shop.example')).toBeInTheDocument();
    expect(within(sitePanel).getByText('api.example')).toBeInTheDocument();

    const resourcePanel = panelByHeading(container, '证书与资源');
    expect(resourcePanel).toHaveTextContent('10 天后到期');
    expect(resourcePanel).toHaveTextContent('自动 2 · 手动 0');

    const attention = screen.getByRole('region', { name: '需要关注' });
    expect(attention).toHaveTextContent('站点处于仅观察模式');
    expect(attention).toHaveTextContent('api.example');
    expect(attention).toHaveTextContent('1 张证书将在 30 天内到期');

    const primary = primaryText(container);
    for (const forbidden of [
      'site_shop',
      'site_api',
      'semantic.sqli.union_select',
      'owaf.base.xss',
      'stored_waf_events',
      'nginx_waf_requests_total',
      'would_block',
      '/__waf/metrics',
      'in_sync',
      'compiler_ready',
      'sqlite',
      'wal',
    ]) {
      expect(primary).not.toContain(forbidden);
    }

    const advanced = advancedText(container);
    expect(advanced).toContain('stored_waf_events');
    expect(advanced).toContain('nginx_waf_requests_total');
    expect(advanced).toContain('/__waf/metrics');
    expect(advanced).toContain('would_block');
    expect(advanced).toContain('site_shop');
    expect(advanced).toContain('semantic.sqli.union_select');
    expect(advanced).toContain('in_sync');

    const urls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(urls.filter((url) => url.startsWith('/api/v1/events/stats'))).toHaveLength(1);
    expect(urls.filter((url) => url.startsWith('/api/v1/traffic/stats'))).toHaveLength(1);
    expect(urls.filter((url) => url === '/api/v1/bans/active?limit=1')).toHaveLength(1);
    expect(urls).not.toContain('/api/v1/system/deployer');
  });

  it('exposes drill-down links and a keyboard-accessible data table', async () => {
    mockOverviewResponses();
    const { container } = renderOverview();
    await screen.findByRole('heading', { name: '请求与拦截趋势' });

    const trafficPanel = panelByHeading(container, '请求与拦截趋势');
    const bucketLink = within(trafficPanel)
      .getAllByRole('link', { name: /查看该时段攻击日志/ })[0];
    expect(bucketLink.getAttribute('href')).toContain('/events?from=2026-12-15T10%3A00%3A00Z');

    fireEvent.click(within(trafficPanel).getByRole('button', { name: '查看数据表' }));
    const table = within(trafficPanel).getByRole('table', { name: '请求流量数据表' });
    expect(table).toHaveTextContent('400');
    expect(table).toHaveTextContent('600');
    expect(table).toHaveTextContent('4 次');

    const familyPanel = panelByHeading(container, '攻击类型分布');
    const familyLink = within(familyPanel).getByRole('link', { name: /SQL 注入/ });
    expect(familyLink.getAttribute('href')).toContain('family=sqli');

    const topRulesPanel = panelByHeading(container, '高频命中规则');
    const ruleLink = within(topRulesPanel).getByRole('link', { name: /SQL 注入联合查询/ });
    expect(ruleLink.getAttribute('href')).toContain('rule_id=semantic.sqli.union_select');

    const sitePanel = panelByHeading(container, '站点防护态势');
    const siteLink = within(sitePanel).getByRole('link', { name: 'shop.example' });
    expect(siteLink.getAttribute('href')).toBe('/sites/site_shop');
    const siteEventLink = within(sitePanel).getByRole('link', { name: /shop.example：30 起攻击事件/ });
    expect(siteEventLink.getAttribute('href')).toContain('site_id=site_shop');

    const hero = kpiCard(container, '系统健康');
    expect(hero.getAttribute('href')).toBe('/system');
  });

  it('switches range in URL, refetches only stats, and preserves range state', async () => {
    mockOverviewResponses();
    const { container } = renderOverview();
    await screen.findByRole('heading', { name: '攻击事件趋势' });

    const initialUrls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(initialUrls.find((url) => url.startsWith('/api/v1/events/stats'))).toContain('bucket=hour');
    expect(initialUrls.find((url) => url.startsWith('/api/v1/traffic/stats'))).toContain('bucket=hour');
    const sitesBefore = initialUrls.filter((url) => url === '/api/v1/sites').length;

    fireEvent.click(screen.getByRole('button', { name: '7 天' }));
    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([input]) => String(input));
      expect(urls.some((url) =>
        url.startsWith('/api/v1/events/stats') && url.includes('bucket=day'))).toBe(true);
      expect(urls.some((url) =>
        url.startsWith('/api/v1/traffic/stats') && url.includes('bucket=day'))).toBe(true);
    });
    expect(screen.getByRole('button', { name: '7 天' })).toHaveAttribute('aria-pressed', 'true');
    const afterUrls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(afterUrls.filter((url) => url === '/api/v1/sites').length).toBe(sitesBefore);
    expect(container).toHaveTextContent('近 7 天');
  });

  it('starts with the 7d URL range when provided', async () => {
    mockOverviewResponses();
    renderOverview('/?range=7d');
    await screen.findByRole('heading', { name: '攻击事件趋势' });
    const urls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(urls.find((url) => url.startsWith('/api/v1/events/stats'))).toContain('bucket=day');
    expect(screen.getByRole('button', { name: '7 天' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('refreshes all data and recalculates the current window', async () => {
    mockOverviewResponses();
    renderOverview();
    await screen.findByRole('heading', { name: '请求与拦截趋势' });

    const refresh = screen.getAllByRole('button', { name: /^刷新$/ })[0];
    fireEvent.click(refresh);
    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([input]) => String(input));
      expect(urls.filter((url) => url === '/healthz')).toHaveLength(2);
      expect(urls.filter((url) => url === '/api/v1/sites')).toHaveLength(2);
      expect(urls.filter((url) => url.startsWith('/api/v1/events/stats'))).toHaveLength(2);
      expect(urls.filter((url) => url.startsWith('/api/v1/traffic/stats'))).toHaveLength(2);
    });
  });

  it('shows honest errors and recovers on retry without fabricated zeros', async () => {
    let eventsAvailable = false;
    let trafficAvailable = false;
    mockOverviewResponses({
      eventStats: () => eventsAvailable
        ? json(baseEventStats())
        : problemResponse(503, 'Service Unavailable', 'event database is unavailable'),
      trafficStats: () => trafficAvailable
        ? json(baseTrafficStats())
        : problemResponse(503, 'Service Unavailable', 'traffic query failed'),
      certificates: () => problemResponse(503, 'Service Unavailable', 'certificate store unavailable'),
    });
    const { container } = renderOverview();
    await screen.findByRole('heading', { name: '请求与拦截趋势' });

    expect(kpiCard(container, '攻击事件')).toHaveTextContent('—');
    expect(kpiCard(container, '请求总数')).toHaveTextContent('—');
    expect(kpiCard(container, '拦截率')).toHaveTextContent('—');
    expect(primaryText(container)).not.toContain('42');
    expect(primaryText(container)).not.toContain('1,000');
    expect(primaryText(container)).not.toContain('12%');
    expect(screen.getByText('部分状态暂不可用，无法完成完整检查。')).toBeInTheDocument();

    const trafficPanel = panelByHeading(container, '请求与拦截趋势');
    expect(within(trafficPanel).getByText('服务暂时不可用')).toBeInTheDocument();
    const eventPanel = panelByHeading(container, '攻击事件趋势');
    expect(within(eventPanel).getByText('服务暂时不可用')).toBeInTheDocument();
    const resourcePanel = panelByHeading(container, '证书与资源');
    expect(within(resourcePanel).getByText('服务暂时不可用')).toBeInTheDocument();
    expect(primaryText(container)).not.toContain('全部有效');

    eventsAvailable = true;
    trafficAvailable = true;
    fireEvent.click(within(eventPanel).getByRole('button', { name: /重试/ }));
    await waitFor(() => {
      expect(kpiCard(container, '攻击事件')).toHaveTextContent('42');
    });
    expect(within(eventPanel).getByText(/数据来自已记录的攻击事件，不是全部访问流量/)).toBeInTheDocument();
  });

  it('distinguishes real zero data from unavailable and shows empty states', async () => {
    mockOverviewResponses({
      eventStats: () => json(baseEventStats({
        total_events: 0,
        blocked: 0,
        observed: 0,
        allowed: 0,
        would_block: 0,
        previous: {
          ...baseEventStats().previous,
          total_events: 0,
          blocked: 0,
          observed: 0,
          allowed: 0,
          would_block: 0,
        },
        by_site: [],
        by_stage: [],
        by_family: [],
        top_rules: [],
        buckets: [
          { start: '2026-12-15T10:00:00Z', total: 0, blocked: 0, observed: 0, allowed: 0, would_block: 0 },
          { start: '2026-12-15T11:00:00Z', total: 0, blocked: 0, observed: 0, allowed: 0, would_block: 0 },
        ],
      })),
      trafficStats: () => json(baseTrafficStats({
        total_requests: 0,
        blocked: 0,
        observed: 0,
        allowed: 0,
        samples: 0,
        buckets: [
          { start: '2026-12-15T10:00:00Z', requests: 0, blocked: 0, observed: 0, allowed: 0, samples: 0 },
        ],
        sampler: {
          ...baseTrafficStats().sampler,
          status: 'starting',
          first_success_at: '',
          last_success_at: '',
          last_sample_at: '',
        },
      })),
      sites: () => json([]),
      certificates: () => json([]),
      rules: () => json({ common: [], vuln: [], families: [] }),
    });
    const { container } = renderOverview();
    const emptyBanner = await screen.findByRole('status', { name: '尚未加载漏洞规则' });

    expect(kpiCard(container, '攻击事件')).toHaveTextContent('0');
    expect(kpiCard(container, '请求总数')).toHaveTextContent('—');
    expect(kpiCard(container, '请求总数')).toHaveTextContent('尚无可统计数据（等待采样）');
    expect(kpiCard(container, '拦截率')).toHaveTextContent('—');

    expect(emptyBanner).toBeInTheDocument();
    expect(within(emptyBanner).getByRole('link', { name: /前往规则更新/ })).toHaveAttribute('href', '/rule-feed');
    expect(screen.getByText('还没有防护站点')).toBeInTheDocument();
    expect(screen.getByText('尚未导入证书')).toBeInTheDocument();
    expect(panelByHeading(container, '请求与拦截趋势')).toHaveTextContent('流量采样正在初始化');
    expect(panelByHeading(container, '攻击事件趋势')).toHaveTextContent('所选时间范围内没有已记录');
  });

  it('surfaces auth failures without inventing metrics', async () => {
    mockOverviewResponses({
      eventStats: () => problemResponse(401, 'Unauthorized', 'authentication required'),
      trafficStats: () => problemResponse(401, 'Unauthorized', 'authentication required'),
    });
    const { container } = renderOverview();
    await screen.findByRole('heading', { name: '攻击事件趋势' });
    const eventPanel = panelByHeading(container, '攻击事件趋势');
    expect(within(eventPanel).getByText('登录状态已失效')).toBeInTheDocument();
    expect(within(eventPanel).queryByText('42')).not.toBeInTheDocument();
    expect(kpiCard(container, '攻击事件')).toHaveTextContent('—');
  });

  it('does not show the all-clear banner while a source is unavailable', async () => {
    mockOverviewResponses({
      certificates: () => problemResponse(500, 'Internal Server Error', 'failed'),
      sites: () => json(sites.map((site) => ({ ...site, mode: 'enforce' }))),
    });
    renderOverview();
    await screen.findByRole('heading', { name: '请求与拦截趋势' });
    expect(screen.queryByText('当前未发现需要处理的配置风险')).not.toBeInTheDocument();
    expect(screen.getByText('证书状态暂不可用')).toBeInTheDocument();
  });
});
