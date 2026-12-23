import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { OverviewPage } from './OverviewPage';
import { formatDateTime } from '../lib/format';
import {
  jsonResponse as json,
  problemResponse,
} from '../test/http';

const fetchMock = vi.fn();

const health = {
  status: 'ok',
  service: 'wafd',
  role: 'control',
  time: '2026-12-15T09:00:00Z',
};

function baseEventStats(overrides: Record<string, unknown> = {}) {
  return {
    from: '2026-12-14T12:00:00Z',
    to: '2026-12-15T12:00:00Z',
    bucket: 'hour',
    metric_source: 'stored_waf_events',
    notice: 'Derived from events stored in the WAF event database; not total NGINX traffic. Use Prometheus /__waf/metrics for full traffic.',
    total_events: 42,
    blocked: 12,
    observed: 5,
    allowed: 25,
    would_block: 7,
    by_stage: [
      { key: 'waf_common', count: 30 },
      { key: 'http', count: 12 },
    ],
    by_family: [
      { key: 'sqli', count: 8 },
      { key: 'xss', count: 4 },
    ],
    top_rules: [
      { key: 'semantic.sqli.union_select', count: 6 },
      { key: 'vendor.xss.script', count: 3 },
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

function baseSystemStatus(overrides: Record<string, unknown> = {}) {
  return {
    service: 'wafd',
    role: 'control',
    version: 'dev',
    status: 'ok',
    time: '2026-12-15T09:00:00Z',
    uptime_seconds: 42,
    storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
    pack: { format_version: 2, status: 'compiler_ready' },
    deployer: {
      transport: 'unix',
      status: 'available',
      applying: false,
      drift: { state: 'in_sync', detail: 'observed runtime config and pack match active deployment dep_active_1' },
    },
    events: { status: 'ok', detail: 'read-only event queries are available' },
    publish: {
      status: 'artifact_only',
      artifacts_root: '/srv/waf/artifacts',
      applied: false,
      reloaded: false,
      detail: 'artifact only',
    },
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
      id: 'vendor.xss.script',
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

function renderOverview() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <MemoryRouter>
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

function kvRow(container: HTMLElement, label: string): HTMLElement {
  return within(container).getByText(label, { selector: 'dt' }).parentElement as HTMLElement;
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('OverviewPage operator dashboard', () => {
  it('renders human status cards, site names, and clean primary copy without raw identifiers', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') {
        return json([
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
        ]);
      }
      if (url === '/api/v1/events/stats') return json(baseEventStats());
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    const { container } = renderOverview();

    const sitesPanel = (
      await screen.findByRole('heading', { name: '防护站点' })
    ).closest('section') as HTMLElement;
    expect(await within(sitesPanel).findByText('shop.example')).toBeInTheDocument();
    expect(within(sitesPanel).getByText('api.example')).toBeInTheDocument();

    const healthPanel = screen.getByRole('heading', { name: '系统健康' }).closest('section') as HTMLElement;
    expect(await within(healthPanel).findByText('运行时长')).toBeInTheDocument();
    expect(kvRow(healthPanel, '服务状态')).toHaveTextContent('正常');
    expect(kvRow(healthPanel, '控制存储')).toHaveTextContent('正常');
    expect(kvRow(healthPanel, '规则数据')).toHaveTextContent('已就绪');
    expect(kvRow(healthPanel, '事件服务')).toHaveTextContent('正常');

    const cards = screen.getByRole('group', { name: '系统关键状态' });
    expect(cards).toHaveTextContent('正常');
    expect(cards).toHaveTextContent('已配置站点');
    expect(within(cards).getByText('2')).toBeInTheDocument();
    expect(cards).toHaveTextContent('近 24 小时 · 已阻断 12');
    expect(cards).toHaveTextContent('42');
    expect(cards).toHaveTextContent('已同步');
    expect(cards).toHaveTextContent('攻击日志可查询');

    const primary = primaryText(container);
    for (const forbidden of [
      '/api/v1',
      'GET /',
      'POST /',
      'sha256:',
      'ETag',
      'If-Match',
      '真实 API',
      '真实记录',
      '不使用 mock',
      'stored_waf_events',
      'artifact_only',
      'compiler_ready',
      'journal_mode',
      'sqlite',
      'site_shop',
      'site_api',
      'dep_active_1',
      'waf_common',
      'semantic.sqli.union_select',
      'vendor.xss.script',
      '/__waf/metrics',
      'Prometheus',
      '能力边界与剩余缺口',
      'API 约定',
    ]) {
      expect(primary).not.toContain(forbidden);
    }

    const advanced = advancedText(container);
    expect(advanced).toContain('stored_waf_events');
    expect(advanced).toContain('/__waf/metrics');
    expect(screen.queryByText('尚未加载漏洞规则')).not.toBeInTheDocument();
  });

  it('shows an empty-rules banner when no vulnerability rules are loaded', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') return json(baseEventStats());
      if (url === '/api/v1/rules') return json({ common: [], vuln: [], families: [] });
      throw new Error(`unexpected request ${url}`);
    });

    renderOverview();
    expect(await screen.findByText('尚未加载漏洞规则')).toBeInTheDocument();
    expect(screen.getByRole('status', { name: '尚未加载漏洞规则' }))
      .toHaveTextContent('配置在线规则源');
    expect(screen.getByRole('link', { name: '前往规则更新' }))
      .toHaveAttribute('href', '/rule-feed');
    expect(screen.queryByText('SQL 注入联合查询')).not.toBeInTheDocument();
  });
});

describe('OverviewPage deployer drift summary', () => {
  it.each([
    ['in_sync', '已同步', 'tag-ok'],
    ['propagating', '同步中', 'tag-info'],
    ['drifted', '有差异', 'tag-danger'],
    ['unknown', '未知', 'tag-warn'],
  ])(
    'renders %s drift from /system/status without requesting /system/deployer',
    async (state, label, toneClass) => {
      fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/healthz') return json(health);
        if (url === '/api/v1/system/status') {
          return json(baseSystemStatus({
            deployer: {
              transport: 'unix',
              status: 'available',
              applying: false,
              detail: 'local deployer socket is reachable',
              drift: {
                state,
                detail: `summary detail for ${state}`,
              },
            },
          }));
        }
        if (url === '/api/v1/sites') return json([]);
        if (url === '/api/v1/events/stats') return json(baseEventStats());
        if (url === '/api/v1/rules') return json(ruleCatalog);
        throw new Error(`unexpected request ${url}`);
      });

      const { container } = renderOverview();
      const deployerPanel = (
        await screen.findByRole('heading', { name: '本地部署器' })
      ).closest('section') as HTMLElement;
      const syncRow = await waitFor(() => kvRow(deployerPanel, '同步状态'));
      const tag = within(syncRow).getByText(label);
      expect(tag).toHaveClass('tag', toneClass);
      expect(primaryText(container)).not.toContain(`summary detail for ${state}`);
      expect(primaryText(container)).not.toContain(state);
      expect(advancedText(container)).toContain(`summary detail for ${state}`);
      expect(fetchMock.mock.calls.map(([input]) => String(input)))
        .not.toContain('/api/v1/system/deployer');
    },
  );

  it('shows missing drift honestly without inferring in_sync', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') {
        return json(baseSystemStatus({
          deployer: {
            transport: 'unix',
            status: 'available',
            applying: false,
            detail: 'local deployer socket is reachable',
          },
        }));
      }
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') return json(baseEventStats());
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    const { container } = renderOverview();
    const deployerPanel = (
      await screen.findByRole('heading', { name: '本地部署器' })
    ).closest('section') as HTMLElement;
    expect(
      await within(deployerPanel).findByText('状态未知：服务未提供同步状态'),
    ).toBeInTheDocument();
    expect(within(deployerPanel).queryByText('已同步')).not.toBeInTheDocument();
    expect(primaryText(container)).not.toContain('in_sync');
    expect(fetchMock.mock.calls.map(([input]) => String(input)))
      .not.toContain('/api/v1/system/deployer');
  });
});

describe('OverviewPage event summary', () => {
  it('renders human event totals, trend table, family/stage labels, and mapped rule names', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') return json(baseEventStats());
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    const { container } = renderOverview();
    const panel = (
      await screen.findByRole('heading', { name: '攻击事件概览' })
    ).closest('section') as HTMLElement;

    await waitFor(() => expect(kvRow(panel, '事件总数')).toHaveTextContent('42'));
    expect(kvRow(panel, '已阻断')).toHaveTextContent('12');
    expect(kvRow(panel, '仅观察')).toHaveTextContent('5');
    expect(kvRow(panel, '已允许')).toHaveTextContent('25');
    expect(kvRow(panel, '本应阻断')).toHaveTextContent('7');

    expect(within(panel).getByText('SQL 注入')).toBeInTheDocument();
    expect(within(panel).getByText('跨站脚本')).toBeInTheDocument();
    expect(within(panel).getByText('通用规则检测')).toBeInTheDocument();
    expect(within(panel).getByText('HTTP 限制')).toBeInTheDocument();
    expect(await within(panel).findByText('高频命中规则')).toBeInTheDocument();
    expect(within(panel).getByText('SQL 注入联合查询')).toBeInTheDocument();
    expect(within(panel).getByText('跨站脚本标签注入')).toBeInTheDocument();

    const primary = primaryText(container);
    expect(primary).toContain('数据来自已记录的攻击事件，不是全部访问流量。');
    expect(primary).not.toContain('stored_waf_events');
    expect(primary).not.toContain('semantic.sqli.union_select');
    expect(primary).not.toContain('vendor.xss.script');
    expect(primary).not.toContain('sqli');
    expect(primary).not.toContain('xss');
    expect(primary).not.toContain('waf_common');
    expect(primary).not.toContain('/__waf/metrics');

    const trend = within(panel).getByRole('region', { name: '事件趋势表格' });
    const rows = within(trend).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(trend).toHaveTextContent(formatDateTime('2026-12-15T10:00:00Z'));
    expect(trend).toHaveTextContent(formatDateTime('2026-12-15T11:00:00Z'));
    expect(rows[1]).toHaveTextContent('20');
    expect(rows[2]).toHaveTextContent('22');

    const advanced = panel.querySelector('details.advanced-details');
    expect(advanced?.textContent).toContain('stored_waf_events');
    expect(advanced?.textContent).toContain('/__waf/metrics');
    expect(advanced?.textContent).toContain('semantic.sqli.union_select');

    const fetchCalls = fetchMock.mock.calls.filter(
      ([input]) => String(input) === '/api/v1/events/stats',
    );
    expect(fetchCalls).toHaveLength(1);
    expect((fetchCalls[0][1] as RequestInit).method ?? 'GET').toBe('GET');
  });

  it('refreshes the event summary on demand', async () => {
    let total = 42;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') {
        return json(baseEventStats({ total_events: total, blocked: total / 2 }));
      }
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    renderOverview();
    const panel = (
      await screen.findByRole('heading', { name: '攻击事件概览' })
    ).closest('section') as HTMLElement;
    await waitFor(() => expect(kvRow(panel, '事件总数')).toHaveTextContent('42'));

    total = 84;
    fireEvent.click(within(panel).getByRole('button', { name: /刷新/ }));
    await waitFor(() => {
      expect(kvRow(panel, '事件总数')).toHaveTextContent('84');
    });
    expect(kvRow(panel, '已阻断')).toHaveTextContent('42');
    expect(
      fetchMock.mock.calls.filter(([input]) => String(input) === '/api/v1/events/stats'),
    ).toHaveLength(2);
  });

  it('shows unavailable event summary and recovers on retry without fabricated counts', async () => {
    let available = false;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') {
        if (!available) {
          return problemResponse(
            503,
            'Service Unavailable',
            'event query is unavailable: event database is not configured',
          );
        }
        return json(baseEventStats());
      }
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    const { container } = renderOverview();
    const panel = (
      await screen.findByRole('heading', { name: '攻击事件概览' })
    ).closest('section') as HTMLElement;

    expect(await within(panel).findByText('服务暂时不可用')).toBeInTheDocument();
    expect(within(panel).queryByText('事件总数')).not.toBeInTheDocument();
    expect(primaryText(container)).not.toContain('42');
    expect(primaryText(container)).not.toMatch(/HTTP 503|模拟数据|虚构/);
    expect(panel.querySelector('details.advanced-details')?.textContent)
      .toContain('event database is not configured');

    available = true;
    fireEvent.click(within(panel).getByRole('button', { name: /重试/ }));
    await waitFor(() => expect(kvRow(panel, '事件总数')).toHaveTextContent('42'));
  });

  it('surfaces network and 401 errors without claiming zero or fabricated event metrics', async () => {
    let mode: 'network' | '401' = 'network';
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/events/stats') {
        if (mode === 'network') throw new TypeError('network down');
        return problemResponse(401, 'Unauthorized', 'authentication required');
      }
      if (url === '/api/v1/rules') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    const first = renderOverview();
    const panel = (
      await screen.findByRole('heading', { name: '攻击事件概览' })
    ).closest('section') as HTMLElement;
    expect(await within(panel).findByText('无法连接服务')).toBeInTheDocument();
    expect(within(panel).queryByText('事件总数')).not.toBeInTheDocument();
    expect(within(panel).queryByText('42')).not.toBeInTheDocument();
    first.unmount();

    mode = '401';
    renderOverview();
    const secondPanel = (
      await screen.findByRole('heading', { name: '攻击事件概览' })
    ).closest('section') as HTMLElement;
    expect(await within(secondPanel).findByText('登录状态已失效')).toBeInTheDocument();
    expect(within(secondPanel).queryByText('事件总数')).not.toBeInTheDocument();
  });
});
