import { beforeEach, describe, expect, it } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { EventPage, WafEvent } from '../api/types';
import { formatDateTime } from '../lib/format';
import { jsonResponse as json, problemResponse } from '../test/http';
import {
  expectOnlySafeListButtons,
  fetchMock,
  installFetch,
  localDateTimeInput,
  newest,
  older,
  oldest,
  renderEvents,
  requestedUrls,
} from './EventsPage.testUtils';

beforeEach(() => {
  fetchMock.mockReset();
});

describe('attack log list page', () => {
  it('lists readable site/rule/request columns and opens detail with request and hit evidence', async () => {
    installFetch({
      detail: (id) => {
        if (id === 'evt_newest') return json(newest);
        throw new Error(`unexpected detail ${id}`);
      },
    });

    const { container } = renderEvents();
    const table = await screen.findByRole('region', { name: '事件列表表格' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);

    const first = rows[0];
    expect(first).toHaveTextContent('shop.example');
    expect(first).toHaveTextContent('POST');
    expect(first).toHaveTextContent('/api/login');
    expect(first).toHaveTextContent('阻断');
    expect(first).toHaveTextContent('状态码 403');
    expect(first).toHaveTextContent('联合查询注入');
    expect(first).toHaveTextContent('SQL 注入');
    expect(first).toHaveTextContent('203.0.113.9');
    expect(first).toHaveTextContent('SG');
    expect(first).toHaveTextContent('高');
    expect(
      within(first).getByTitle('POST shop.example /api/login?next=%2Fdashboard&user=admin'),
    ).toBeInTheDocument();
    expect(within(first).getByRole('link', { name: /查看详情/ })).toHaveAttribute(
      'href',
      '/events/evt_newest',
    );
    expect(within(first).queryByText('仅观察')).not.toBeInTheDocument();

    const second = rows[1];
    expect(second).toHaveTextContent('观察');
    expect(second).toHaveTextContent('仅观察');
    expect(second).toHaveTextContent('脚本标签注入');
    expect(second).toHaveTextContent('跨站脚本');
    expect(second).toHaveTextContent('GET');
    expect(second).toHaveTextContent('/search?q=%3Cscript%3E');
    expect(second).toHaveTextContent('198.51.100.7');
    expect(second).toHaveTextContent('US');
    expect(second).toHaveTextContent('中');

    expect(table).not.toHaveTextContent('evt_newest');
    expect(table).not.toHaveTextContent('site_1');
    expect(table).not.toHaveTextContent('req_newest');
    expect(table).not.toHaveTextContent('sha256:pack123');
    expect(table).not.toHaveTextContent('部署 ID');
    expect(table).not.toHaveTextContent('deployment_id');
    expect(table).not.toHaveTextContent('semantic.sqli.union_select');
    expect(table).not.toHaveTextContent('waf_common');
    expect(table).not.toHaveTextContent('query_pair');
    expect(table).not.toHaveTextContent('event_type');
    expect(table).not.toHaveTextContent('high');
    expect(table).not.toHaveTextContent('would_block');
    expect(container.textContent).not.toContain('/api/v1');
    expect(container.textContent).not.toContain('GET /api/v1/events');
    expect(container.textContent).not.toContain('只读事件查询');
    expect(container.textContent).not.toContain('控制台不展示未脱敏请求样本');
    expect(container.textContent).not.toContain('super-secret-token');
    expect(container.textContent).not.toContain('部署 ID');
    expect(container.textContent).not.toContain('deployment_id');
    expect(container.textContent).not.toContain('request_sample');
    expect(container.textContent).not.toContain('would_block=');
    expect(container.textContent).not.toContain('rule_id=');
    expect(container.textContent).not.toContain('decode_path');
    expect(container.textContent).not.toContain('JSON Pointer');
    expect(container.textContent).not.toContain('Request ID');
    expectOnlySafeListButtons();

    fireEvent.click(within(first).getByRole('link', { name: /查看详情/ }));
    expect(await screen.findByRole('heading', { name: '请求详情' })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: '规则命中' }).closest('section'))
        .toHaveTextContent('联合查询注入');
      expect(screen.getByRole('heading', { name: '事件摘要' }).closest('section'))
        .toHaveTextContent('shop.example');
    });

    const summary = screen.getByRole('heading', { name: '事件摘要' })
      .closest('section') as HTMLElement;
    expect(summary).toHaveTextContent('shop.example');
    expect(summary).toHaveTextContent('阻断');
    expect(summary).toHaveTextContent('状态码 403');
    expect(summary).toHaveTextContent('203.0.113.9');
    expect(summary).toHaveTextContent('SG');
    expect(summary).toHaveTextContent(
      'POST https://shop.example/api/login?next=%2Fdashboard&user=admin',
    );
    expect(summary).toHaveTextContent('联合查询注入');
    expect(summary).toHaveTextContent('SQL 注入');
    expect(summary).toHaveTextContent(formatDateTime(newest.ts));
    expect(summary.querySelector('time')).toHaveAttribute('dateTime', newest.ts);

    const requestPanel = screen.getByRole('heading', { name: '请求详情' })
      .closest('section') as HTMLElement;
    expect(requestPanel).toHaveTextContent(
      'POST /api/login?next=%2Fdashboard&user=admin HTTP/1.1',
    );
    expect(requestPanel).toHaveTextContent('https · HTTP/1.1');
    expect(requestPanel).toHaveTextContent('Mozilla/5.0 TestAgent');
    expect(requestPanel).toHaveTextContent('https://shop.example/login');
    expect(requestPanel).toHaveTextContent('application/x-www-form-urlencoded');
    expect(requestPanel).toHaveTextContent('user=admin&note=hello+world');
    expect(requestPanel).toHaveTextContent('请求内容已截断，仅展示摘要部分。');
    expect(requestPanel).toHaveTextContent('敏感请求头与凭据已自动隐藏或脱敏。');
    const queryRegion = screen.getByRole('region', { name: '查询参数表格' });
    expect(within(queryRegion).getByText('/dashboard')).toBeInTheDocument();
    expect(within(queryRegion).getByText('admin')).toBeInTheDocument();
    const headersRegion = screen.getByRole('region', { name: '请求头表格' });
    expect(within(headersRegion).getByText('Accept')).toBeInTheDocument();
    expect(within(headersRegion).getByText('application/json')).toBeInTheDocument();

    const hitsPanel = screen.getByRole('heading', { name: '规则命中' })
      .closest('section') as HTMLElement;
    expect(hitsPanel).toHaveTextContent('联合查询注入');
    expect(hitsPanel).toHaveTextContent('SQL 注入');
    expect(hitsPanel).toHaveTextContent('高');
    expect(hitsPanel).toHaveTextContent('查询参数');
    expect(hitsPanel).toHaveTextContent('URL 解码 → HTML 解码');
    expect(hitsPanel).toHaveTextContent("' UNION SELECT password FROM users --");
    expect(hitsPanel).toHaveTextContent('另有 1 条命中未显示');
    const firstHit = within(hitsPanel).getByRole('group', { name: '命中 1' });
    expect(firstHit).toHaveTextContent('主要命中');
    const secondHit = within(hitsPanel).getByRole('group', { name: '命中 2' });
    expect(secondHit).toHaveTextContent('请求体');
    expect(within(secondHit).getByText('—')).toBeInTheDocument();

    const techDetails = screen.getByText('技术详情').closest('details') as HTMLElement;
    expect(techDetails).not.toHaveAttribute('open');
    expect(within(techDetails).getByText('evt_newest')).toBeInTheDocument();
    expect(within(techDetails).getByText('req_newest')).toBeInTheDocument();
    expect(within(techDetails).getByText('site_1')).toBeInTheDocument();
    expect(within(techDetails).getByText('sha256:pack123')).toBeInTheDocument();
    expect(techDetails.textContent).not.toContain('部署 ID');
    expect(techDetails.textContent).not.toContain('deployment_id');
    expect(techDetails.textContent).not.toContain('request_sample');
    expect(within(techDetails).getByText('v7')).toBeInTheDocument();
    expect(within(techDetails).getByText('v1')).toBeInTheDocument();
    expect(within(techDetails).getByText('attack')).toBeInTheDocument();

    for (const panel of [summary, requestPanel, hitsPanel]) {
      expect(panel.textContent).not.toContain('evt_newest');
      expect(panel.textContent).not.toContain('req_newest');
      expect(panel.textContent).not.toContain('site_1');
      expect(panel.textContent).not.toContain('sha256:pack123');
      expect(panel.textContent).not.toContain('部署 ID');
      expect(panel.textContent).not.toContain('deployment_id');
      expect(panel.textContent).not.toContain('request_sample');
    }
    expect(document.body.textContent).not.toContain('super-secret-token');
    expect(document.body.textContent).not.toContain('No unredacted sample');
    expect(document.body.textContent).not.toContain('隐私与请求样本');
    expect(document.body.textContent).not.toContain('GET /api/v1/events');
    expect(document.body.textContent).not.toContain('部署 ID');
    expect(document.body.textContent).not.toContain('deployment_id');
    expect(document.body.textContent).not.toContain('request_sample');
    expect(document.body.textContent).not.toContain('JSON Pointer');
    expect(document.body.textContent).not.toContain('would_block=');
    expect(document.body.textContent).not.toContain('rule_id=');
    expect(document.body.textContent).not.toContain('decode_path');
    expect(screen.getByRole('link', { name: /返回攻击日志/ })).toHaveAttribute('href', '/events');
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
    }
  });

  it('applies basic and advanced filters through the site events endpoint and clears back globally', async () => {
    installFetch({
      events: (url) => {
        if (url.pathname === '/api/v1/sites/site_1/events') {
          return json({ events: [older], has_more: false } satisfies EventPage);
        }
        return json({ events: [newest], has_more: false } satisfies EventPage);
      },
    });

    const { container } = renderEvents();
    await screen.findByText('联合查询注入');

    const timeSelect = screen.getByLabelText('时间');
    expect(within(timeSelect).getAllByRole('option').map((option) => option.textContent))
      .toEqual([
        '全部时间',
        '最近 15 分钟',
        '最近 1 小时',
        '最近 24 小时',
        '最近 7 天',
        '最近 30 天',
        '自定义时间',
      ]);
    expect(screen.queryByLabelText('开始时间')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('结束时间')).not.toBeInTheDocument();
    expect(container.textContent).not.toContain('RFC3339');
    expect(container.textContent).not.toContain('site_id');
    expect(container.textContent).not.toContain('(from)');
    expect(container.textContent).not.toContain('(action)');

    const actionSelect = screen.getByLabelText('动作');
    const actionLabels = within(actionSelect).getAllByRole('option')
      .map((option) => option.textContent ?? '');
    expect(actionLabels).toContain('全部');
    expect(actionLabels).toContain('阻断');
    expect(actionLabels).toContain('观察');
    expect(actionLabels).toContain('允许');
    expect(actionLabels.some((label) => label.includes('·'))).toBe(false);

    fireEvent.change(screen.getByLabelText('站点'), { target: { value: 'site_1' } });
    fireEvent.change(screen.getByLabelText('时间'), { target: { value: 'custom' } });
    expect(screen.getByLabelText('开始时间')).toHaveAttribute('type', 'datetime-local');
    expect(screen.getByLabelText('结束时间')).toHaveAttribute('type', 'datetime-local');
    fireEvent.change(screen.getByLabelText('开始时间'), {
      target: { value: localDateTimeInput('2026-12-14T10:00:00Z') },
    });
    fireEvent.change(screen.getByLabelText('结束时间'), {
      target: { value: localDateTimeInput('2026-12-14T11:00:00Z') },
    });
    fireEvent.change(screen.getByLabelText('动作'), { target: { value: 'block' } });
    fireEvent.change(screen.getByLabelText('客户端 IP'), {
      target: { value: '203.0.113.9' },
    });
    fireEvent.change(screen.getByLabelText('每页'), { target: { value: '20' } });

    const more = container.querySelector('details.filter-more') as HTMLElement;
    expect(more).not.toHaveAttribute('open');
    fireEvent.click(within(more).getByText('更多筛选'));
    expect(within(screen.getByLabelText('事件类型')).getAllByRole('option')
      .map((option) => option.textContent)).toEqual([
      '全部类型',
      '攻击事件',
      '例外命中',
    ]);
    expect(within(screen.getByLabelText('阶段')).getByRole('option', {
      name: '通用规则检测',
    })).toBeInTheDocument();
    expect(within(screen.getByLabelText('家族')).getByRole('option', {
      name: 'SQL 注入',
    })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('规则 ID'), {
      target: { value: 'semantic.sqli.union_select' },
    });
    fireEvent.change(screen.getByLabelText('事件类型'), { target: { value: 'attack' } });
    fireEvent.change(screen.getByLabelText('阶段'), { target: { value: 'waf_common' } });
    fireEvent.change(screen.getByLabelText('家族'), { target: { value: 'sqli' } });
    fireEvent.change(screen.getByLabelText('请求 ID'), { target: { value: 'req_older' } });
    fireEvent.change(screen.getByLabelText('事件 ID'), { target: { value: 'evt_older' } });
    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));

    expect(await screen.findByText('脚本标签注入')).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByText('联合查询注入')).not.toBeInTheDocument();
    });
    const siteCall = requestedUrls().find(
      (url) => url.pathname === '/api/v1/sites/site_1/events',
    );
    expect(siteCall).toBeDefined();
    expect(siteCall?.searchParams.has('site_id')).toBe(false);
    expect(siteCall?.searchParams.get('from')).toBe('2026-12-14T10:00:00Z');
    expect(siteCall?.searchParams.get('to')).toBe('2026-12-14T11:00:00Z');
    expect(siteCall?.searchParams.get('action')).toBe('block');
    expect(siteCall?.searchParams.get('rule_id')).toBe('semantic.sqli.union_select');
    expect(siteCall?.searchParams.get('event_type')).toBe('attack');
    expect(siteCall?.searchParams.get('event_id')).toBe('evt_older');
    expect(siteCall?.searchParams.get('stage')).toBe('waf_common');
    expect(siteCall?.searchParams.get('family')).toBe('sqli');
    expect(siteCall?.searchParams.get('client_ip')).toBe('203.0.113.9');
    expect(siteCall?.searchParams.get('request_id')).toBe('req_older');
    expect(siteCall?.searchParams.get('limit')).toBe('20');

    fireEvent.click(screen.getAllByRole('button', { name: '清空筛选' })[0]);
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();
    await waitFor(() => {
      const latestGlobal = requestedUrls()
        .filter((url) => url.pathname === '/api/v1/events')
        .at(-1);
      expect(latestGlobal?.search).toBe('');
    });
    expect(screen.queryByText('脚本标签注入')).not.toBeInTheDocument();
  });

  it('applies a quick time preset and keeps it selected after filtering', async () => {
    installFetch();

    renderEvents();
    await screen.findByText('联合查询注入');

    fireEvent.change(screen.getByLabelText('时间'), { target: { value: '1h' } });
    expect(screen.queryByLabelText('开始时间')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('结束时间')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));

    await waitFor(() => {
      const latest = requestedUrls()
        .filter((url) => url.pathname === '/api/v1/events')
        .at(-1);
      const from = Date.parse(latest?.searchParams.get('from') ?? '');
      const to = Date.parse(latest?.searchParams.get('to') ?? '');
      expect(Number.isNaN(from)).toBe(false);
      expect(Number.isNaN(to)).toBe(false);
      expect(to - from).toBe(60 * 60 * 1000);
    });
    expect(screen.getByLabelText('时间')).toHaveValue('1h');
  });

  it('paginates with previous, next, and latest controls without cursor jargon', async () => {
    installFetch({
      events: (url) => {
        if (url.searchParams.get('cursor') === 'cursor_page_2') {
          return json({ events: [oldest], has_more: false } satisfies EventPage);
        }
        return json({
          events: [newest, older],
          next_cursor: 'cursor_page_2',
          has_more: true,
        } satisfies EventPage);
      },
    });

    const { container } = renderEvents();
    const initialRegion = await screen.findByRole('region', { name: '事件列表表格' });
    const initialRows = within(initialRegion).getAllByRole('row').slice(1);
    expect(initialRows[0]).toHaveTextContent('联合查询注入');
    expect(initialRows[1]).toHaveTextContent('脚本标签注入');
    expect(screen.getByRole('button', { name: '上一页' })).toBeDisabled();
    expect(screen.getByRole('button', { name: '下一页' })).toBeEnabled();
    expect(screen.getByRole('button', { name: '返回最新' })).toBeDisabled();
    expect(container.textContent).not.toContain('游标分页');
    expect(container.textContent).not.toContain('next_cursor');
    expect(container.textContent).not.toContain('cursor');

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    const nextRegion = await screen.findByRole('region', { name: '事件列表表格' });
    await waitFor(() => {
      expect(within(nextRegion).getByText('api.example')).toBeInTheDocument();
    });
    expect(within(nextRegion).queryByText('联合查询注入')).not.toBeInTheDocument();
    const cursorCall = requestedUrls().find(
      (url) =>
        url.pathname === '/api/v1/events'
        && url.searchParams.get('cursor') === 'cursor_page_2',
    );
    expect(cursorCall).toBeDefined();
    expect(cursorCall?.searchParams.get('site_id')).toBeNull();
    expect(screen.getByRole('button', { name: '下一页' })).toBeDisabled();
    expect(screen.getByRole('button', { name: '上一页' })).toBeEnabled();
    expect(screen.getByRole('button', { name: '返回最新' })).toBeEnabled();

    fireEvent.click(screen.getByRole('button', { name: '返回最新' }));
    const latestRegion = await screen.findByRole('region', { name: '事件列表表格' });
    expect(await within(latestRegion).findByText('联合查询注入')).toBeInTheDocument();
    const latestCall = requestedUrls()
      .filter((url) => url.pathname === '/api/v1/events')
      .at(-1);
    expect(latestCall?.search).toBe('');

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    const nextRegionAgain = await screen.findByRole('region', { name: '事件列表表格' });
    await waitFor(() => {
      expect(within(nextRegionAgain).getByText('api.example')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: '上一页' }));
    const previousRegion = await screen.findByRole('region', { name: '事件列表表格' });
    expect(await within(previousRegion).findByText('联合查询注入')).toBeInTheDocument();
    expect(within(previousRegion).queryByText('api.example')).not.toBeInTheDocument();
  });

  it('shows clean empty states for no records and for filters with no matches', async () => {
    installFetch({
      events: json({ events: [], has_more: false } satisfies EventPage),
    });

    const first = renderEvents();
    expect(await screen.findByText('还没有攻击记录')).toBeInTheDocument();
    expect(
      screen.getByText('当有请求命中规则或触发防护策略时，记录会显示在这里。'),
    ).toBeInTheDocument();
    expect(first.container.textContent).not.toMatch(/NGINX|waf_event_socket|wafd logd|mock|API/);
    expect(screen.queryByRole('region', { name: '事件列表表格' })).not.toBeInTheDocument();
    first.unmount();

    fetchMock.mockClear();
    renderEvents('/events?action=block');
    expect(await screen.findByText('没有符合条件的记录')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: '清空筛选' }).length).toBeGreaterThan(0);
  });

  it('shows plain Chinese list errors and retries successfully without leaking server details', async () => {
    let unavailable = true;
    installFetch({
      events: () => {
        if (unavailable) {
          return problemResponse(
            503,
            'Service Unavailable',
            'event database is not configured',
            'https://problems.example/events',
          );
        }
        return json({ events: [newest], has_more: false } satisfies EventPage);
      },
    });

    const { container } = renderEvents();
    expect(await screen.findByText('事件库暂时不可用')).toBeInTheDocument();
    expect(screen.getByText('请稍后重试。')).toBeInTheDocument();
    expect(container.textContent).not.toContain('HTTP 503');
    expect(container.textContent).not.toContain('event database is not configured');
    expect(container.textContent).not.toContain('problems.example');
    expect(screen.queryByRole('region', { name: '事件列表表格' })).not.toBeInTheDocument();

    unavailable = false;
    fireEvent.click(screen.getByRole('button', { name: /重试/ }));
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();
  });

  it('reports invalid persisted filters in plain Chinese while preserving query values', async () => {
    installFetch({
      events: () =>
        problemResponse(
          400,
          'Bad Request',
          'from must be an RFC3339 timestamp',
          'https://problems.example/events/validation',
        ),
    });

    const { container } = renderEvents('/events?from=yesterday&limit=0');

    expect(await screen.findByText('筛选条件无效')).toBeInTheDocument();
    expect(
      screen.getByText('请检查开始时间、结束时间等筛选条件后重试。'),
    ).toBeInTheDocument();
    expect(container.textContent).not.toContain('HTTP 400');
    expect(container.textContent).not.toContain('RFC3339');
    expect(container.textContent).not.toContain('problems.example');
    expect(screen.queryByRole('region', { name: '事件列表表格' })).not.toBeInTheDocument();
    const call = requestedUrls().find((url) => url.pathname === '/api/v1/events');
    expect(call?.searchParams.get('from')).toBe('yesterday');
    expect(call?.searchParams.get('limit')).toBe('0');
  });

  it('surfaces network failures without raw errors or a mock fallback', async () => {
    installFetch({
      events: () => {
        throw new TypeError('network down');
      },
    });

    const { container } = renderEvents();

    expect(await screen.findByText('无法连接控制面')).toBeInTheDocument();
    expect(screen.getByText('请检查控制面状态后重试。')).toBeInTheDocument();
    expect(container.textContent).not.toContain('network down');
    expect(container.textContent).not.toContain('mock');
    expect(screen.queryByRole('region', { name: '事件列表表格' })).not.toBeInTheDocument();
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
    }
  });

  it('falls back gracefully when the rule catalog is unavailable', async () => {
    const enriched: WafEvent = {
      ...newest,
      event_id: 'evt_enriched',
      site_name: '运营站点',
      rule_name: '服务端规则名',
    };
    const fallbackRule: WafEvent = {
      ...older,
      event_id: 'evt_fallback_rule',
      rule_name: undefined,
      site_name: undefined,
      request: undefined,
      method: 'GET',
      host: undefined,
      path: '/legacy',
    };
    const unknownSite: WafEvent = {
      ...oldest,
      event_id: 'evt_unknown_site',
      site_id: 'site_missing',
      site_name: undefined,
    };
    installFetch({
      rules: () => problemResponse(
        503,
        'Service Unavailable',
        'rules unavailable',
        'https://problems.example/rules',
      ),
      events: json({
        events: [enriched, fallbackRule, unknownSite],
        has_more: false,
      } satisfies EventPage),
    });

    const { container } = renderEvents();
    const table = await screen.findByRole('region', { name: '事件列表表格' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('运营站点');
    expect(rows[0]).toHaveTextContent('服务端规则名');
    expect(rows[1]).toHaveTextContent('shop.example');
    expect(rows[1]).toHaveTextContent('vendor.xss.script');
    expect(rows[1]).toHaveTextContent('跨站脚本');
    expect(rows[2]).toHaveTextContent('未知站点');
    expect(container.textContent).not.toContain('rules unavailable');
    expect(container.textContent).not.toContain('HTTP 503');
  });

  it('falls back gracefully when the site list is unavailable', async () => {
    const enriched: WafEvent = {
      ...newest,
      event_id: 'evt_enriched_site',
      site_name: '运营站点',
    };
    const noSiteName: WafEvent = {
      ...older,
      event_id: 'evt_no_site_name',
      site_name: undefined,
    };
    installFetch({
      sites: () => problemResponse(
        503,
        'Service Unavailable',
        'sites unavailable',
        'https://problems.example/sites',
      ),
      events: json({
        events: [enriched, noSiteName],
        has_more: false,
      } satisfies EventPage),
    });

    const { container } = renderEvents();
    const table = await screen.findByRole('region', { name: '事件列表表格' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('运营站点');
    expect(rows[1]).toHaveTextContent('未知站点');
    expect(screen.getByText(/站点列表暂时无法加载/)).toBeInTheDocument();
    expect(container.textContent).not.toContain('sites unavailable');
    expect(container.textContent).not.toContain('HTTP 503');
  });

  it('truncates long request summaries with the full value available in the title', async () => {
    const longPath = `/api/${'segment/'.repeat(12)}end`;
    const longEvent: WafEvent = {
      ...newest,
      event_id: 'evt_long',
      request: {
        ...newest.request,
        path: longPath,
        query: 'token=abcdef',
      },
      path: longPath,
    };
    installFetch({
      events: json({ events: [longEvent], has_more: false } satisfies EventPage),
    });

    renderEvents();
    const table = await screen.findByRole('region', { name: '事件列表表格' });
    const fullSummary = `POST shop.example ${longPath}?token=abcdef`;
    const summaryElement = within(table).getByTitle(fullSummary);
    expect(summaryElement.textContent).toContain('…');
    expect(summaryElement.textContent!.length).toBeLessThan(fullSummary.length);
  });

  it('shows a plain 404 problem on the event detail route', async () => {
    installFetch({
      detail: () => problemResponse(
        404,
        'Not Found',
        'event not found',
        'https://problems.example/events/missing',
      ),
    });

    const { container } = renderEvents('/events/evt_missing');

    expect(await screen.findByText('事件不存在')).toBeInTheDocument();
    expect(
      screen.getByText('该事件可能已被清理，请返回攻击日志查看最新记录。'),
    ).toBeInTheDocument();
    expect(container.textContent).not.toContain('HTTP 404');
    expect(container.textContent).not.toContain('event not found');
    expect(container.textContent).not.toContain('problems.example');
    expect(screen.queryByRole('heading', { name: '事件摘要' })).not.toBeInTheDocument();
    expect(requestedUrls().map((url) => url.pathname)).toEqual([
      '/api/v1/events/evt_missing',
    ]);
  });
});
