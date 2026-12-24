import { beforeEach, describe, expect, it } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { WafEvent } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  event,
  expectNoPublishOrDestructiveButtons,
  fetchMock,
  installFetch,
  problemResponse,
  renderDetail,
  requestedUrls,
} from './EventDetailPage.testUtils';

import { formatDateTime } from '../lib/format';

beforeEach(() => {
  fetchMock.mockReset();
});

describe('event detail evidence view', () => {
  it('renders the readable summary, request details, every hit with matched content, and collapsed technical details', async () => {
    installFetch({ event });

    renderDetail();
    expect(await screen.findByRole('heading', { name: '请求详情' })).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: '规则命中' }).closest('section'))
        .toHaveTextContent('联合查询注入');
    });

    const pageHead = screen.getByRole('heading', { name: '事件详情' }).closest('.page-head');
    expect(pageHead).toHaveTextContent(formatDateTime(event.ts));
    expect(pageHead).toHaveTextContent('阻断');
    expect(pageHead).toHaveTextContent('shop.example');
    expect(pageHead).toHaveTextContent('联合查询注入');

    const summary = screen.getByRole('heading', { name: '事件摘要' })
      .closest('section') as HTMLElement;
    expect(summary).toHaveTextContent(formatDateTime(event.ts));
    expect(summary.querySelector('time')).toHaveAttribute('dateTime', event.ts);
    expect(summary).toHaveTextContent('阻断');
    expect(summary).toHaveTextContent('状态码 403');
    expect(summary).toHaveTextContent('shop.example');
    expect(summary).toHaveTextContent('203.0.113.9');
    expect(summary).toHaveTextContent('SG');
    expect(summary).toHaveTextContent(
      'POST https://shop.example/api/login?next=%2Fdashboard&user=admin&note=hello+world&bad=%E0%A4%A',
    );
    expect(summary).toHaveTextContent('联合查询注入');
    expect(summary).toHaveTextContent('SQL 注入');
    expect(within(summary).queryByText('仅观察')).not.toBeInTheDocument();

    const requestPanel = screen.getByRole('heading', { name: '请求详情' })
      .closest('section') as HTMLElement;
    expect(requestPanel).toHaveTextContent(
      'POST /api/login?next=%2Fdashboard&user=admin&note=hello+world&bad=%E0%A4%A HTTP/1.1',
    );
    expect(requestPanel).toHaveTextContent('https · HTTP/1.1');
    expect(requestPanel).toHaveTextContent('Mozilla/5.0 TestAgent');
    expect(requestPanel).toHaveTextContent('https://shop.example/login');
    expect(requestPanel).toHaveTextContent('application/x-www-form-urlencoded');
    expect(requestPanel).toHaveTextContent('4 KiB（4096 字节）');
    expect(requestPanel).toHaveTextContent('观测大小：2 KiB（2048 字节）');
    expect(requestPanel).toHaveTextContent('请求内容已截断，仅展示摘要部分。');
    expect(requestPanel).toHaveTextContent(
      'user=admin&password=[REDACTED]&note=hello+world',
    );
    expect(requestPanel).toHaveTextContent('敏感请求头与凭据已自动隐藏或脱敏。');

    const queryRegion = screen.getByRole('region', { name: '查询参数表格' });
    const queryRows = within(queryRegion).getAllByRole('row').slice(1);
    expect(queryRows).toHaveLength(4);
    expect(queryRows[0]).toHaveTextContent('next');
    expect(queryRows[0]).toHaveTextContent('/dashboard');
    expect(queryRows[1]).toHaveTextContent('user');
    expect(queryRows[1]).toHaveTextContent('admin');
    expect(queryRows[2]).toHaveTextContent('note');
    expect(queryRows[2]).toHaveTextContent('hello world');
    expect(queryRows[3]).toHaveTextContent('bad');
    expect(queryRows[3]).toHaveTextContent('%E0%A4%A');

    const headersRegion = screen.getByRole('region', { name: '请求头表格' });
    expect(within(headersRegion).getByText('User-Agent')).toBeInTheDocument();
    expect(within(headersRegion).getByText('Mozilla/5.0 TestAgent')).toBeInTheDocument();
    expect(within(headersRegion).getByText('Accept')).toBeInTheDocument();
    expect(within(headersRegion).getByText('application/json')).toBeInTheDocument();

    const bodyBlock = screen.getByLabelText('请求体摘要');
    expect(bodyBlock).toHaveTextContent('user=admin&password=[REDACTED]&note=hello+world');

    const hitsPanel = screen.getByRole('heading', { name: '规则命中' })
      .closest('section') as HTMLElement;
    expect(hitsPanel).toHaveTextContent('另有 2 条命中未显示');
    const firstHit = within(hitsPanel).getByRole('group', { name: '命中 1' });
    expect(firstHit).toHaveTextContent('主要命中');
    expect(firstHit).toHaveTextContent('联合查询注入');
    expect(firstHit).toHaveTextContent('SQL 注入');
    expect(firstHit).toHaveTextContent('高');
    expect(firstHit).toHaveTextContent('查询参数');
    expect(firstHit).toHaveTextContent('URL 解码 → HTML 解码');
    expect(within(firstHit).getByText('偏移').parentElement).toHaveTextContent('12');
    expect(within(firstHit).getByLabelText('命中内容')).toHaveTextContent(
      "' UNION SELECT password FROM users --",
    );

    const secondHit = within(hitsPanel).getByRole('group', { name: '命中 2' });
    expect(secondHit).toHaveTextContent('脚本标签注入');
    expect(secondHit).toHaveTextContent('跨站脚本');
    expect(secondHit).toHaveTextContent('低');
    expect(secondHit).toHaveTextContent('请求体');
    expect(secondHit).toHaveTextContent('HTML 解码 → JSON 解码');
    expect(within(secondHit).getByText('偏移').parentElement).toHaveTextContent('0');
    expect(within(secondHit).queryByLabelText('命中内容')).not.toBeInTheDocument();
    expect(within(secondHit).getByText('—')).toBeInTheDocument();

    expect(hitsPanel).not.toHaveTextContent('semantic.sqli.union_select');
    expect(hitsPanel).not.toHaveTextContent('vendor.xss.script');
    expect(hitsPanel).not.toHaveTextContent('query_pair');
    expect(hitsPanel).not.toHaveTextContent('sqli');
    expect(hitsPanel).not.toHaveTextContent('high');
    expect(hitsPanel).not.toHaveTextContent('medium');
    expect(hitsPanel).not.toHaveTextContent('low');

    const techDetails = screen.getByText('技术详情').closest('details') as HTMLElement;
    expect(techDetails).not.toHaveAttribute('open');
    expect(within(techDetails).getByText('evt_newest')).toBeInTheDocument();
    expect(within(techDetails).getByText('req_newest')).toBeInTheDocument();
    expect(within(techDetails).getByText('site_1')).toBeInTheDocument();
    expect(within(techDetails).getByText('exc_newest')).toBeInTheDocument();
    expect(within(techDetails).getByText('sha256:pack123')).toBeInTheDocument();
    expect(within(techDetails).getByText('v7')).toBeInTheDocument();
    expect(within(techDetails).getByText('v1')).toBeInTheDocument();
    expect(within(techDetails).getByText('attack')).toBeInTheDocument();
    expect(within(techDetails).getByText('通用规则检测')).toBeInTheDocument();
    expect(techDetails.textContent).not.toContain('部署 ID');
    expect(techDetails.textContent).not.toContain('deployment_id');
    expect(techDetails.textContent).not.toContain('request_sample');
    expect(within(techDetails).getByRole('link', { name: '查看站点配置' })).toHaveAttribute(
      'href',
      '/sites/site_1',
    );
    expect(within(techDetails).queryByRole('link', { name: /部署/ })).not.toBeInTheDocument();

    for (const panel of [summary, requestPanel, hitsPanel]) {
      expect(panel.textContent).not.toContain('evt_newest');
      expect(panel.textContent).not.toContain('req_newest');
      expect(panel.textContent).not.toContain('site_1');
      expect(panel.textContent).not.toContain('exc_newest');
      expect(panel.textContent).not.toContain('sha256:pack123');
      expect(panel.textContent).not.toContain('部署 ID');
      expect(panel.textContent).not.toContain('deployment_id');
      expect(panel.textContent).not.toContain('request_sample');
      expect(panel.textContent).not.toContain('super-secret-token');
    }
    expect(document.body.textContent).not.toContain('super-secret-token');
    expect(document.body.textContent).not.toContain('No unredacted sample');
    expect(document.body.textContent).not.toContain('隐私与请求样本');
    expect(document.body.textContent).not.toContain('/api/v1');
    expect(document.body.textContent).not.toContain('GET /api/v1/events');
    expect(document.body.textContent).not.toContain('部署 ID');
    expect(document.body.textContent).not.toContain('deployment_id');
    expect(document.body.textContent).not.toContain('request_sample');
    expect(document.body.textContent).not.toContain('would_block=');
    expect(document.body.textContent).not.toContain('rule_id=');
    expect(document.body.textContent).not.toContain('decode_path');
    expect(document.body.textContent).not.toContain('JSON Pointer');
    expect(screen.getByRole('link', { name: /返回攻击日志/ })).toHaveAttribute('href', '/events');
    expectNoPublishOrDestructiveButtons();
    expect(screen.getByRole('button', { name: /添加例外并生效/ })).toBeEnabled();
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
    }
  });

  it('falls back to top-level request fields and the primary rule when request and hits are absent', async () => {
    const fallbackEvent: WafEvent = {
      ...event,
      event_id: 'evt_fallback',
      request: undefined,
      hits: undefined,
      hits_truncated: undefined,
      site_name: '服务端站点名',
      rule_name: '服务端规则名',
      method: 'GET',
      host: 'fallback.example',
      path: '/search?q=hello%20world&x=1',
      trusted_client_ip: '198.51.100.2',
      country: 'US',
      rule_id: 'semantic.sqli.union_select',
      family: 'sqli',
      field: 'query',
      field_offset: 0,
      confidence: 'medium',
      decode_path: ['url'],
      action: 'allow',
      would_block: true,
      status: 200,
    };
    installFetch({ event: fallbackEvent });

    renderDetail('evt_fallback');
    expect(await screen.findByRole('heading', { name: '请求详情' })).toBeInTheDocument();

    const pageHead = screen.getByRole('heading', { name: '事件详情' }).closest('.page-head');
    expect(pageHead).toHaveTextContent('服务端站点名');
    expect(pageHead).toHaveTextContent('服务端规则名');
    expect(pageHead).toHaveTextContent('观察');

    const summary = screen.getByRole('heading', { name: '事件摘要' })
      .closest('section') as HTMLElement;
    expect(summary).toHaveTextContent('服务端站点名');
    expect(summary).toHaveTextContent('观察');
    expect(summary).toHaveTextContent('仅观察');
    expect(summary).toHaveTextContent('状态码 200');
    expect(summary).toHaveTextContent('198.51.100.2');
    expect(summary).toHaveTextContent('US');
    expect(summary).toHaveTextContent('GET fallback.example /search?q=hello%20world&x=1');
    expect(summary).toHaveTextContent('服务端规则名');
    expect(summary).toHaveTextContent('SQL 注入');

    const requestPanel = screen.getByRole('heading', { name: '请求详情' })
      .closest('section') as HTMLElement;
    expect(requestPanel).toHaveTextContent('GET /search?q=hello%20world&x=1');
    expect(requestPanel).toHaveTextContent('fallback.example');
    expect(requestPanel).toHaveTextContent('q=hello%20world&x=1');
    expect(requestPanel).toHaveTextContent('198.51.100.2');
    expect(requestPanel).toHaveTextContent('US');
    expect(requestPanel).toHaveTextContent('未捕获请求体内容');
    expect(screen.queryByRole('region', { name: '请求头表格' })).not.toBeInTheDocument();
    expect(within(requestPanel).queryByText('User-Agent')).not.toBeInTheDocument();
    const queryRegion = screen.getByRole('region', { name: '查询参数表格' });
    expect(within(queryRegion).getByText('hello world')).toBeInTheDocument();

    const hitsPanel = screen.getByRole('heading', { name: '规则命中' })
      .closest('section') as HTMLElement;
    const hit = within(hitsPanel).getByRole('group', { name: '命中 1' });
    expect(hit).toHaveTextContent('主要命中');
    expect(hit).toHaveTextContent('服务端规则名');
    expect(hit).toHaveTextContent('SQL 注入');
    expect(hit).toHaveTextContent('中');
    expect(hit).toHaveTextContent('查询串');
    expect(hit).toHaveTextContent('URL 解码');
    expect(within(hit).getByText('偏移').parentElement).toHaveTextContent('0');
    expect(within(hit).getByText('命中内容')).toBeInTheDocument();
    expect(within(hit).getByText('—')).toBeInTheDocument();
    expect(hitsPanel).not.toHaveTextContent('联合查询注入');
    expect(hitsPanel).not.toHaveTextContent('另有');
  });

  it('merges event.request with top-level request fields and shows truncation without a body excerpt', async () => {
    const mergeEvent: WafEvent = {
      ...event,
      event_id: 'evt_merge',
      method: 'PUT',
      host: 'merge.example',
      path: '/merge',
      trusted_client_ip: '198.51.100.8',
      country: 'FR',
      hits: [],
      hits_truncated: undefined,
      request: {
        query: 'k=v',
        client_ip: '203.0.113.50',
        body_excerpt: '',
        body_bytes: 0,
        truncated: true,
      },
    };
    installFetch({ event: mergeEvent });

    renderDetail('evt_merge');
    expect(await screen.findByRole('heading', { name: '请求详情' })).toBeInTheDocument();
    const requestPanel = screen.getByRole('heading', { name: '请求详情' })
      .closest('section') as HTMLElement;
    expect(requestPanel).toHaveTextContent('PUT /merge?k=v');
    expect(requestPanel).toHaveTextContent('merge.example');
    expect(requestPanel).toHaveTextContent('203.0.113.50');
    expect(requestPanel).toHaveTextContent('FR');
    expect(requestPanel).toHaveTextContent('k=v');
    expect(requestPanel).toHaveTextContent('观测大小：0 字节');
    expect(requestPanel).toHaveTextContent('请求内容已截断，仅展示摘要部分。');
    expect(requestPanel).toHaveTextContent('未捕获请求体内容');
    expect(screen.queryByRole('region', { name: '请求头表格' })).not.toBeInTheDocument();
  });
});

describe('event detail loading and errors', () => {
  it('shows a plain 404 state without loading sites or rules', async () => {
    installFetch({
      event: () => problemResponse(
        404,
        'Not Found',
        'event not found',
        'https://problems.example/events/evt_missing',
      ),
    });

    const { container } = renderDetail('evt_missing');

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

  it('shows a plain connection error and retries successfully', async () => {
    let available = false;
    installFetch({
      event: () => {
        if (!available) throw new TypeError('network down');
        return json(event);
      },
    });

    renderDetail();
    expect(await screen.findByText('无法连接控制面')).toBeInTheDocument();
    expect(screen.getByText('请检查控制面状态后重试。')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('network down');
    expect(screen.queryByRole('heading', { name: '请求详情' })).not.toBeInTheDocument();

    available = true;
    fireEvent.click(screen.getByRole('button', { name: /重试/ }));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: '请求详情' })).toBeInTheDocument();
    });
  });
});
