import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import type { WafEvent } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  allowlistResponse,
  event,
  fetchMock,
  installFetch,
  problemResponse,
  renderDetail,
  requestedUrls,
} from './EventDetailPage.testUtils';

let confirmSpy: MockInstance;

beforeEach(() => {
  fetchMock.mockReset();
  confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  confirmSpy.mockRestore();
});

describe('event detail add whitelist', () => {
  it('previews the rule, confirms in plain copy, posts with CSRF, and links to the site', async () => {
    installFetch({
      event,
      allowlist: () => json(allowlistResponse(), 200, { etag: '"8"' }),
    });

    renderDetail();
    const panel = (await screen.findByRole('heading', { name: '添加白名单' }))
      .closest('section') as HTMLElement;
    const button = within(panel).getByRole('button', { name: /添加白名单并生效/ });
    expect(button).toBeEnabled();
    expect(panel).toHaveTextContent('203.0.113.9');
    expect(panel).toHaveTextContent('/api/login');
    expect(panel).toHaveTextContent('POST');
    expect(panel).toHaveTextContent('地区限制、CC 限速、HTTP 限制、通用漏洞防护、漏洞防护规则、自动封禁');
    expect(panel).toHaveTextContent('默认 24 小时');
    expect(panel).toHaveTextContent('白名单不豁免手动封禁与协议硬限制');
    expect(panel).not.toHaveTextContent('alw_evt_');
    expect(panel).not.toHaveTextContent('exc_evt_');
    expect(panel).not.toHaveTextContent('bypass_mask');

    fireEvent.click(button);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(confirmSpy.mock.calls[0][0]).toContain('从该事件添加白名单规则并立即生效？');

    expect(
      await screen.findByText(/已添加白名单并生效（当前版本 8）/),
    ).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: '查看站点配置' })).toHaveAttribute(
      'href',
      '/sites/site_1',
    );

    const postCall = fetchMock.mock.calls.find(
      ([, init]) => (init as RequestInit | undefined)?.method === 'POST',
    );
    expect(postCall).toBeDefined();
    expect(String(postCall![0])).toBe(
      '/api/v1/sites/site_1/events/evt_newest/allowlist',
    );
    const postInit = postCall![1] as RequestInit;
    expect(new Headers(postInit.headers).get('content-type')).toBe('application/json');
    expect(new Headers(postInit.headers).get('x-csrf-token')).toBe('csrf_exception_draft');
    expect(postInit.body).toBe('{}');
    for (const [input, init] of fetchMock.mock.calls) {
      if (String(input).includes('/allowlist')) {
        expect((init as RequestInit).method).toBe('POST');
      } else {
        expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
      }
    }
  });

  it('falls back to any path and any method for non-selector event context', async () => {
    const fallbackEvent: WafEvent = {
      ...event,
      event_id: 'evt_allowlist_fallback',
      path: '/search?q=1',
      method: 'get',
      request: {
        ...event.request,
        path: '/search?q=1',
        method: 'get',
      },
    };
    installFetch({
      event: fallbackEvent,
      allowlist: () => json(allowlistResponse('alw_evt_evt_allowlist_fallback'), 200),
    });

    renderDetail('evt_allowlist_fallback');
    const panel = (await screen.findByRole('heading', { name: '添加白名单' }))
      .closest('section') as HTMLElement;
    expect(panel).toHaveTextContent('任意路径');
    expect(panel).toHaveTextContent('任意方法');
    fireEvent.click(within(panel).getByRole('button', { name: /添加白名单并生效/ }));
    expect(
      await screen.findByText(/已添加白名单并生效（当前版本 8）/),
    ).toBeInTheDocument();
  });

  it('disables the action without a trusted client IP', async () => {
    const noIPEvent: WafEvent = {
      ...event,
      event_id: 'evt_no_ip',
      trusted_client_ip: '',
      request: undefined,
    };
    installFetch({ event: noIPEvent });

    renderDetail('evt_no_ip');
    const panel = (await screen.findByRole('heading', { name: '添加白名单' }))
      .closest('section') as HTMLElement;
    const button = within(panel).getByRole('button', { name: /添加白名单并生效/ });
    expect(button).toBeDisabled();
    expect(panel).toHaveTextContent('该事件没有可信客户端 IP，无法添加白名单。');
    fireEvent.click(button);
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => (init as RequestInit | undefined)?.method === 'POST',
      ),
    ).toBe(false);
  });

  it('keeps exception-hit events with a client IP actionable', async () => {
    const hitEvent: WafEvent = {
      ...event,
      event_id: 'evt_exception_hit_allowlist',
      event_type: 'waf_exception_hit',
    };
    installFetch({
      event: hitEvent,
      allowlist: () => json(allowlistResponse('alw_evt_evt_exception_hit_allowlist'), 200),
    });

    renderDetail('evt_exception_hit_allowlist');
    const panel = (await screen.findByRole('heading', { name: '添加白名单' }))
      .closest('section') as HTMLElement;
    const button = within(panel).getByRole('button', { name: /添加白名单并生效/ });
    expect(button).toBeEnabled();
    fireEvent.click(button);
    expect(
      await screen.findByText(/已添加白名单并生效（当前版本 8）/),
    ).toBeInTheDocument();
    expect(requestedUrls().some((url) => url.pathname.endsWith('/allowlist'))).toBe(true);
  });

  it('does not POST when the confirmation is cancelled', async () => {
    confirmSpy.mockReturnValue(false);
    installFetch({ event });

    renderDetail();
    fireEvent.click(await screen.findByRole('button', { name: /添加白名单并生效/ }));

    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/已添加白名单并生效/)).not.toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => (init as RequestInit | undefined)?.method === 'POST',
      ),
    ).toBe(false);
  });

  const errorCases: Array<{
    name: string;
    response: () => Response;
    heading: string;
    hint: RegExp;
  }> = [
    {
      name: 'duplicate 409',
      response: () => problemResponse(409, 'Conflict', 'allowlist rule already exists for event'),
      heading: '白名单规则已存在',
      hint: /该事件对应的白名单规则已存在；未做任何修改/,
    },
    {
      name: 'no-ip 409',
      response: () => problemResponse(409, 'Conflict', 'event has no trusted client IP'),
      heading: '无法创建白名单规则',
      hint: /该事件没有可信客户端 IP；未修改站点配置/,
    },
    {
      name: 'generic 409',
      response: () => problemResponse(409, 'Conflict', 'site config apply failed'),
      heading: '保存或生效失败',
      hint: /无法将白名单规则应用到站点配置/,
    },
    {
      name: '400 invalid',
      response: () => problemResponse(400, 'Bad Request', 'expires_at must be in the future'),
      heading: '请求无效',
      hint: /请检查事件信息后重试；站点配置未修改/,
    },
    {
      name: '401 unauthorized',
      response: () => problemResponse(401, 'Unauthorized', 'authentication required'),
      heading: '会话已失效',
      hint: /请重新登录后再添加白名单规则/,
    },
    {
      name: '404 missing',
      response: () => problemResponse(404, 'Not Found', 'site not found'),
      heading: '事件或站点不存在',
      hint: /该事件或站点可能已被清理；未修改站点配置/,
    },
    {
      name: '412 stale draft',
      response: () => problemResponse(412, 'Precondition Failed', 'stale policy version'),
      heading: '站点配置已更新',
      hint: /站点配置在保存前发生了变化，请刷新后重试；未做任何修改/,
    },
    {
      name: '503 unavailable',
      response: () => problemResponse(503, 'Service Unavailable', 'event query unavailable'),
      heading: '服务暂时不可用',
      hint: /暂时无法读取事件或应用配置，请稍后重试；站点配置未修改/,
    },
    {
      name: 'network error',
      response: () => {
        throw new TypeError('network down');
      },
      heading: '无法连接控制面',
      hint: /请检查控制面状态后重试；站点配置未修改/,
    },
  ];

  it.each(errorCases)(
    'maps $name problems to friendly copy without leaking server details',
    async ({ response, heading, hint }) => {
      installFetch({ event, allowlist: response });

      renderDetail();
      fireEvent.click(await screen.findByRole('button', { name: /添加白名单并生效/ }));

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(heading);
      expect(alert).toHaveTextContent(hint);
      expect(alert).not.toHaveTextContent('HTTP ');
      expect(alert).not.toHaveTextContent('problems.example');
      expect(document.body.textContent).not.toContain('problems.example');
      expect(screen.queryByText(/已添加白名单并生效/)).not.toBeInTheDocument();
    },
  );
});
