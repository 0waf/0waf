import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { WafEvent } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  event,
  exceptionResponse,
  fetchMock,
  installFetch,
  problemResponse,
  renderDetail,
} from './EventDetailPage.testUtils';

let confirmSpy: MockInstance;

beforeEach(() => {
  fetchMock.mockReset();
  confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  confirmSpy.mockRestore();
});

describe('event detail add exception', () => {
  it('confirms with plain copy, posts with CSRF, and shows a concise success message and site link', async () => {
    installFetch({
      event,
      draft: () => json(exceptionResponse(), 200, { etag: '"8"' }),
    });

    renderDetail();
    const draftPanel = (await screen.findByRole('heading', { name: '添加例外' }))
      .closest('section') as HTMLElement;
    await waitFor(() => {
      expect(draftPanel).toHaveTextContent('联合查询注入');
    });
    const button = within(draftPanel).getByRole('button', { name: /添加例外并生效/ });
    expect(button).toBeEnabled();
    expect(draftPanel).toHaveTextContent('目标规则');
    expect(draftPanel).toHaveTextContent('联合查询注入');
    expect(draftPanel).toHaveTextContent('/api/login');
    expect(draftPanel).toHaveTextContent('POST');
    expect(draftPanel).toHaveTextContent('默认 24 小时');
    expect(draftPanel).not.toHaveTextContent('exc_evt_');
    expect(draftPanel).not.toHaveTextContent('rule_id');
    expect(draftPanel).not.toHaveTextContent('exact');
    expect(draftPanel).not.toHaveTextContent('乐观');
    expect(draftPanel).not.toHaveTextContent('If-Match');
    expect(draftPanel).not.toHaveTextContent('active revision');
    expect(draftPanel).not.toHaveTextContent('不会创建');
    expect(draftPanel).not.toHaveTextContent('不会发布');

    fireEvent.click(button);

    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(confirmSpy.mock.calls[0][0]).toContain('从该事件添加例外规则并立即生效？');

    expect(
      await screen.findByText(/已添加例外并生效（当前版本 8）/),
    ).toBeInTheDocument();
    expect(within(draftPanel).getByRole('link', { name: '查看站点配置' })).toHaveAttribute(
      'href',
      '/sites/site_1',
    );
    expect(draftPanel).not.toHaveTextContent('乐观并发');
    expect(draftPanel).not.toHaveTextContent('active');
    expect(draftPanel).not.toHaveTextContent('revision');
    expect(draftPanel).not.toHaveTextContent('exc_evt_');

    const postCall = fetchMock.mock.calls.find(
      ([, init]) => ((init as RequestInit | undefined)?.method ?? 'GET') === 'POST',
    );
    expect(postCall).toBeDefined();
    expect(String(postCall![0])).toBe(
      '/api/v1/sites/site_1/events/evt_newest/exception',
    );
    const postInit = postCall![1] as RequestInit;
    expect(new Headers(postInit.headers).get('content-type')).toBe('application/json');
    expect(new Headers(postInit.headers).get('x-csrf-token')).toBe('csrf_exception_draft');
    expect(postInit.body).toBe('{}');
    for (const [input, init] of fetchMock.mock.calls) {
      expect(String(input)).not.toMatch(/\/publish|\/policies/);
      if (String(input).includes('/exception')) {
        expect((init as RequestInit).method).toBe('POST');
      } else {
        expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
      }
    }
  });

  it('previews a family target with humanized any-path and any-method fallbacks', async () => {
    const familyEvent: WafEvent = {
      ...event,
      event_id: 'evt_family',
      rule_id: undefined,
      rule_name: undefined,
      family: 'sqli',
      method: 'get',
      path: '/search?q=1',
      request: undefined,
    };
    installFetch({
      event: familyEvent,
      draft: () => json(
        exceptionResponse('exc_evt_evt_family'),
        200,
        { etag: '"8"' },
      ),
    });

    renderDetail('evt_family');
    const draftPanel = (await screen.findByRole('heading', { name: '添加例外' }))
      .closest('section') as HTMLElement;
    expect(draftPanel).toHaveTextContent('家族');
    expect(draftPanel).toHaveTextContent('SQL 注入');
    expect(draftPanel).toHaveTextContent('任意路径');
    expect(draftPanel).toHaveTextContent('事件路径不符合精确路径要求，将匹配任意路径。');
    expect(draftPanel).toHaveTextContent('任意方法');
    expect(draftPanel).toHaveTextContent('事件未携带标准 HTTP 方法，将不限制请求方法。');
    expect(draftPanel).not.toHaveTextContent('family ·');
    expect(draftPanel).not.toHaveTextContent('any ·');
    expect(draftPanel).not.toHaveTextContent('exc_evt_');

    fireEvent.click(within(draftPanel).getByRole('button', { name: /添加例外并生效/ }));
    expect(confirmSpy.mock.calls[0][0]).toContain('从该事件添加例外规则并立即生效？');
    expect(
      await screen.findByText(/已添加例外并生效（当前版本 8）/),
    ).toBeInTheDocument();
    expect(within(draftPanel).getByRole('link', { name: '查看站点配置' })).toHaveAttribute(
      'href',
      '/sites/site_1',
    );
  });

  it('disables the action with plain copy for exception-hit and request events without a target', async () => {
    const hitEvent: WafEvent = {
      ...event,
      event_id: 'evt_exception_hit',
      event_type: 'waf_exception_hit',
      rule_id: undefined,
      rule_name: undefined,
      family: undefined,
      field: undefined,
      confidence: undefined,
      decode_path: undefined,
      field_offset: undefined,
      hits: [],
      request: undefined,
    };
    installFetch({ event: hitEvent });

    const first = renderDetail('evt_exception_hit');
    const draftPanel = (await screen.findByRole('heading', { name: '添加例外' }))
      .closest('section') as HTMLElement;
    const button = within(draftPanel).getByRole('button', { name: /添加例外并生效/ });
    expect(button).toBeDisabled();
    expect(draftPanel).toHaveTextContent(
      '该请求已命中现有例外规则，且事件未包含可用的规则或规则家族信息，无法添加例外。',
    );
    expect(draftPanel).not.toHaveTextContent('waf_exception_hit');
    expect(draftPanel).not.toHaveTextContent('exc_evt_');
    fireEvent.click(button);
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => ((init as RequestInit | undefined)?.method ?? 'GET') === 'POST',
      ),
    ).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    first.unmount();

    fetchMock.mockClear();
    const requestEvent: WafEvent = {
      ...hitEvent,
      event_id: 'evt_request',
      event_type: 'request',
    };
    installFetch({ event: requestEvent });
    renderDetail('evt_request');
    const requestDraftPanel = (await screen.findByRole('heading', { name: '添加例外' }))
      .closest('section') as HTMLElement;
    const requestButton = within(requestDraftPanel).getByRole('button', { name: /添加例外并生效/ });
    expect(requestButton).toBeDisabled();
    expect(requestDraftPanel).toHaveTextContent(
      '该事件没有可用的规则或规则家族信息，无法添加例外。',
    );
    expect(requestDraftPanel).not.toHaveTextContent('waf_exception_hit');
    fireEvent.click(requestButton);
    expect(confirmSpy).not.toHaveBeenCalled();
  });

  it('keeps exception-hit events with a rule target actionable', async () => {
    const hitEvent: WafEvent = {
      ...event,
      event_id: 'evt_exception_hit_target',
      event_type: 'waf_exception_hit',
    };
    installFetch({
      event: hitEvent,
      draft: () => json(
        exceptionResponse('exc_evt_evt_exception_hit_target'),
        200,
        { etag: '"8"' },
      ),
    });

    renderDetail('evt_exception_hit_target');
    const draftPanel = (await screen.findByRole('heading', { name: '添加例外' }))
      .closest('section') as HTMLElement;
    const button = within(draftPanel).getByRole('button', { name: /添加例外并生效/ });
    expect(button).toBeEnabled();
    expect(draftPanel).toHaveTextContent(
      '该请求命中了现有例外规则；仍可基于本次命中的规则添加新的例外规则并立即生效。',
    );
    fireEvent.click(button);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(
      await screen.findByText(/已添加例外并生效（当前版本 8）/),
    ).toBeInTheDocument();
  });

  it('does not POST when the confirmation is cancelled', async () => {
    confirmSpy.mockReturnValue(false);
    installFetch({ event });

    renderDetail();
    fireEvent.click(await screen.findByRole('button', { name: /添加例外并生效/ }));

    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/已添加例外并生效/)).not.toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(
        ([, init]) => ((init as RequestInit | undefined)?.method ?? 'GET') === 'POST',
      ),
    ).toBe(false);
  });

  const draftErrorCases: Array<{
    name: string;
    response: () => Response;
    heading: string;
    hint: RegExp;
  }> = [
    {
      name: 'duplicate 409',
      response: () => problemResponse(409, 'Conflict', 'exception already exists for event'),
      heading: '例外规则已存在',
      hint: /该事件对应的例外规则已存在；未做任何修改/,
    },
    {
      name: 'no-target 409',
      response: () => problemResponse(409, 'Conflict', 'event has neither rule_id nor family'),
      heading: '无法创建例外规则',
      hint: /该事件没有可用于例外的规则或规则家族；未修改站点配置/,
    },
    {
      name: 'generic 409',
      response: () => problemResponse(409, 'Conflict', 'site config apply failed'),
      heading: '保存或生效失败',
      hint: /无法将例外规则应用到站点配置/,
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
      hint: /请重新登录后再添加例外规则/,
    },
    {
      name: '404 missing',
      response: () => problemResponse(404, 'Not Found', 'site not found'),
      heading: '事件或站点不存在',
      hint: /该事件或站点可能已被清理；未修改站点配置/,
    },
    {
      name: '412 stale draft',
      response: () => problemResponse(
        412,
        'Precondition Failed',
        'If-Match policy draft version is stale',
      ),
      heading: '站点配置已更新',
      hint: /站点配置在保存前发生了变化，请刷新后重试；未做任何修改/,
    },
    {
      name: '503 unavailable',
      response: () => problemResponse(
        503,
        'Service Unavailable',
        'event query is unavailable: event database is not configured',
      ),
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

  it.each(draftErrorCases)(
    'maps $name problems to friendly copy without leaking server details',
    async ({ response, heading, hint }) => {
      installFetch({ event, draft: response });

      renderDetail();
      fireEvent.click(await screen.findByRole('button', { name: /添加例外并生效/ }));

      const alert = await screen.findByRole('alert');
      expect(alert).toHaveTextContent(heading);
      expect(alert).toHaveTextContent(hint);
      expect(alert).not.toHaveTextContent('HTTP ');
      expect(alert).not.toHaveTextContent('If-Match');
      expect(alert).not.toHaveTextContent('already exists');
      expect(alert).not.toHaveTextContent('neither rule_id nor family');
      expect(alert).not.toHaveTextContent('problems.example');
      expect(document.body.textContent).not.toContain('problems.example');
      expect(screen.queryByText(/已添加例外并生效/)).not.toBeInTheDocument();
      for (const [input] of fetchMock.mock.calls) {
        expect(String(input)).not.toMatch(/\/publish|\/policies/);
      }
    },
  );
});
