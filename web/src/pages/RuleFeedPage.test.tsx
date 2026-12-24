import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type {
  RuleCatalogSnapshot,
  RuleFeedHistoryEntry,
  RuleFeedStatus,
} from '../api/types';
import { formatBytes, formatDateTime } from '../lib/format';
import { MAX_RULE_PACKAGE_BYTES } from '../lib/ruleFeed';
import { ToastProvider } from '../state/ToastContext';
import {
  jsonResponse as json,
  problemResponse,
} from '../test/http';
import { RuleFeedPage } from './RuleFeedPage';

const fetchMock = vi.fn();

const FULL_TOKEN = 'TEST_ONLY_SECRET_FEED_TOKEN_9876';

function makeHistory(
  sequence: number,
  overrides: Partial<RuleFeedHistoryEntry> = {},
): RuleFeedHistoryEntry {
  return {
    id: `rfh_${sequence}`,
    sequence,
    ruleset_version: `sha256:ruleset-v${sequence}`,
    channel: 'free',
    source: 'feed',
    rule_count: 1000 + sequence,
    package_sha256: String(sequence % 10).repeat(64),
    applied_at: `2026-12-${String(Math.min(28, sequence)).padStart(2, '0')}T09:00:00Z`,
    active: false,
    ...overrides,
  };
}

function makeStatus(overrides: Partial<RuleFeedStatus> = {}): RuleFeedStatus {
  return {
    url: 'https://rules.example.com/api/v1/feed/latest',
    url_override: 'https://rules.example.com/api/v1/feed/latest',
    configured: true,
    has_token: true,
    token_masked: '****9876',
    token_available: true,
    public_key_configured: true,
    key_ids: ['prod-2026'],
    interval: '24h0m0s',
    allow_insecure: false,
    last_check_at: '2026-12-20T09:30:00Z',
    last_status: 'ok',
    last_error: '',
    current_sequence: 42,
    active_sequence: 42,
    current_ruleset_version: 'sha256:ruleset-v42',
    source: 'feed',
    channel: 'subscription',
    last_applied_at: '2026-12-20T09:30:05Z',
    active_history_id: 'rfh_42',
    subscription_hint: '订阅有效，已获取全部已发布规则',
    history: [
      makeHistory(42, {
        ruleset_version: 'sha256:ruleset-v42',
        channel: 'subscription',
        rule_count: 1200,
        package_sha256: 'a'.repeat(64),
        applied_at: '2026-12-20T09:30:05Z',
        active: true,
      }),
      makeHistory(41, {
        ruleset_version: 'sha256:ruleset-v41',
        channel: 'free',
        rule_count: 1100,
        package_sha256: 'b'.repeat(64),
        applied_at: '2026-12-19T09:30:05Z',
      }),
    ],
    ...overrides,
  };
}

function makeCatalog(
  overrides: Partial<RuleCatalogSnapshot> = {},
): RuleCatalogSnapshot {
  return {
    schema_version: 1,
    rule_count: 1200,
    ruleset_version: 'sha256:ruleset-v42',
    sha256: 'a'.repeat(64),
    imported: true,
    package: { schema_version: 1, rules: [] },
    ...overrides,
  };
}

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  client.setCsrfToken('csrf-rule-feed');
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={['/rule-feed']}>
          <RuleFeedPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

function pathOf(input: RequestInfo | URL): string {
  return new URL(String(input), 'http://localhost').pathname;
}

function callsFor(path: string, method?: string) {
  return fetchMock.mock.calls.filter(([input, init]) => {
    const request = init as RequestInit | undefined;
    return pathOf(input as RequestInfo | URL) === path
      && (method === undefined || (request?.method ?? 'GET') === method);
  });
}

function panelFor(heading: string): HTMLElement {
  return screen.getByRole('heading', { name: heading }).closest('section') as HTMLElement;
}

function kvRow(container: HTMLElement, label: string): HTMLElement {
  return within(container).getByText(label, { selector: 'dt' }).parentElement as HTMLElement;
}

function requestBody(call: unknown[] | undefined): Record<string, unknown> {
  return JSON.parse(String((call?.[1] as RequestInit | undefined)?.body)) as Record<string, unknown>;
}

beforeEach(() => {
  fetchMock.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('RuleFeedPage status and history', () => {
  it('renders feed status, masked token, package hash, and at most five history rows', async () => {
    const history = [
      ...makeStatus().history,
      makeHistory(40, { ruleset_version: 'sha256:ruleset-v40', rule_count: 1010 }),
      makeHistory(39, { ruleset_version: 'sha256:ruleset-v39', rule_count: 1009 }),
      makeHistory(38, { ruleset_version: 'sha256:ruleset-v38', rule_count: 1008 }),
      makeHistory(37, { ruleset_version: 'sha256:ruleset-v37', rule_count: 1007 }),
    ];
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const path = pathOf(input);
      if (path === '/api/v1/rule-feed') return json(makeStatus({ history }));
      if (path === '/api/v1/rule-catalog') return json(makeCatalog());
      throw new Error(`unexpected request ${path}`);
    });

    renderPage();
    expect(await screen.findByRole('heading', { name: '规则更新' })).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: '当前规则状态' })).toBeInTheDocument();

    const statusPanel = panelFor('当前规则状态');
    expect(kvRow(statusPanel, '规则源状态')).toHaveTextContent('已配置');
    expect(kvRow(statusPanel, '规则源状态')).toHaveTextContent('控制台覆盖');
    expect(kvRow(statusPanel, '规则源地址')).toHaveTextContent(
      'https://rules.example.com/api/v1/feed/latest',
    );
    expect(kvRow(statusPanel, '订阅 token')).toHaveTextContent('已配置');
    expect(kvRow(statusPanel, '订阅 token')).toHaveTextContent('****9876');
    expect(kvRow(statusPanel, '当前规则版本')).toHaveTextContent('sha256:ruleset-v42');
    expect(kvRow(statusPanel, '当前序列')).toHaveTextContent('42');
    expect(kvRow(statusPanel, '规则来源')).toHaveTextContent('在线规则源');
    expect(kvRow(statusPanel, '更新渠道')).toHaveTextContent('订阅通道');
    expect(kvRow(statusPanel, '漏洞规则数')).toHaveTextContent('1,200 条');
    expect(kvRow(statusPanel, '当前规则包哈希')).toHaveTextContent('a'.repeat(64));
    expect(kvRow(statusPanel, '上次检查时间')).toHaveTextContent(
      formatDateTime('2026-12-20T09:30:00Z'),
    );
    expect(kvRow(statusPanel, '上次检查状态')).toHaveTextContent('成功');
    expect(kvRow(statusPanel, '订阅提示')).toHaveTextContent('订阅有效，已获取全部已发布规则');

    const historyPanel = panelFor('版本历史');
    const rows = within(historyPanel).getAllByRole('row');
    expect(rows).toHaveLength(6);
    expect(within(historyPanel).getAllByRole('button', { name: '回滚到此版本' }))
      .toHaveLength(5);
    expect(within(historyPanel).getByText('当前版本')).toBeInTheDocument();
    expect(within(rows[1]).getByText('sha256:ruleset-v42')).toBeInTheDocument();
    expect(within(rows[1]).getByText('订阅通道')).toBeInTheDocument();
    expect(within(rows[1]).getByText('在线规则源')).toBeInTheDocument();
    expect(within(rows[1]).getByText('1,200 条')).toBeInTheDocument();
    expect(within(rows[1]).getByText('a'.repeat(64))).toBeInTheDocument();
    expect(within(rows[1]).getByText(formatDateTime('2026-12-20T09:30:05Z')))
      .toBeInTheDocument();
    expect(within(rows[1]).getByRole('button', { name: '回滚到此版本' })).toBeDisabled();
    expect(within(rows[2]).getByRole('button', { name: '回滚到此版本' })).toBeEnabled();
    expect(within(historyPanel).queryByText('sha256:ruleset-v37')).not.toBeInTheDocument();
  });

  it('shows a clear empty-rules banner only when the runtime catalog has zero rules', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const path = pathOf(input);
      if (path === '/api/v1/rule-feed') {
        return json(makeStatus({ history: [], active_history_id: undefined }));
      }
      if (path === '/api/v1/rule-catalog') {
        return json(makeCatalog({ rule_count: 0, sha256: 'e'.repeat(64) }));
      }
      throw new Error(`unexpected request ${path}`);
    });

    renderPage();
    expect(await screen.findByText('尚未加载漏洞规则')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '上传离线规则包' }))
      .toHaveAttribute('href', '#rule-feed-import');
    const banner = screen.getByRole('status', { name: '尚未加载漏洞规则' });
    expect(banner).toHaveTextContent('配置在线规则源');
    expect(banner).toHaveTextContent('上传离线 JSON 规则包');
  });
});

describe('RuleFeedPage configuration and token management', () => {
  it('saves URL and token, never echoes the full token, and clears the token separately', async () => {
    const base = makeStatus({
      url: '',
      url_override: '',
      configured: false,
      has_token: false,
      token_masked: '',
      token_available: false,
      last_check_at: '',
      last_status: '',
      last_applied_at: '',
      current_sequence: 0,
      active_sequence: 0,
      current_ruleset_version: '',
      source: 'none',
      channel: '',
      active_history_id: undefined,
      subscription_hint: '',
      history: [],
    });
    let current = base;
    let saveCall: unknown[] | undefined;
    let clearCall: unknown[] | undefined;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(current);
      if (path === '/api/v1/rule-catalog' && method === 'GET') {
        return json(makeCatalog({ rule_count: 0, sha256: 'e'.repeat(64) }));
      }
      if (path === '/api/v1/rule-feed' && method === 'PUT') {
        saveCall = fetchMock.mock.calls.at(-1);
        const body = JSON.parse(String(init?.body)) as { url?: string; token?: string };
        current = {
          ...base,
          url: body.url ?? '',
          url_override: body.url ?? '',
          configured: Boolean(body.url),
          has_token: Boolean(body.token),
          token_masked: body.token ? '****9876' : '',
          token_available: Boolean(body.token),
        };
        return json(current);
      }
      if (path === '/api/v1/rule-feed/token' && method === 'DELETE') {
        clearCall = fetchMock.mock.calls.at(-1);
        current = {
          ...current,
          has_token: false,
          token_masked: '',
          token_available: false,
        };
        return json(current);
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    expect(await screen.findByRole('heading', { name: '当前规则状态' })).toBeInTheDocument();
    const urlInput = screen.getByLabelText('规则源 URL') as HTMLInputElement;
    const tokenInput = screen.getByLabelText('订阅 token') as HTMLInputElement;
    expect(tokenInput).toHaveAttribute('type', 'password');
    expect(tokenInput).toHaveAttribute('placeholder', '留空保持不变');
    expect(screen.getByText(/留空保存将清除控制台覆盖地址/)).toBeInTheDocument();

    fireEvent.change(urlInput, { target: { value: 'https://override.example.com/feed' } });
    fireEvent.change(tokenInput, { target: { value: FULL_TOKEN } });
    fireEvent.click(screen.getByRole('button', { name: '保存配置' }));

    await waitFor(() => expect(saveCall).toBeDefined());
    const saveInit = saveCall?.[1] as RequestInit;
    expect(pathOf(saveCall?.[0] as RequestInfo | URL)).toBe('/api/v1/rule-feed');
    expect(saveInit.method).toBe('PUT');
    expect(new Headers(saveInit.headers).get('content-type')).toBe('application/json');
    expect(new Headers(saveInit.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    expect(JSON.parse(String(saveInit.body))).toEqual({
      url: 'https://override.example.com/feed',
      token: FULL_TOKEN,
    });

    expect(await screen.findByText('****9876')).toBeInTheDocument();
    await waitFor(() => expect(tokenInput.value).toBe(''));
    expect(document.body.textContent).not.toContain(FULL_TOKEN);
    expect(screen.getByRole('button', { name: '保存配置' })).toBeDisabled();
    expect(callsFor('/api/v1/rule-feed', 'GET').length).toBeGreaterThanOrEqual(2);

    fireEvent.click(screen.getByRole('button', { name: '清除 token' }));
    await waitFor(() => expect(clearCall).toBeDefined());
    const clearInit = clearCall?.[1] as RequestInit;
    expect(pathOf(clearCall?.[0] as RequestInfo | URL)).toBe('/api/v1/rule-feed/token');
    expect(clearInit.method).toBe('DELETE');
    expect(clearInit.body).toBeUndefined();
    expect(new Headers(clearInit.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    await waitFor(() => {
      expect(screen.queryByText('****9876')).not.toBeInTheDocument();
    });
    expect(within(panelFor('当前规则状态')).getByText('未配置')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '清除 token' })).toBeDisabled();
  });

  it('clears the URL override when the URL field is saved blank', async () => {
    let current = makeStatus({
      url: 'https://env-default.example.com/feed',
      url_override: 'https://override.example.com/feed',
    });
    let saveCall: unknown[] | undefined;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(current);
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-feed' && method === 'PUT') {
        saveCall = fetchMock.mock.calls.at(-1);
        current = { ...current, url_override: '' };
        return json(current);
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    const urlInput = await screen.findByLabelText('规则源 URL') as HTMLInputElement;
    await waitFor(() => {
      expect(urlInput.value).toBe('https://override.example.com/feed');
    });
    fireEvent.change(urlInput, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '保存配置' }));

    await waitFor(() => expect(saveCall).toBeDefined());
    expect(requestBody(saveCall)).toEqual({ url: '' });
    await waitFor(() => {
      expect(within(panelFor('当前规则状态')).getByText('https://env-default.example.com/feed'))
        .toBeInTheDocument();
    });
    expect(within(panelFor('当前规则状态')).queryByText('控制台覆盖')).not.toBeInTheDocument();
    expect(urlInput.value).toBe('');
  });

  it('redacts backend error details and any submitted token on save failure', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') {
        return json(makeStatus({ has_token: false, token_masked: '', token_available: false }));
      }
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-feed' && method === 'PUT') {
        return problemResponse(
          400,
          'Bad Request',
          `无效 token ${FULL_TOKEN}；Authorization: Bearer other-secret-token`,
        );
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    const tokenInput = await screen.findByLabelText('订阅 token') as HTMLInputElement;
    fireEvent.change(tokenInput, { target: { value: FULL_TOKEN } });
    fireEvent.click(screen.getByRole('button', { name: '保存配置' }));

    const alert = (
      await screen.findByText('配置失败：')
    ).closest('[role="alert"]') as HTMLElement;
    expect(alert).toHaveTextContent('[REDACTED]');
    expect(alert.textContent).not.toContain(FULL_TOKEN);
    expect(alert.textContent).not.toContain('other-secret-token');
    expect(tokenInput.value).toBe(FULL_TOKEN);
  });
});

describe('RuleFeedPage manual checks', () => {
  it('runs an immediate check with CSRF and refreshes status on success', async () => {
    let current = makeStatus();
    let checkCall: unknown[] | undefined;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(current);
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-feed/check' && method === 'POST') {
        checkCall = fetchMock.mock.calls.at(-1);
        current = makeStatus({
          last_check_at: '2026-12-20T10:00:00Z',
          current_sequence: 43,
          active_sequence: 43,
          current_ruleset_version: 'sha256:ruleset-v43',
          history: [
            makeHistory(43, {
              ruleset_version: 'sha256:ruleset-v43',
              channel: 'subscription',
              rule_count: 1201,
              package_sha256: 'd'.repeat(64),
              active: true,
            }),
            ...makeStatus().history.map((entry) => ({ ...entry, active: false })),
          ],
          active_history_id: 'rfh_43',
        });
        return json({
          changed: true,
          sequence: 43,
          ruleset_version: 'sha256:ruleset-v43',
          channel: 'subscription',
          source: 'feed',
          rule_count: 1201,
          history_id: 'rfh_43',
          checked_at: '2026-12-20T10:00:00Z',
        });
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    await screen.findByRole('heading', { name: '当前规则状态' });
    fireEvent.click(screen.getByRole('button', { name: '立即检查' }));

    await waitFor(() => expect(checkCall).toBeDefined());
    const checkInit = checkCall?.[1] as RequestInit;
    expect(checkInit.method).toBe('POST');
    expect(checkInit.body).toBeUndefined();
    expect(new Headers(checkInit.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    const checkNotice = (
      await within(panelFor('当前规则状态')).findByText('检查完成：')
    ).closest('.inline-note') as HTMLElement;
    expect(checkNotice).toHaveTextContent('已应用新版本');
    expect(checkNotice).toHaveTextContent('序列 43');
    expect(callsFor('/api/v1/rule-feed', 'GET').length).toBeGreaterThanOrEqual(2);
    await waitFor(() => {
      expect(kvRow(panelFor('当前规则状态'), '当前序列')).toHaveTextContent('43');
    });
  });

  it('shows a sanitized check failure and refreshes the recorded error status', async () => {
    let checked = false;
    const failure = '上游规则源返回 502；Get "https://user:pass@rules.example.com/feed?token=query-secret-token&channel=x": Authorization: Bearer secret-feed-token';
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') {
        return json(makeStatus(checked ? {
          last_status: 'failed',
          last_error: failure,
          last_error_at: '2026-12-20T10:00:00Z',
        } : {}));
      }
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-feed/check' && method === 'POST') {
        checked = true;
        return problemResponse(502, 'Bad Gateway', failure);
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    await screen.findByRole('heading', { name: '当前规则状态' });
    fireEvent.click(screen.getByRole('button', { name: '立即检查' }));

    const alert = (
      await screen.findByText(/最近一次检查错误/)
    ).closest('[role="alert"]') as HTMLElement;
    expect(alert).toHaveTextContent('Bearer [REDACTED]');
    expect(alert.textContent).not.toContain('secret-feed-token');
    expect(alert.textContent).not.toContain('query-secret-token');
    expect(alert.textContent).not.toContain('user:pass');
    expect(alert.textContent).toContain('https://rules.example.com/feed?[REDACTED]');
    await waitFor(() => {
      expect(kvRow(panelFor('当前规则状态'), '上次检查状态')).toHaveTextContent('失败');
    });
    expect(callsFor('/api/v1/rule-feed', 'GET').length).toBeGreaterThanOrEqual(2);
  });
});

describe('RuleFeedPage rollback', () => {
  it('requires confirmation, disables the active version, and refreshes status and catalog', async () => {
    let current = makeStatus();
    let catalog = makeCatalog();
    let rollbackCall: unknown[] | undefined;
    const confirmSpy = vi.spyOn(window, 'confirm')
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(current);
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(catalog);
      if (path === '/api/v1/rule-feed/rollback' && method === 'POST') {
        rollbackCall = fetchMock.mock.calls.at(-1);
        const restored = makeHistory(41, {
          ruleset_version: 'sha256:ruleset-v41',
          channel: 'free',
          rule_count: 1100,
          package_sha256: 'b'.repeat(64),
          applied_at: '2026-12-19T09:30:05Z',
          active: true,
        });
        current = makeStatus({
          current_sequence: 41,
          current_ruleset_version: 'sha256:ruleset-v41',
          channel: 'free',
          active_history_id: 'rfh_41',
          last_applied_at: '2026-12-20T11:00:00Z',
          history: [
            makeHistory(42, {
              ruleset_version: 'sha256:ruleset-v42',
              channel: 'subscription',
              rule_count: 1200,
              package_sha256: 'a'.repeat(64),
              applied_at: '2026-12-20T09:30:05Z',
            }),
            restored,
          ],
        });
        catalog = makeCatalog({
          rule_count: 1100,
          ruleset_version: 'sha256:ruleset-v41',
          sha256: 'b'.repeat(64),
        });
        return json({ restored, status: current });
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    const historyRegion = await screen.findByRole('region', { name: '规则版本历史' });
    let rows = within(historyRegion).getAllByRole('row');
    expect(within(rows[1]).getByRole('button', { name: '回滚到此版本' })).toBeDisabled();
    fireEvent.click(within(rows[1]).getByRole('button', { name: '回滚到此版本' }));
    expect(confirmSpy).not.toHaveBeenCalled();

    fireEvent.click(within(rows[2]).getByRole('button', { name: '回滚到此版本' }));
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(rollbackCall).toBeUndefined();

    fireEvent.click(within(rows[2]).getByRole('button', { name: '回滚到此版本' }));
    await waitFor(() => expect(rollbackCall).toBeDefined());
    expect(confirmSpy).toHaveBeenCalledTimes(2);
    const confirmText = String(confirmSpy.mock.calls[1][0]);
    expect(confirmText).toContain('sha256:ruleset-v41');
    expect(confirmText).toContain('序列 41');
    expect(confirmText).not.toContain(FULL_TOKEN);

    const rollbackInit = rollbackCall?.[1] as RequestInit;
    expect(rollbackInit.method).toBe('POST');
    expect(new Headers(rollbackInit.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    expect(JSON.parse(String(rollbackInit.body))).toEqual({ history_id: 'rfh_41' });

    await waitFor(() => {
      expect(kvRow(panelFor('当前规则状态'), '当前规则版本'))
        .toHaveTextContent('sha256:ruleset-v41');
    });
    expect(callsFor('/api/v1/rule-feed', 'GET').length).toBeGreaterThanOrEqual(2);
    expect(callsFor('/api/v1/rule-catalog', 'GET').length).toBeGreaterThanOrEqual(2);
    expect(kvRow(panelFor('当前规则状态'), '当前规则包哈希')).toHaveTextContent('b'.repeat(64));

    rows = within(screen.getByRole('region', { name: '规则版本历史' })).getAllByRole('row');
    expect(within(rows[1]).getByRole('button', { name: '回滚到此版本' })).toBeEnabled();
    expect(within(rows[2]).getByRole('button', { name: '回滚到此版本' })).toBeDisabled();
    expect(within(rows[2]).getByText('当前版本')).toBeInTheDocument();
  });

  it('shows the backend rollback error without refreshing the catalog', async () => {
    const errorText = '历史版本不可用：规则包校验失败';
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(makeStatus());
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-feed/rollback' && method === 'POST') {
        return problemResponse(409, 'Conflict', errorText);
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });
    vi.spyOn(window, 'confirm').mockReturnValue(true);

    renderPage();
    const historyRegion = await screen.findByRole('region', { name: '规则版本历史' });
    const rows = within(historyRegion).getAllByRole('row');
    fireEvent.click(within(rows[2]).getByRole('button', { name: '回滚到此版本' }));

    const alert = (await screen.findByText(/回滚失败/)).closest('[role="alert"]') as HTMLElement;
    expect(alert).toHaveTextContent(errorText);
    expect(callsFor('/api/v1/rule-catalog', 'GET')).toHaveLength(1);
  });
});

describe('RuleFeedPage offline import', () => {
  it('uploads raw JSON, refreshes status and catalog, and never displays file contents', async () => {
    const rawPackage = [
      '{',
      '  "schema_version": 1,',
      '  "rules": [',
      '    {"id":"test.rule","family":"sqli","confidence":"high","matcher":"literal",',
      '     "patterns":["UNIQUE_IMPORT_MARKER_12345"],"fields":["query"]}',
      '  ]',
      '}',
      '',
    ].join('\n');
    const base = makeStatus({
      url: '',
      url_override: '',
      configured: false,
      has_token: false,
      token_masked: '',
      token_available: false,
      last_check_at: '',
      last_status: '',
      last_applied_at: '',
      current_sequence: 0,
      active_sequence: 0,
      current_ruleset_version: '',
      source: 'none',
      channel: '',
      active_history_id: undefined,
      subscription_hint: '',
      history: [],
    });
    let current = base;
    let catalog = makeCatalog({
      rule_count: 0,
      ruleset_version: 'sha256:empty',
      sha256: 'e'.repeat(64),
      imported: false,
    });
    let importCall: unknown[] | undefined;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(current);
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(catalog);
      if (path === '/api/v1/rule-catalog' && method === 'PUT') {
        importCall = fetchMock.mock.calls.at(-1);
        const importedHistory = makeHistory(0, {
          id: 'rfh_import',
          ruleset_version: 'sha256:imported',
          channel: 'offline',
          source: 'offline',
          rule_count: 1,
          package_sha256: 'c'.repeat(64),
          applied_at: '2026-12-20T11:00:00Z',
          active: true,
        });
        current = makeStatus({
          ...base,
          last_applied_at: '2026-12-20T11:00:00Z',
          current_ruleset_version: 'sha256:imported',
          source: 'offline',
          channel: 'offline',
          active_history_id: 'rfh_import',
          history: [importedHistory],
        });
        catalog = makeCatalog({
          rule_count: 1,
          ruleset_version: 'sha256:imported',
          sha256: 'c'.repeat(64),
          imported: true,
        });
        return json(catalog);
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    expect(await screen.findByText('尚未加载漏洞规则')).toBeInTheDocument();
    const file = new File([rawPackage], 'rules.json', { type: 'application/json' });
    const fileInput = screen.getByLabelText('规则包文件') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [file] } });

    expect(await screen.findByText('rules.json')).toBeInTheDocument();
    const fileMeta = screen.getByText('rules.json').closest('.rule-file-meta') as HTMLElement;
    expect(fileMeta).toHaveTextContent(formatBytes(file.size));
    fireEvent.click(screen.getByRole('button', { name: '导入规则包' }));

    await waitFor(() => expect(importCall).toBeDefined());
    const importInit = importCall?.[1] as RequestInit;
    expect(importInit.method).toBe('PUT');
    expect(importInit.body).toBe(rawPackage);
    expect(new Headers(importInit.headers).get('content-type')).toBe('application/json');
    expect(new Headers(importInit.headers).get('x-csrf-token')).toBe('csrf-rule-feed');

    expect(await screen.findByText(/已应用 1 条规则/)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.queryByText('尚未加载漏洞规则')).not.toBeInTheDocument();
    });
    await waitFor(() => {
      expect(kvRow(panelFor('当前规则状态'), '当前规则包哈希'))
        .toHaveTextContent('c'.repeat(64));
    });
    expect(kvRow(panelFor('当前规则状态'), '规则来源')).toHaveTextContent('离线导入');
    expect(callsFor('/api/v1/rule-feed', 'GET').length).toBeGreaterThanOrEqual(2);
    expect(callsFor('/api/v1/rule-catalog', 'GET').length).toBeGreaterThanOrEqual(2);
    expect(document.body.textContent).not.toContain('UNIQUE_IMPORT_MARKER_12345');
    expect(fileInput.value).toBe('');
  });

  it('reports file size and format errors locally and hides server error details', async () => {
    let putCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/rule-feed' && method === 'GET') return json(makeStatus());
      if (path === '/api/v1/rule-catalog' && method === 'GET') return json(makeCatalog());
      if (path === '/api/v1/rule-catalog' && method === 'PUT') {
        putCalls += 1;
        return problemResponse(
          400,
          'Bad Request',
          '规则包无效：UNIQUE_SERVER_ERROR_MARKER',
        );
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    const fileInput = await screen.findByLabelText('规则包文件') as HTMLInputElement;

    fireEvent.change(fileInput, {
      target: { files: [new File(['{"rules":[]}'], 'rules.txt', { type: 'text/plain' })] },
    });
    expect(await screen.findByText(/文件格式不支持/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '导入规则包' })).toBeDisabled();

    const oversized = new File(['{}'], 'oversized.json', { type: 'application/json' });
    Object.defineProperty(oversized, 'size', { value: MAX_RULE_PACKAGE_BYTES + 1024 });
    fireEvent.change(fileInput, { target: { files: [oversized] } });
    expect(await screen.findByText(/文件过大/)).toHaveTextContent('8.0 MiB');
    expect(screen.getByRole('button', { name: '导入规则包' })).toBeDisabled();
    expect(putCalls).toBe(0);

    const brokenText = '{"rules": [ UNIQUE_BROKEN_FILE_CONTENT';
    fireEvent.change(fileInput, {
      target: { files: [new File([brokenText], 'broken.json', { type: 'application/json' })] },
    });
    fireEvent.click(screen.getByRole('button', { name: '导入规则包' }));
    expect(await screen.findByText('文件不是有效的 JSON 格式，请检查规则包文件。'))
      .toBeInTheDocument();
    expect(document.body.textContent).not.toContain('UNIQUE_BROKEN_FILE_CONTENT');
    expect(putCalls).toBe(0);

    const serverText = '{"schema_version":1,"rules":[],"marker":"SERVER_MARKER_456"}';
    fireEvent.change(fileInput, {
      target: { files: [new File([serverText], 'valid.json', { type: 'application/json' })] },
    });
    fireEvent.click(screen.getByRole('button', { name: '导入规则包' }));
    const alert = (await screen.findByText(/导入失败/)).closest('[role="alert"]') as HTMLElement;
    expect(alert).toHaveTextContent('规则包格式或内容校验失败');
    expect(alert.textContent).not.toContain('UNIQUE_SERVER_ERROR_MARKER');
    expect(alert.textContent).not.toContain('SERVER_MARKER_456');
    expect(putCalls).toBe(1);
  });
});

describe('RuleFeedPage load errors and 401 handling', () => {
  it('shows a session-expired error on 401 and recovers on retry', async () => {
    let fail = true;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const path = pathOf(input);
      if (path === '/api/v1/rule-feed') {
        return fail
          ? problemResponse(401, 'Unauthorized', 'authentication required')
          : json(makeStatus());
      }
      if (path === '/api/v1/rule-catalog') {
        return fail
          ? problemResponse(401, 'Unauthorized', 'authentication required')
          : json(makeCatalog());
      }
      throw new Error(`unexpected request ${path}`);
    });

    renderPage();
    expect(await screen.findByText('登录状态已失效')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: '当前规则状态' })).not.toBeInTheDocument();

    fail = false;
    fireEvent.click(screen.getByRole('button', { name: '重试' }));
    expect(await screen.findByRole('heading', { name: '当前规则状态' })).toBeInTheDocument();
    expect(kvRow(panelFor('当前规则状态'), '规则源地址'))
      .toHaveTextContent('https://rules.example.com/api/v1/feed/latest');
  });
});
