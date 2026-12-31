import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AuthGate } from './App';
import { createHttpClient } from './api/client';
import { ApiProvider } from './api/context';
import { AuthProvider } from './auth/AuthContext';
import { ToastProvider } from './state/ToastContext';
import { defaultPolicyDocument } from './lib/policy';
import { formatDateTime } from './lib/format';
import {
  jsonResponse as json,
  problemResponse as sharedProblemResponse,
} from './test/http';

function testSiteCreateInput(name: string) {
  return {
    name,
    listener_ids: ['listener_local'],
    host: `${name}.example`,
    upstream: {
      algorithm: 'round_robin' as const,
      servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
    },
    policy: defaultPolicyDocument(),
  };
}

const fetchMock = vi.fn();

function problem(
  status: number,
  title: string,
  detail: string,
  headers: Record<string, string> = {},
): Response {
  return sharedProblemResponse(status, title, detail, { headers });
}

const health = {
  status: 'ok',
  service: 'wafd',
  role: 'control',
  time: '2026-12-15T09:00:00Z',
};

const systemStatus = {
  service: 'wafd',
  role: 'control',
  version: 'dev',
  status: 'ok',
  phase: 0,
  time: '2026-12-15T09:00:00Z',
  uptime_seconds: 42,
  storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
  pack: { format_version: 2, status: 'compiler_ready' },
  deployer: { transport: 'unix', status: 'unknown', applying: false },
  events: { status: 'ok', detail: 'read-only event queries are available' },
  publish: {
    status: 'artifact_only',
    artifacts_root: '/srv/waf/artifacts',
    applied: false,
    reloaded: false,
    detail: 'artifact only',
  },
  auth: {
    enabled: false,
    available: true,
    status: 'disabled',
    detail: 'authentication is disabled; the control API is local and unauthenticated',
  },
  audit: {
    available: true,
    status: 'ok',
    detail: 'append-only audit logging is available',
  },
};

function renderApp(initialEntry = '/') {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  const view = render(
    <ApiProvider client={client}>
      <AuthProvider>
        <ToastProvider>
          <MemoryRouter initialEntries={[initialEntry]}>
            <AuthGate />
          </MemoryRouter>
        </ToastProvider>
      </AuthProvider>
    </ApiProvider>,
  );
  return { client, ...view };
}

function requestedUrls(): string[] {
  return fetchMock.mock.calls.map(([input]) => String(input));
}

async function submitCredentials(username: string, password: string) {
  fireEvent.change(screen.getByLabelText('用户名'), { target: { value: username } });
  fireEvent.change(screen.getByLabelText('密码'), { target: { value: password } });
  fireEvent.click(screen.getByRole('button', { name: '登录' }));
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('auth session bootstrap and login gate', () => {
  it('keeps the existing console unchanged when auth is disabled', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(systemStatus);
      if (url === '/api/v1/sites') return json([]);
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/');

    expect(await screen.findByRole('heading', { name: '总览' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: '管理员登录' })).not.toBeInTheDocument();
    expect(screen.getByText('认证已禁用')).toBeInTheDocument();
    expect(screen.getByText('Web 应用防火墙')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '规则更新' }))
      .toHaveAttribute('href', '/rule-feed');
    expect(screen.queryByText('Go Control Plane')).not.toBeInTheDocument();
    expect(screen.queryByText('真实 API')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /退出登录/ })).not.toBeInTheDocument();

    const urls = requestedUrls();
    expect(urls.filter((url) => url === '/api/v1/auth/session')).toHaveLength(1);
    await waitFor(() => {
      const settled = requestedUrls();
      expect(settled).toContain('/api/v1/sites');
      expect(settled).toContain('/api/v1/system/status');
    });
    for (const [, init] of fetchMock.mock.calls) {
      const headers = new Headers((init as RequestInit | undefined)?.headers);
      expect(headers.get('x-csrf-token')).toBeNull();
    }
  });

  it('waits for the session probe and shows the login gate without firing protected calls', async () => {
    let resolveSession!: (response: Response) => void;
    const pendingSession = new Promise<Response>((resolve) => {
      resolveSession = resolve;
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') return pendingSession;
      throw new Error(`unexpected protected request ${url}`);
    });

    renderApp('/');

    expect(await screen.findByRole('heading', { name: '正在检查登录状态' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: '总览' })).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/session');

    resolveSession(json({ auth_enabled: true, authenticated: false }));
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    expect(screen.getByLabelText('用户名')).toBeInTheDocument();
    expect(screen.getByLabelText('密码')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '登录' })).toBeInTheDocument();

    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(requestedUrls()).toEqual(['/api/v1/auth/session']);
  });
});

describe('login flow', () => {
  it('logs in, shows actor/expiry/logout, and attaches CSRF to subsequent mutations', async () => {
    const site = {
      id: 'site_csrf',
      name: 'csrf_verified',
      mode: 'observe',
      fail_mode: 'open',
      block_level: 'high',
      created_at: '2026-12-15T09:10:00Z',
    };
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: true, authenticated: false });
      }
      if (url === '/api/v1/auth/login' && method === 'POST') {
        return json({
          auth_enabled: true,
          authenticated: true,
          actor: 'admin',
          expires_at: '2026-12-15T12:00:00Z',
          csrf_token: 'csrf_login_token',
        });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/sites' && method === 'GET') return json([]);
      if (url === '/api/v1/sites' && method === 'POST') return json(site, 201);
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { client } = renderApp('/sites');
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    expect(requestedUrls()).toEqual(['/api/v1/auth/session']);

    await submitCredentials('admin', 'correct-password');

    expect(await screen.findByRole('heading', { name: '防护站点' })).toBeInTheDocument();
    expect(screen.getByTitle('当前登录管理员：admin')).toHaveTextContent('admin');
    const expiry = screen.getByText(/登录有效期至/);
    expect(expiry).toHaveTextContent(formatDateTime('2026-12-15T12:00:00Z'));
    expect(screen.getByRole('button', { name: /退出登录/ })).toBeInTheDocument();

    const loginCall = fetchMock.mock.calls.find(([input]) => String(input) === '/api/v1/auth/login');
    expect(loginCall).toBeDefined();
    const loginInit = loginCall?.[1] as RequestInit;
    expect(loginInit.method).toBe('POST');
    expect(new Headers(loginInit.headers).get('content-type')).toBe('application/json');
    expect(JSON.parse(String(loginInit.body))).toEqual({
      username: 'admin',
      password: 'correct-password',
    });

    await waitFor(() => {
      expect(requestedUrls()).toContain('/api/v1/sites');
    });
    const siteGetIndex = fetchMock.mock.calls.findIndex(
      ([input, init]) =>
        String(input) === '/api/v1/sites' && ((init as RequestInit | undefined)?.method ?? 'GET') === 'GET',
    );
    const loginIndex = fetchMock.mock.calls.indexOf(loginCall!);
    expect(siteGetIndex).toBeGreaterThan(loginIndex);

    await client.createSite(testSiteCreateInput('csrf_verified'));
    const post = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input) === '/api/v1/sites' && (init as RequestInit | undefined)?.method === 'POST',
    );
    expect(post).toBeDefined();
    expect(new Headers((post?.[1] as RequestInit).headers).get('x-csrf-token'))
      .toBe('csrf_login_token');
    expect(window.localStorage.length).toBe(0);
  });

  it('shows a generic invalid-credentials message for 401', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: true, authenticated: false });
      }
      if (url === '/api/v1/auth/login') {
        return problem(401, 'Unauthorized', 'invalid username or password');
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/');
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    await submitCredentials('admin', 'wrong');

    expect(await screen.findByText('用户名或密码错误。')).toBeInTheDocument();
    expect(screen.queryByText(/invalid username or password/)).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: '登录' })).toBeEnabled());
    expect(screen.queryByRole('heading', { name: '总览' })).not.toBeInTheDocument();
  });

  it('shows the lockout Retry-After seconds for 429', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: true, authenticated: false });
      }
      if (url === '/api/v1/auth/login') {
        return problem(
          429,
          'Too Many Requests',
          'too many failed login attempts; try again later',
          { 'retry-after': '45' },
        );
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/');
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    await submitCredentials('admin', 'wrong');

    expect(await screen.findByText('尝试次数过多，请在 45 秒后重试。')).toBeInTheDocument();
    expect(screen.queryByText(/Retry-After/)).not.toBeInTheDocument();
    expect(screen.queryByText(/HTTP 429/)).not.toBeInTheDocument();
    expect(screen.queryByText('用户名或密码错误。')).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole('button', { name: '登录' })).toBeEnabled());
  });

  it('explains disabled and unavailable auth honestly for 403 and 503', async () => {
    let mode: 'disabled' | 'unavailable' = 'disabled';
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: true, authenticated: false });
      }
      if (url === '/api/v1/auth/login') {
        return mode === 'disabled'
          ? problem(403, 'Forbidden', 'authentication is disabled')
          : problem(503, 'Service Unavailable', 'authentication is unavailable');
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/');
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    await submitCredentials('admin', 'secret');
    expect(await screen.findByText('管理员登录当前已关闭，请刷新页面。')).toBeInTheDocument();
    expect(screen.queryByText('用户名或密码错误。')).not.toBeInTheDocument();

    mode = 'unavailable';
    await submitCredentials('admin', 'secret');
    expect(await screen.findByText('认证服务暂时不可用，请稍后重试。')).toBeInTheDocument();
    expect(screen.queryByText(/authentication is unavailable/)).not.toBeInTheDocument();
    expect(screen.queryByText(/管理员登录当前已关闭/)).not.toBeInTheDocument();
  });
});

describe('session expiry and logout', () => {
  it('returns to the login screen on a protected 401 without request loops', async () => {
    let sessionCalls = 0;
    let siteCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        sessionCalls += 1;
        return json({
          auth_enabled: true,
          authenticated: true,
          actor: 'admin',
          expires_at: '2026-12-15T12:00:00Z',
          csrf_token: 'csrf_expiring',
        });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/sites') {
        siteCalls += 1;
        return problem(401, 'Unauthorized', 'authentication required');
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/sites');

    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    expect(screen.getByText(/会话已过期或已被撤销/)).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: '防护站点' })).not.toBeInTheDocument();

    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(sessionCalls).toBe(1);
    expect(siteCalls).toBe(1);
    expect(requestedUrls().filter((url) => url === '/api/v1/sites')).toHaveLength(1);
  });

  it('sends CSRF on logout, clears state, and returns to login', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/auth/session') {
        return json({
          auth_enabled: true,
          authenticated: true,
          actor: 'admin',
          expires_at: '2026-12-15T12:00:00Z',
          csrf_token: 'csrf_logout_token',
        });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/sites' && method === 'GET') return json([]);
      if (url === '/api/v1/sites' && method === 'POST') {
        return json({
          id: 'site_after_logout',
          name: 'after_logout',
          mode: 'observe',
          fail_mode: 'open',
          block_level: 'high',
          created_at: '2026-12-15T09:10:00Z',
        }, 201);
      }
      if (url === '/api/v1/auth/logout' && method === 'POST') {
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { client } = renderApp('/sites');
    expect(await screen.findByRole('heading', { name: '防护站点' })).toBeInTheDocument();
    await waitFor(() => {
      expect(requestedUrls()).toContain('/api/v1/sites');
    });
    fireEvent.click(screen.getByRole('button', { name: /退出登录/ }));

    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeInTheDocument();
    const logoutCall = fetchMock.mock.calls.find(([input]) => String(input) === '/api/v1/auth/logout');
    expect(logoutCall).toBeDefined();
    const logoutInit = logoutCall?.[1] as RequestInit;
    expect(logoutInit.method).toBe('POST');
    expect(new Headers(logoutInit.headers).get('x-csrf-token')).toBe('csrf_logout_token');

    expect(screen.queryByRole('heading', { name: '防护站点' })).not.toBeInTheDocument();
    expect(screen.queryByTitle('当前登录管理员：admin')).not.toBeInTheDocument();
    expect(requestedUrls().filter((url) => url === '/api/v1/auth/session')).toHaveLength(1);
    expect(screen.queryByText(/会话已过期或已被撤销/)).not.toBeInTheDocument();

    await client.createSite(testSiteCreateInput('after_logout'));
    const post = fetchMock.mock.calls.find(
      ([input, init]) =>
        String(input) === '/api/v1/sites' && (init as RequestInit | undefined)?.method === 'POST',
    );
    expect(post).toBeDefined();
    expect(new Headers((post?.[1] as RequestInit).headers).get('x-csrf-token')).toBeNull();
  });
});

describe('certificate route and navigation', () => {
  it('renders the real certificates page and moves its nav entry out of unavailable', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/certificates') return json([]);
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/certificates');

    expect(await screen.findByRole('heading', { name: '证书管理', level: 1 })).toBeInTheDocument();
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    expect(screen.queryByText('能力未接入')).not.toBeInTheDocument();
    expect(screen.queryByText('Go 控制面尚未实现该页面所需端点')).not.toBeInTheDocument();

    const navigation = screen.getByRole('navigation', { name: '主导航' });
    const certificateLink = within(navigation).getByRole('link', { name: '证书管理' });
    expect(certificateLink).toHaveAttribute('href', '/certificates');
    expect(certificateLink).toHaveAttribute('aria-current', 'page');
    const group = certificateLink.closest('.nav-group') as HTMLElement;
    expect(group).not.toBeNull();
    expect(within(group).getByText('运营')).toBeInTheDocument();
    expect(within(navigation).queryByText('未接入')).not.toBeInTheDocument();
  });
});

describe('ban route and navigation', () => {
  it('renders the bans page and marks the top-level ban menu active', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/sites') return json([]);
      if (url === '/api/v1/bans') return json([]);
      if (url === '/api/v1/bans/active?kind=auto&status=active&limit=500') {
        return json({ manual: [], auto: [], next_cursor: 0, auto_total: 0 });
      }
      if (url === '/api/v1/ban-policy') {
        return json({
          enabled: false,
          threshold: 10,
          window_seconds: 120,
          tiers_seconds: [300, 3600, 14400],
          ban_scope: 'site',
        }, 200, { ETag: '"policy-etag"' });
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderApp('/bans');

    expect(await screen.findByRole('heading', { name: '封禁管理', level: 1 })).toBeInTheDocument();
    expect(await screen.findByText('当前没有自动封禁')).toBeInTheDocument();
    const navigation = screen.getByRole('navigation', { name: '主导航' });
    const banLink = within(navigation).getByRole('link', { name: '封禁管理' });
    expect(banLink).toHaveAttribute('href', '/bans');
    expect(banLink).toHaveAttribute('aria-current', 'page');
    const group = banLink.closest('.nav-group') as HTMLElement;
    expect(group).not.toBeNull();
    expect(within(group).getByText('运营')).toBeInTheDocument();
  });
});
