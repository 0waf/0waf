import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AppRoutes } from './App';
import { createHttpClient } from './api/client';
import { ApiProvider } from './api/context';
import { AuthProvider } from './auth/AuthContext';
import { ToastProvider } from './state/ToastContext';
import { jsonResponse as json } from './test/http';
import { NAV_ITEMS } from './components/AppShell';

const fetchMock = vi.fn();

const ruleFeedStatus = {
  url: 'https://rules.example.com/api/v1/feed/latest',
  url_override: '',
  configured: true,
  has_token: false,
  token_masked: '',
  token_available: false,
  public_key_configured: true,
  key_ids: ['prod-2026'],
  interval: '24h0m0s',
  allow_insecure: false,
  last_check_at: '2026-12-20T09:30:00Z',
  last_status: 'ok',
  last_error: '',
  current_sequence: 7,
  active_sequence: 7,
  current_ruleset_version: 'sha256:ruleset-v7',
  source: 'feed',
  channel: 'free',
  last_applied_at: '2026-12-20T09:30:05Z',
  history: [],
};

const ruleCatalog = {
  schema_version: 1,
  rule_count: 101,
  ruleset_version: 'sha256:ruleset-v7',
  sha256: 'a'.repeat(64),
  imported: true,
  package: { schema_version: 1, rules: [] },
};

const syslogConfig = {
  enabled: true,
  transport: 'tcp',
  address: 'siem.example:514',
  facility: 'local0',
  hostname: '',
  max_message_bytes: 33792,
  timeout: '5s',
  queue_capacity: 2048,
  queue_max_bytes: 8388608,
  sources: {
    events: true,
    audit: false,
    ops: {
      enabled: false,
      min_level: 'info',
      wafd: true,
      nginx: true,
      entrypoint: true,
      nginx_log_file: '/etc/waf/nginx/error.log',
    },
  },
  tls: {
    server_name: '',
    ca_file: '',
    client_cert_file: '',
    client_key_file: '',
    insecure_skip_verify: false,
  },
};

const syslogResponse = {
  config: syslogConfig,
  source: 'config',
  has_override: false,
  baseline: syslogConfig,
  runtime: {
    available: true,
    enabled: true,
    connected: true,
    transport: 'tcp',
    address: 'siem.example:514',
    config_sha256: 'a'.repeat(64),
    applied_at: '2026-12-21T08:00:00Z',
    reconnects: 0,
    last_error: '',
    last_error_at: '',
    tls_insecure_skip_verify: false,
    lanes: {
      events: {
        enabled: true,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
      audit: {
        enabled: false,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
      ops: {
        enabled: false,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
    },
    ingest_rejected: 0,
    config_change_dropped: 0,
  },
};

function renderRoute(initialEntry: string) {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <AuthProvider>
        <ToastProvider>
          <MemoryRouter initialEntries={[initialEntry]}>
            <AppRoutes />
          </MemoryRouter>
        </ToastProvider>
      </AuthProvider>
    </ApiProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('App rule feed navigation', () => {
  it('keeps the operations menu in the configured order', () => {
    expect(
      NAV_ITEMS
        .filter((item) => item.section === '运营')
        .map((item) => [item.label, item.to]),
    ).toEqual([
      ['总览', '/'],
      ['监听器', '/listeners'],
      ['防护站点', '/sites'],
      ['攻击日志', '/events'],
      ['防护策略', '/rule-policy'],
      ['封禁管理', '/bans'],
      ['证书管理', '/certificates'],
      ['规则更新', '/rule-feed'],
      ['拦截页面', '/block-pages'],
    ]);
  });

  it('registers /rule-feed with an active navigation entry and breadcrumb', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') {
        return json({
          status: 'ok',
          service: 'wafd',
          role: 'control',
          time: '2026-12-20T09:00:00Z',
        });
      }
      if (url === '/api/v1/rule-feed') return json(ruleFeedStatus);
      if (url === '/api/v1/rule-catalog') return json(ruleCatalog);
      throw new Error(`unexpected request ${url}`);
    });

    renderRoute('/rule-feed');
    expect(await screen.findByRole('heading', { name: '规则更新' })).toBeInTheDocument();
    const navLink = screen.getByRole('link', { name: '规则更新' });
    expect(navLink).toHaveAttribute('href', '/rule-feed');
    expect(navLink).toHaveAttribute('aria-current', 'page');
    const breadcrumb = screen.getByRole('navigation', { name: '当前位置' });
    expect(within(breadcrumb).getByText('规则更新')).toBeInTheDocument();
    expect(document.querySelector('.topbar-subtitle')).toHaveTextContent(
      '配置在线规则源与订阅 token，立即检查更新，导入离线规则包，并回滚到最近保留版本。',
    );
    expect(fetchMock.mock.calls.map(([input]) => String(input)))
      .toEqual(expect.arrayContaining(['/api/v1/rule-feed', '/api/v1/rule-catalog']));
  });

  it('registers /syslog with an active navigation entry and breadcrumb', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') {
        return json({
          status: 'ok',
          service: 'wafd',
          role: 'control',
          time: '2026-12-20T09:00:00Z',
        });
      }
      if (url === '/api/v1/syslog') return json(syslogResponse);
      throw new Error(`unexpected request ${url}`);
    });

    renderRoute('/syslog');
    expect(await screen.findByRole('heading', { name: '日志外发' })).toBeInTheDocument();
    const navLink = screen.getByRole('link', { name: '日志外发' });
    expect(navLink).toHaveAttribute('href', '/syslog');
    expect(navLink).toHaveAttribute('aria-current', 'page');
    const breadcrumb = screen.getByRole('navigation', { name: '当前位置' });
    expect(within(breadcrumb).getByText('日志外发')).toBeInTheDocument();
    expect(document.querySelector('.topbar-subtitle')).toHaveTextContent(
      '配置 WAF 安全事件、审计日志与运维日志到远程 Syslog/SIEM；保存后实时应用到 logd，不触发 NGINX reload。',
    );
    expect(fetchMock.mock.calls.map(([input]) => String(input)))
      .toContain('/api/v1/syslog');
  });

  it('renders the page subtitle beside the breadcrumb and keeps listener actions in the page toolbar', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') {
        return json({
          status: 'ok',
          service: 'wafd',
          role: 'control',
          time: '2026-12-20T09:00:00Z',
        });
      }
      if (url === '/api/v1/listeners') return json([]);
      throw new Error(`unexpected request ${url}`);
    });

    renderRoute('/listeners');
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    expect(document.querySelector('.page-head')).toBeNull();
    const breadcrumb = screen.getByRole('navigation', { name: '当前位置' });
    const subtitle = document.querySelector('.topbar-subtitle') as HTMLElement;
    expect(subtitle).toBeInTheDocument();
    expect(subtitle).toHaveTextContent('监听器是全局共享入口，保存后立即生效；无站点绑定时端口返回 404。');
    expect(subtitle.previousElementSibling).toBe(breadcrumb);
    const toolbar = document.querySelector('.page-toolbar') as HTMLElement;
    expect(within(toolbar).getByRole('button', { name: '刷新' })).toBeInTheDocument();
    expect(within(toolbar).getByRole('button', { name: '新建监听器' })).toBeInTheDocument();
    const notices = document.querySelector('.page-notices') as HTMLElement;
    expect(notices).toBeInTheDocument();
    expect(notices.nextElementSibling).toBe(toolbar);
  });

  it('keeps the certificate page notice above the page toolbar', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/auth/session') {
        return json({ auth_enabled: false, authenticated: false });
      }
      if (url === '/healthz') {
        return json({
          status: 'ok',
          service: 'wafd',
          role: 'control',
          time: '2026-12-20T09:00:00Z',
        });
      }
      if (url === '/api/v1/certificates') return json([]);
      throw new Error(`unexpected request ${url}`);
    });

    renderRoute('/certificates');
    expect(await screen.findByRole('tab', { name: '证书列表' })).toBeInTheDocument();
    const toolbar = document.querySelector('.page-toolbar') as HTMLElement;
    const notices = document.querySelector('.page-notices') as HTMLElement;
    expect(within(toolbar).getByRole('tablist', { name: '证书管理分区' })).toBeInTheDocument();
    expect(within(toolbar).getByRole('button', { name: '刷新列表' })).toBeInTheDocument();
    expect(notices).toHaveTextContent('证书更新会立即保存');
    expect(notices.nextElementSibling).toBe(toolbar);
  });
});
