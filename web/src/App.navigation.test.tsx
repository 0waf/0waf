import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { AppRoutes } from './App';
import { createHttpClient } from './api/client';
import { ApiProvider } from './api/context';
import { AuthProvider } from './auth/AuthContext';
import { ToastProvider } from './state/ToastContext';
import { jsonResponse as json } from './test/http';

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
    expect(fetchMock.mock.calls.map(([input]) => String(input)))
      .toContain('/api/v1/syslog');
  });
});
