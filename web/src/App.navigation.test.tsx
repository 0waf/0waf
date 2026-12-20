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
});
