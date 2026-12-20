import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { RuleCatalogSnapshot, RuleFeedStatus } from '../api/types';
import { jsonResponse as json, problemResponse } from '../test/http';
import { useRuleFeed } from './useRuleFeed';

const fetchMock = vi.fn();

const status: RuleFeedStatus = {
  url: 'https://rules.example.com/feed',
  url_override: '',
  configured: true,
  has_token: false,
  token_masked: '',
  token_available: false,
  public_key_configured: true,
  key_ids: ['prod'],
  interval: '24h0m0s',
  allow_insecure: false,
  last_check_at: '',
  last_status: '',
  last_error: '',
  current_sequence: 0,
  active_sequence: 0,
  current_ruleset_version: '',
  source: 'none',
  channel: '',
  last_applied_at: '',
  history: [],
};

const catalog: RuleCatalogSnapshot = {
  schema_version: 1,
  rule_count: 101,
  ruleset_version: 'sha256:rules',
  sha256: 'a'.repeat(64),
  imported: true,
  package: { schema_version: 1, rules: [] },
};

function Probe() {
  const feed = useRuleFeed();
  return (
    <div>
      <div data-testid="status">{feed.status?.url ?? 'none'}</div>
      <div data-testid="catalog">{feed.catalog?.rule_count ?? 'none'}</div>
      <div data-testid="loading">{String(feed.loading)}</div>
      <div data-testid="error">{feed.error ? 'error' : 'none'}</div>
      <button type="button" onClick={() => { void feed.reload(); }}>reload</button>
    </div>
  );
}

function renderHook() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <Probe />
    </ApiProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('useRuleFeed', () => {
  it('loads status and runtime catalog together', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/rule-feed') return json(status);
      if (url === '/api/v1/rule-catalog') return json(catalog);
      throw new Error(`unexpected request ${url}`);
    });

    renderHook();
    expect(screen.getByTestId('loading')).toHaveTextContent('true');
    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent('https://rules.example.com/feed');
    });
    expect(screen.getByTestId('catalog')).toHaveTextContent('101');
    expect(screen.getByTestId('loading')).toHaveTextContent('false');
    expect(screen.getByTestId('error')).toHaveTextContent('none');
  });

  it('keeps the last status while refreshing and records refresh errors', async () => {
    let failStatus = false;
    let catalogCount = 101;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/rule-feed') {
        if (failStatus) {
          return problemResponse(401, 'Unauthorized', 'authentication required');
        }
        return json(status);
      }
      if (url === '/api/v1/rule-catalog') {
        return json({ ...catalog, rule_count: catalogCount });
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderHook();
    await waitFor(() => {
      expect(screen.getByTestId('status')).toHaveTextContent('https://rules.example.com/feed');
    });

    failStatus = true;
    catalogCount = 120;
    fireEvent.click(screen.getByRole('button', { name: 'reload' }));
    await waitFor(() => {
      expect(screen.getByTestId('error')).toHaveTextContent('error');
    });
    expect(screen.getByTestId('status')).toHaveTextContent('https://rules.example.com/feed');
    expect(screen.getByTestId('catalog')).toHaveTextContent('120');
    expect(screen.getByTestId('loading')).toHaveTextContent('false');
  });
});
