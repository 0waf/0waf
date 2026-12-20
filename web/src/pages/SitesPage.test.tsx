import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { Site, SiteDetail } from '../api/types';
import { defaultPolicyDocument } from '../lib/policy';
import { ToastProvider } from '../state/ToastContext';
import { SitesPage } from './SitesPage';
import { jsonResponse as json } from '../test/http';

const fetchMock = vi.fn();

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter>
          <SitesPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

const sites: Site[] = [
  {
    id: 'site_shop',
    name: 'shop.example',
    active_revision: 3,
    config_sha256: 'a'.repeat(64),
    mode: 'enforce',
    fail_mode: 'open',
    block_level: 'high',
    host: 'shop.example',
    url: 'http://shop.example:8080',
    created_at: '2026-12-15T09:00:00Z',
    updated_at: '2026-12-15T10:00:00Z',
  },
  {
    id: 'site_api',
    name: 'api.example',
    active_revision: 1,
    config_sha256: 'b'.repeat(64),
    mode: 'observe',
    fail_mode: 'open',
    block_level: 'medium',
    host: 'api.example',
    url: 'https://api.example',
    created_at: '2026-12-15T09:00:00Z',
    updated_at: '2026-12-15T09:30:00Z',
  },
];

beforeEach(() => {
  fetchMock.mockReset();
});

describe('SitesPage', () => {
  it('lists sites with readable active versions and edit links', async () => {
    fetchMock.mockResolvedValueOnce(json(sites));
    renderPage();

    const table = await screen.findByRole('region', { name: '防护站点表格' });
    expect(within(table).getByText('shop.example')).toBeInTheDocument();
    expect(within(table).getByText('api.example')).toBeInTheDocument();
    expect(within(table).getAllByText(/已生效 · 版本/)).toHaveLength(2);
    expect(within(table).getByText('已生效 · 版本 3')).toBeInTheDocument();
    expect(within(table).getByLabelText('切换 shop.example 的防护模式'))
      .toHaveValue('enforce');
    expect(within(table).getByLabelText('切换 api.example 的防护模式'))
      .toHaveValue('observe');
    const shopLink = within(table).getByRole('link', { name: /http:\/\/shop\.example:8080/ });
    expect(shopLink).toHaveAttribute('href', 'http://shop.example:8080');
    expect(shopLink).toHaveAttribute('target', '_blank');
    expect(shopLink).toHaveAttribute('rel', 'noopener noreferrer');
    const apiLink = within(table).getByRole('link', { name: /https:\/\/api\.example/ });
    expect(apiLink).toHaveAttribute('href', 'https://api.example');
    expect(apiLink).toHaveAttribute('target', '_blank');
    expect(within(table).getAllByRole('link', { name: '编辑配置' })[0])
      .toHaveAttribute('href', '/sites/site_shop');
    expect(screen.getByRole('link', { name: /新建防护站点/ }))
      .toHaveAttribute('href', '/sites/new');
  });

  it('shows the two-step empty state with listener and new-site actions', async () => {
    fetchMock.mockResolvedValueOnce(json([]));
    renderPage();

    expect(await screen.findByText('还没有防护站点')).toBeInTheDocument();
    expect(screen.getByText(/先添加监听器，再创建防护站点/)).toBeInTheDocument();
    expect(screen.getAllByRole('link', { name: '添加监听器' })[0])
      .toHaveAttribute('href', '/listeners');
    expect(screen.getAllByRole('link', { name: /新建防护站点/ })[0])
      .toHaveAttribute('href', '/sites/new');
  });

  it('switches the protection mode directly from the site list', async () => {
    const detail: SiteDetail = {
      ...sites[0],
      host: 'shop.example',
      upstream_host: 'origin.shop.example',
      custom_config: 'client_max_body_size 2m;',
      listener_ids: ['listener_http'],
      upstream: {
        algorithm: 'round_robin',
        servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
      },
      policy: { ...defaultPolicyDocument(), mode: 'enforce' },
    };
    const updated: SiteDetail = {
      ...detail,
      active_revision: 4,
      policy: { ...detail.policy, mode: 'observe' },
      updated_at: '2026-12-15T10:05:00Z',
    };
    let putBody: unknown = null;
    let currentSites = sites;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/sites' && method === 'GET') return json(currentSites);
      if (url === '/api/v1/sites/site_shop' && method === 'GET') {
        return json(detail, 200, { ETag: '"shop-etag"' });
      }
      if (url === '/api/v1/sites/site_shop' && method === 'PUT') {
        putBody = JSON.parse(String(init?.body)) as unknown;
        currentSites = currentSites.map((site) => (
          site.id === 'site_shop'
            ? {
                ...site,
                mode: updated.policy.mode,
                active_revision: updated.active_revision,
                config_sha256: updated.config_sha256,
                updated_at: updated.updated_at,
              }
            : site
        ));
        return json(updated, 200, { ETag: '"next-etag"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const select = await screen.findByLabelText('切换 shop.example 的防护模式');
    fireEvent.change(select, { target: { value: 'observe' } });

    await waitFor(() => {
      expect(screen.getByLabelText('切换 shop.example 的防护模式')).toHaveValue('observe');
    });
    expect(screen.getByLabelText('切换 shop.example 的防护模式')).not.toBeDisabled();
    expect(await screen.findByText(/防护模式已切换/)).toBeInTheDocument();
    const captured = putBody as Record<string, unknown> | null;
    expect(captured?.policy).toMatchObject({ mode: 'observe' });
    expect(captured?.upstream_host).toBe('origin.shop.example');
    expect(captured?.custom_config).toBe('client_max_body_size 2m;');
    expect(captured).not.toHaveProperty('name');
  });

  it('deletes a site after confirmation using the refreshed ETag', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const detail: SiteDetail = {
      ...sites[0],
      host: 'shop.example',
      listener_ids: ['listener_http'],
      upstream: {
        algorithm: 'round_robin',
        servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
      },
      policy: defaultPolicyDocument(),
    };
    let currentSites = sites;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/sites' && method === 'GET') return json(currentSites);
      if (url === '/api/v1/sites/site_shop' && method === 'GET') {
        return json(detail, 200, { ETag: '"shop-etag"' });
      }
      if (url === '/api/v1/sites/site_shop' && method === 'DELETE') {
        currentSites = currentSites.filter((site) => site.id !== 'site_shop');
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '防护站点表格' });
    fireEvent.click(within(table).getAllByRole('button', { name: /删除/ })[0]);

    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([, init]) =>
        (init as RequestInit | undefined)?.method === 'DELETE',
      )).toBe(true);
    });
    const deleteCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'DELETE',
    );
    expect(new Headers((deleteCall?.[1] as RequestInit).headers).get('if-match'))
      .toBe('"shop-etag"');
    expect(await screen.findByText(/防护站点已删除/)).toBeInTheDocument();
    await waitFor(() => {
      const refreshed = screen.getByRole('region', { name: '防护站点表格' });
      expect(within(refreshed).queryByText('shop.example')).not.toBeInTheDocument();
      expect(within(refreshed).getByText('api.example')).toBeInTheDocument();
    });
  });
});
