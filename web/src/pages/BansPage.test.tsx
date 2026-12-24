import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { ActiveBanList, BanPolicy, BanRule, Site } from '../api/types';
import { ToastProvider } from '../state/ToastContext';
import { BansPage } from './BansPage';
import { formatDateTime } from '../lib/format';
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
          <BansPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

const sites: Site[] = [{
  id: 'site_1',
  name: 'shop.example',
  active_revision: 1,
  config_sha256: 'a'.repeat(64),
  mode: 'enforce',
  fail_mode: 'open',
  block_level: 'high',
  host: 'shop.example',
  url: 'http://shop.example',
  created_at: '2026-12-19T00:00:00Z',
  updated_at: '2026-12-19T00:00:00Z',
}];

const manualRules: BanRule[] = [
  {
    id: 'ban_1',
    scope: 'site',
    site_id: 'site_1',
    cidr: '203.0.113.7',
    note: 'office',
    enabled: true,
    expires_at: null,
    created_at: '2026-12-19T01:00:00Z',
    updated_at: '2026-12-19T01:00:00Z',
    expired: false,
  },
  {
    id: 'ban_2',
    scope: 'global',
    cidr: '192.0.2.0/24',
    note: '',
    enabled: true,
    expires_at: '2026-01-01T00:00:00Z',
    created_at: '2026-12-18T01:00:00Z',
    updated_at: '2026-12-18T01:00:00Z',
    expired: true,
  },
];

const activeBans: ActiveBanList = {
  manual: [],
  auto: [
    {
      scope: 'site',
      site_id: 'site_1',
      ip: '198.51.100.5',
      family: 4,
      daily_ban_count: 2,
      tier_index: 1,
      ban_started_at: '2026-12-19T03:30:00Z',
      ban_started_unix: 1797651000,
      ban_until: '2026-12-19T04:15:00Z',
      ban_until_unix: 1797610500,
      remaining_seconds: 7265,
      active: true,
    },
    {
      scope: 'global',
      ip: '2001:db8::5',
      family: 6,
      daily_ban_count: 1,
      tier_index: 0,
      ban_started_at: '2026-12-19T02:00:00Z',
      ban_started_unix: 1797645600,
      ban_until: '2026-12-19T03:00:00Z',
      ban_until_unix: 1797601200,
      remaining_seconds: 0,
      active: false,
    },
    {
      scope: 'site',
      site_id: 'site_1',
      ip: '198.51.100.99',
      family: 4,
      daily_ban_count: 0,
      tier_index: 0,
      ban_started_at: null,
      ban_started_unix: 0,
      ban_until: null,
      ban_until_unix: 0,
      remaining_seconds: 0,
      active: false,
    },
  ],
  next_cursor: 0,
  auto_total: 1,
};

const initialPolicy: BanPolicy = {
  enabled: true,
  threshold: 10,
  window_seconds: 120,
  tiers_seconds: [300, 3600, 14400],
  ban_scope: 'site',
  updated_at: '2026-12-19T00:00:00Z',
};

function headersOf(init: RequestInit | undefined): Headers {
  return new Headers(init?.headers);
}

function installBaseFetch(overrides?: (url: string, init?: RequestInit) => Response | undefined) {
  fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? 'GET';
    const custom = overrides?.(url, init);
    if (custom) return custom;
    if (url === '/api/v1/sites' && method === 'GET') return json(sites);
    if (url === '/api/v1/bans' && method === 'GET') return json(manualRules);
    if (url === '/api/v1/bans/active?kind=auto&status=active&limit=500' && method === 'GET') {
      return json(activeBans);
    }
    if (url === '/api/v1/ban-policy' && method === 'GET') {
      return json(initialPolicy, 200, { ETag: '"policy-etag-1"' });
    }
    throw new Error(`unexpected request ${method} ${url}`);
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.restoreAllMocks();
});

describe('BansPage', () => {
  it('renders list and config tabs with manual rules and only active auto bans', async () => {
    installBaseFetch();
    renderPage();

    const manualTable = await screen.findByRole('region', { name: '手动封禁表格' });
    expect(within(manualTable).getByText('203.0.113.7')).toBeInTheDocument();
    expect(within(manualTable).getByText('shop.example')).toBeInTheDocument();
    expect(within(manualTable).getByText('office')).toBeInTheDocument();
    expect(within(manualTable).getByText('生效中')).toBeInTheDocument();
    expect(within(manualTable).getByText('已过期')).toBeInTheDocument();
    expect(within(manualTable).getByText('全部站点')).toBeInTheDocument();
    const manualRow = within(manualTable).getByText('203.0.113.7').closest('tr');
    expect(manualRow).not.toBeNull();
    expect(within(manualRow!).getByText(formatDateTime(manualRules[0].created_at))).toBeInTheDocument();

    const autoTable = await screen.findByRole('region', { name: '自动封禁表格' });
    expect(within(autoTable).getByText('198.51.100.5')).toBeInTheDocument();
    expect(within(autoTable).getByText('第 2 档')).toBeInTheDocument();
    expect(within(autoTable).getByText('2 小时 1 分钟')).toBeInTheDocument();
    const autoRow = within(autoTable).getByText('198.51.100.5').closest('tr');
    expect(autoRow).not.toBeNull();
    expect(within(autoRow!).getByText(formatDateTime('2026-12-19T03:30:00Z'))).toBeInTheDocument();
    expect(within(autoRow!).getByText(formatDateTime('2026-12-19T04:15:00Z'))).toBeInTheDocument();
    expect(within(autoTable).queryByText('2001:db8::5')).not.toBeInTheDocument();
    expect(within(autoTable).queryByText('198.51.100.99')).not.toBeInTheDocument();
    expect(screen.queryByText('1970/01/01 08:00:00 GMT+8')).not.toBeInTheDocument();
    const autoUnban = within(autoTable).getAllByRole('button', { name: /解封/ });
    expect(autoUnban).toHaveLength(1);
    expect(autoUnban[0]).toBeEnabled();

    const listTab = screen.getByRole('tab', { name: '封禁列表' });
    const configTab = screen.getByRole('tab', { name: '封禁配置' });
    expect(listTab).toHaveAttribute('aria-selected', 'true');
    fireEvent.click(configTab);

    const toggle = await screen.findByRole('switch', { name: '启用自动封禁' });
    expect(toggle).toBeChecked();
    expect(configTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByLabelText('统计阈值（次）')).toHaveValue(10);
    expect(screen.getByLabelText('统计窗口（秒）')).toHaveValue(120);
    expect(screen.getByLabelText('封禁作用域')).toHaveValue('site');
    expect(screen.getByLabelText('第 1 档时长（秒）')).toHaveValue(300);
    expect(screen.getByLabelText('第 2 档时长（秒）')).toHaveValue(3600);
    expect(screen.getByLabelText('第 3 档时长（秒）')).toHaveValue(14400);
    expect(screen.getByText(/CC 触发限额只拦截，不参与自动封禁计数/)).toBeInTheDocument();
  });

  it('validates then creates a manual site ban and reloads the list', async () => {
    const created: BanRule = {
      id: 'ban_new',
      scope: 'site',
      site_id: 'site_1',
      cidr: '203.0.113.9',
      note: 'new office',
      enabled: true,
      expires_at: null,
      created_at: '2026-12-19T04:00:00Z',
      updated_at: '2026-12-19T04:00:00Z',
    };
    let postBody: unknown = null;
    let manualReloads = 0;
    installBaseFetch((url, init) => {
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/bans' && method === 'GET') {
        manualReloads += 1;
        return json(manualRules);
      }
      if (url === '/api/v1/bans' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as unknown;
        return json(created, 201, { ETag: '"ban-new-etag"' });
      }
      return undefined;
    });
    renderPage();
    await screen.findByRole('region', { name: '手动封禁表格' });

    fireEvent.click(screen.getByRole('button', { name: /添加封禁 IP/ }));
    fireEvent.click(screen.getByRole('button', { name: '添加封禁' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('请输入要封禁的 IP 或 CIDR。');
    expect(postBody).toBeNull();

    fireEvent.change(screen.getByLabelText(/站点/), { target: { value: 'site_1' } });
    fireEvent.change(screen.getByLabelText(/IP \/ CIDR/), { target: { value: '203.0.113.9' } });
    fireEvent.change(screen.getByLabelText('封禁时长'), { target: { value: 'permanent' } });
    fireEvent.change(screen.getByLabelText('备注'), { target: { value: 'new office' } });
    fireEvent.click(screen.getByRole('button', { name: '添加封禁' }));

    expect(await screen.findByText('封禁已生效')).toBeInTheDocument();
    expect(postBody).toEqual({
      scope: 'site',
      site_id: 'site_1',
      cidr: '203.0.113.9',
      note: 'new office',
      enabled: true,
      expires_at: null,
    });
    const postCall = fetchMock.mock.calls.find(
      ([input, init]) => String(input) === '/api/v1/bans' && (init as RequestInit).method === 'POST',
    );
    expect(headersOf(postCall?.[1] as RequestInit).get('content-type')).toBe('application/json');
    await waitFor(() => expect(manualReloads).toBeGreaterThanOrEqual(2));
  });

  it('unbans manual and automatic entries with confirmation and refreshed ETags', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let deleteETag: string | null = null;
    let unbanBody: unknown = null;
    installBaseFetch((url, init) => {
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/bans/ban_1' && method === 'GET') {
        return json(manualRules[0], 200, { ETag: '"ban-1-etag"' });
      }
      if (url === '/api/v1/bans/ban_1' && method === 'DELETE') {
        deleteETag = headersOf(init).get('if-match');
        return new Response(null, { status: 204 });
      }
      if (url === '/api/v1/bans/active/unban' && method === 'POST') {
        unbanBody = JSON.parse(String(init?.body)) as unknown;
        return new Response(null, { status: 204 });
      }
      return undefined;
    });
    renderPage();
    const manualTable = await screen.findByRole('region', { name: '手动封禁表格' });
    fireEvent.click(within(manualTable).getAllByRole('button', { name: /解封/ })[0]);

    expect(await screen.findByText('已解封手动封禁')).toBeInTheDocument();
    expect(confirmSpy).toHaveBeenCalledWith('确定解封 203.0.113.7？');
    expect(deleteETag).toBe('"ban-1-etag"');

    const autoTable = await screen.findByRole('region', { name: '自动封禁表格' });
    const autoButtons = within(autoTable).getAllByRole('button', { name: /解封/ });
    expect(autoButtons).toHaveLength(1);
    fireEvent.click(autoButtons[0]);
    expect(await screen.findByText('已解除自动封禁')).toBeInTheDocument();
    expect(unbanBody).toEqual({
      scope: 'site',
      site_id: 'site_1',
      ip: '198.51.100.5',
    });
    expect(confirmSpy).toHaveBeenCalledWith('确定解除自动封禁 198.51.100.5？');
  });

  it('validates and saves the global ban policy with its ETag', async () => {
    let putBody: unknown = null;
    let putETag: string | null = null;
    let policy = initialPolicy;
    installBaseFetch((url, init) => {
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/ban-policy' && method === 'GET') {
        return json(policy, 200, { ETag: '"policy-etag-1"' });
      }
      if (url === '/api/v1/ban-policy' && method === 'PUT') {
        putBody = JSON.parse(String(init?.body)) as unknown;
        putETag = headersOf(init).get('if-match');
        policy = {
          ...(putBody as BanPolicy),
          updated_at: '2026-12-19T04:05:00Z',
        };
        return json(policy, 200, { ETag: '"policy-etag-2"' });
      }
      return undefined;
    });
    renderPage();
    await screen.findByRole('region', { name: '手动封禁表格' });
    fireEvent.click(screen.getByRole('tab', { name: '封禁配置' }));

    const threshold = await screen.findByLabelText('统计阈值（次）');
    fireEvent.change(threshold, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '保存封禁配置' }));
    expect(await screen.findByText('阈值必须是 1..100000 的整数。')).toBeInTheDocument();
    expect(putBody).toBeNull();

    fireEvent.change(threshold, { target: { value: '5' } });
    fireEvent.change(screen.getByLabelText('统计窗口（秒）'), { target: { value: '60' } });
    fireEvent.change(screen.getByLabelText('封禁作用域'), { target: { value: 'global' } });
    fireEvent.click(screen.getByRole('switch', { name: '启用自动封禁' }));
    fireEvent.click(screen.getByRole('button', { name: /添加档位/ }));
    expect(screen.getByLabelText('第 4 档时长（秒）')).toHaveValue(86400);
    fireEvent.click(screen.getByRole('button', { name: '保存封禁配置' }));

    expect(await screen.findByText('封禁配置已保存')).toBeInTheDocument();
    expect(putETag).toBe('"policy-etag-1"');
    expect(putBody).toEqual({
      enabled: false,
      threshold: 5,
      window_seconds: 60,
      tiers_seconds: [300, 3600, 14400, 86400],
      ban_scope: 'global',
    });
    expect(screen.getByText(/自动封禁已关闭，仅保留拦截/)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('switch', { name: '启用自动封禁' })).not.toBeChecked();
    });
  });
});
