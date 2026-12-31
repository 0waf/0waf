import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { AuditLogEntry, AuditLogPage } from '../api/types';
import { AuditPage } from './AuditPage';
import {
  jsonResponse as json,
  problemResponse,
} from '../test/http';

const fetchMock = vi.fn();

function exportResponse(
  content: string,
  format: 'csv' | 'jsonl',
  filename = `audit-logs.${format}`,
): Response {
  return new Response(content, {
    status: 200,
    headers: {
      'content-type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson',
      'content-disposition': `attachment; filename="${filename}"`,
    },
  });
}

function readBlobText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(reader.error ?? new Error('FileReader failed'));
    reader.readAsText(blob);
  });
}

function localDateTimeInput(iso: string): string {
  const date = new Date(iso);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
    + `T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function primaryText(root: HTMLElement): string {
  const clone = root.cloneNode(true) as HTMLElement;
  clone.querySelectorAll('details.advanced-details').forEach((element) => element.remove());
  return clone.textContent ?? '';
}

function advancedText(root: HTMLElement): string {
  return Array.from(root.querySelectorAll('details.advanced-details'))
    .map((element) => element.textContent ?? '')
    .join(' ');
}

const newest: AuditLogEntry = {
  id: 102,
  ts: '2026-12-15T09:30:00.000000000Z',
  actor: 'admin',
  action: 'site.create',
  resource_type: 'site',
  resource_id: 'site_01',
  request_id: 'req_audit_1',
  client_ip: '203.0.113.5',
  user_agent: 'AuditBrowser/1.0',
  result: 'success',
  error_code: '',
  before_hash: '',
  after_hash: 'sha256:after123',
  detail: {
    http_method: 'POST',
    http_path: '/api/v1/sites',
    name: 'shop',
  },
};

const older: AuditLogEntry = {
  id: 101,
  ts: '2026-12-15T09:20:00.000000000Z',
  actor: 'anonymous',
  action: 'auth.login',
  resource_type: 'session',
  resource_id: '',
  request_id: 'req_audit_2',
  client_ip: '198.51.100.7',
  user_agent: 'curl/8.4.0',
  result: 'failure',
  error_code: 'invalid_credentials',
  before_hash: '',
  after_hash: '',
  detail: {
    password: '[REDACTED]',
    locked: false,
  },
};

const oldest: AuditLogEntry = {
  id: 100,
  ts: '2026-12-15T09:10:00.000000000Z',
  actor: 'admin',
  action: 'listener.update',
  resource_type: 'listener',
  resource_id: 'listener_01',
  request_id: 'req_audit_3',
  client_ip: '203.0.113.5',
  user_agent: 'AuditBrowser/1.0',
  result: 'success',
  error_code: '',
  before_hash: 'sha256:before',
  after_hash: 'sha256:after',
  detail: { http_method: 'PATCH', http_path: '/api/v1/listeners/listener_01' },
};

function renderAudit(entry = '/audit') {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <Routes>
          <Route path="/audit" element={<AuditPage />} />
        </Routes>
      </MemoryRouter>
    </ApiProvider>,
  );
}

function requestedUrls(): URL[] {
  return fetchMock.mock.calls.map(
    ([input]) => new URL(String(input), 'http://localhost'),
  );
}

function auditTable(): HTMLElement | null {
  return screen.queryByRole('region', { name: '审计记录表格' });
}

async function findAuditCell(text: string): Promise<HTMLElement> {
  const table = await screen.findByRole('region', { name: '审计记录表格' });
  return within(table).findByText(text);
}

function getAuditCell(text: string): HTMLElement {
  const table = auditTable();
  if (!table) throw new Error('audit table is not rendered');
  return within(table).getByText(text);
}

function queryAuditCell(text: string): HTMLElement | null {
  const table = auditTable();
  return table ? within(table).queryByText(text) : null;
}

function expectReadOnlyControls() {
  const labels = [
    ...screen.queryAllByRole('button').map((button) => button.textContent ?? ''),
    ...screen.queryAllByRole('link').map((link) => link.textContent ?? ''),
  ];
  for (const label of labels) {
    const trimmed = label.trim();
    if (trimmed === '导出 CSV' || trimmed === '导出 JSONL') continue;
    expect(label).not.toMatch(/修改|删除|导出|创建|编辑|保存|发布|重放/);
  }
  for (const [, init] of fetchMock.mock.calls) {
    expect((init as RequestInit | undefined)?.method ?? 'GET').toBe('GET');
  }
}

const originalCreateObjectURL = URL.createObjectURL;
const originalRevokeObjectURL = URL.revokeObjectURL;
let createdBlobs: Blob[] = [];
let clickedAnchors: HTMLAnchorElement[] = [];
let clickSpy: MockInstance;

beforeEach(() => {
  fetchMock.mockReset();
  createdBlobs = [];
  clickedAnchors = [];
  URL.createObjectURL = vi.fn((blob: Blob) => {
    createdBlobs.push(blob);
    return 'blob:audit-export';
  });
  URL.revokeObjectURL = vi.fn();
  clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(
    function (this: HTMLAnchorElement) {
      clickedAnchors.push(this);
    },
  );
});

afterEach(() => {
  clickSpy.mockRestore();
  if (originalCreateObjectURL === undefined) {
    delete (URL as unknown as Record<string, unknown>).createObjectURL;
  } else {
    URL.createObjectURL = originalCreateObjectURL;
  }
  if (originalRevokeObjectURL === undefined) {
    delete (URL as unknown as Record<string, unknown>).revokeObjectURL;
  } else {
    URL.revokeObjectURL = originalRevokeObjectURL;
  }
});

describe('audit log page with injected fetch', () => {
  it('shows the total matching count and keeps read actions in the records title bar', async () => {
    fetchMock.mockResolvedValueOnce(json({
      audit_logs: [newest],
      total: 321,
      has_more: true,
      next_cursor: 'cursor_audit_2',
    } satisfies AuditLogPage));

    renderAudit();
    await screen.findByRole('region', { name: '审计记录表格' });
    expect(screen.getByText('共 321 条记录')).toBeInTheDocument();
    expect(document.querySelector('.page-head')).toBeNull();
    const records = screen.getByRole('heading', { name: '审计记录' })
      .closest('section') as HTMLElement;
    const panelHead = records.querySelector('.panel-head') as HTMLElement;
    expect(within(panelHead).getByRole('link', { name: '系统状态' })).toHaveAttribute(
      'href',
      '/system',
    );
    expect(within(panelHead).getByRole('button', { name: '刷新' })).toBeInTheDocument();
  });

  it('lists audit entries with Chinese labels, hides raw identifiers from primary views, and exposes the raw audit record on demand', async () => {
    fetchMock.mockResolvedValueOnce(json({
      audit_logs: [newest, older],
      has_more: false,
    } satisfies AuditLogPage));

    const { container } = renderAudit();

    const table = await screen.findByRole('region', { name: '审计记录表格' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('创建站点');
    expect(rows[0]).toHaveTextContent('admin');
    expect(rows[0]).toHaveTextContent('站点');
    expect(rows[0]).toHaveTextContent('shop');
    expect(rows[0]).toHaveTextContent('成功');
    expect(rows[0]).toHaveTextContent('203.0.113.5');
    expect(rows[1]).toHaveTextContent('管理员登录');
    expect(rows[1]).toHaveTextContent('anonymous');
    expect(rows[1]).toHaveTextContent('会话');
    expect(rows[1]).toHaveTextContent('失败');
    expect(rows[1]).toHaveTextContent('用户名或密码错误');
    expect(rows[1]).toHaveTextContent('198.51.100.7');

    const tableText = table.textContent ?? '';
    for (const forbidden of [
      'site.create',
      'auth.login',
      'req_audit_1',
      'req_audit_2',
      'site_01',
      '#102',
      'invalid_credentials',
      'success',
      'failure',
      '2026-12-15T09:30:00.000000000Z',
    ]) {
      expect(tableText).not.toContain(forbidden);
    }
    expect(primaryText(container)).not.toMatch(/append-only|脱敏|GET \/|HTTP /);
    expectReadOnlyControls();

    fireEvent.click(screen.getByRole('button', { name: '查看创建站点详情' }));
    const detailSection = screen
      .getByRole('heading', { name: '审计记录详情' })
      .closest('section') as HTMLElement;
    expect(detailSection).toBeTruthy();
    const drawer = screen.getByRole('dialog', { name: '审计记录详情' });
    expect(drawer).toContainElement(detailSection);
    expect(within(detailSection).getByText('admin')).toBeInTheDocument();
    expect(within(detailSection).getByText('创建站点')).toBeInTheDocument();
    expect(within(detailSection).getByText('站点')).toBeInTheDocument();
    expect(within(detailSection).getByText('shop')).toBeInTheDocument();
    expect(within(detailSection).getByText('成功')).toBeInTheDocument();
    expect(within(detailSection).getByText('203.0.113.5')).toBeInTheDocument();

    const detailPrimary = primaryText(detailSection);
    for (const forbidden of [
      'site_01',
      'req_audit_1',
      'sha256:after123',
      'AuditBrowser/1.0',
      'http_method',
      '/api/v1/sites',
      'site.create',
    ]) {
      expect(detailPrimary).not.toContain(forbidden);
    }

    const detailAdvanced = detailSection.querySelector('details.advanced-details') as HTMLElement;
    expect(detailAdvanced).not.toBeNull();
    expect(within(detailSection).getByText('原始审计记录')).toBeInTheDocument();
    expect(detailAdvanced).toHaveTextContent('102');
    expect(detailAdvanced).toHaveTextContent('req_audit_1');
    expect(detailAdvanced).toHaveTextContent('site_01');
    expect(detailAdvanced).toHaveTextContent('AuditBrowser/1.0');
    expect(detailAdvanced).toHaveTextContent('sha256:after123');
    const detailJson = within(detailAdvanced).getByTestId('audit-detail-json');
    expect(detailJson).toHaveTextContent('"http_method": "POST"');
    expect(detailJson).toHaveTextContent('"/api/v1/sites"');

    fireEvent.click(screen.getByRole('button', { name: '查看管理员登录详情' }));
    const updatedDetail = screen
      .getByRole('heading', { name: '审计记录详情' })
      .closest('section') as HTMLElement;
    expect(within(updatedDetail).getByText('anonymous')).toBeInTheDocument();
    expect(within(updatedDetail).getByText('管理员登录')).toBeInTheDocument();
    expect(within(updatedDetail).getByText('失败')).toBeInTheDocument();
    expect(within(updatedDetail).getByText('用户名或密码错误')).toBeInTheDocument();
    expect(within(updatedDetail).getByText('198.51.100.7')).toBeInTheDocument();
    expect(primaryText(updatedDetail)).not.toContain('invalid_credentials');
    expect(primaryText(updatedDetail)).not.toContain('[REDACTED]');
    const updatedAdvanced = updatedDetail.querySelector('details.advanced-details') as HTMLElement;
    expect(updatedAdvanced).toHaveTextContent('101');
    expect(updatedAdvanced).toHaveTextContent('curl/8.4.0');
    expect(updatedAdvanced).toHaveTextContent('invalid_credentials');
    expect(within(updatedAdvanced).getByTestId('audit-detail-json'))
      .toHaveTextContent('"[REDACTED]"');

    fireEvent.click(screen.getByRole('button', { name: '关闭详情' }));
    expect(screen.queryByRole('heading', { name: '审计记录详情' })).not.toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: '审计记录详情' })).not.toBeInTheDocument();
  });

  it('applies all filters and clears back to the unfiltered query', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.searchParams.get('action') === 'site.create') {
        return json({ audit_logs: [older], has_more: false } satisfies AuditLogPage);
      }
      return json({ audit_logs: [newest], has_more: false } satisfies AuditLogPage);
    });

    renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    expect(within(screen.getByLabelText('操作')).getByRole('option', {
      name: '创建站点',
    })).toBeInTheDocument();
    expect(within(screen.getByLabelText('资源类型')).getByRole('option', {
      name: '站点',
    })).toBeInTheDocument();
    expect(within(screen.getByLabelText('每页')).getAllByRole('option')
      .map((option) => option.textContent)).toEqual([
      '20 条',
      '50 条',
      '100 条',
      '200 条',
    ]);
    expect(screen.queryByLabelText('开始时间')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('操作'), {
      target: { value: 'site.create' },
    });
    fireEvent.change(screen.getByLabelText('资源类型'), {
      target: { value: 'site' },
    });
    fireEvent.change(screen.getByLabelText('操作人'), {
      target: { value: 'admin' },
    });
    fireEvent.change(screen.getByLabelText('时间'), {
      target: { value: 'custom' },
    });
    expect(screen.getByLabelText('开始时间')).toHaveAttribute('type', 'datetime-local');
    fireEvent.change(screen.getByLabelText('开始时间'), {
      target: { value: localDateTimeInput('2026-12-15T00:00:00Z') },
    });
    fireEvent.change(screen.getByLabelText('结束时间'), {
      target: { value: localDateTimeInput('2026-12-15T23:59:59Z') },
    });
    fireEvent.change(screen.getByLabelText('每页'), {
      target: { value: '20' },
    });
    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));

    expect(await findAuditCell('管理员登录')).toBeInTheDocument();
    await waitFor(() => {
      expect(queryAuditCell('创建站点')).not.toBeInTheDocument();
    });
    expect(screen.getByText(/已应用 6 个筛选条件/)).toBeInTheDocument();

    const filtered = requestedUrls().find((url) => url.searchParams.get('action') === 'site.create');
    expect(filtered?.pathname).toBe('/api/v1/audit-logs');
    expect(filtered?.searchParams.get('resource_type')).toBe('site');
    expect(filtered?.searchParams.get('actor')).toBe('admin');
    expect(filtered?.searchParams.get('from')).toBe('2026-12-15T00:00:00Z');
    expect(filtered?.searchParams.get('to')).toBe('2026-12-15T23:59:59Z');
    expect(filtered?.searchParams.get('limit')).toBe('20');
    expect(filtered?.searchParams.has('cursor')).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: '清空筛选' }));
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    await waitFor(() => {
      const latest = requestedUrls().at(-1);
      expect(latest?.pathname).toBe('/api/v1/audit-logs');
      expect(latest?.search).toBe('');
    });
    expect(queryAuditCell('管理员登录')).not.toBeInTheDocument();
  });

  it('applies a relative audit time range and keeps the selected preset', async () => {
    fetchMock.mockImplementation(async () => json({
      audit_logs: [newest],
      has_more: false,
    } satisfies AuditLogPage));

    renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('时间'), {
      target: { value: '24h' },
    });
    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));

    await waitFor(() => {
      const latest = requestedUrls().at(-1);
      const from = Date.parse(latest?.searchParams.get('from') ?? '');
      const to = Date.parse(latest?.searchParams.get('to') ?? '');
      expect(Number.isNaN(from)).toBe(false);
      expect(Number.isNaN(to)).toBe(false);
      expect(to - from).toBe(24 * 60 * 60 * 1000);
    });
    expect(screen.getByLabelText('时间')).toHaveValue('24h');
  });

  it('bounds page size choices and surfaces a server 400 for invalid persisted limits without HTTP copy', async () => {
    fetchMock.mockResolvedValueOnce(json({ audit_logs: [newest], has_more: false }));
    const first = renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    expect(within(screen.getByLabelText('每页')).getAllByRole('option')
      .map((option) => option.getAttribute('value'))).toEqual(['20', '50', '100', '200']);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    first.unmount();

    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(
      problemResponse(400, 'Bad Request', 'limit must be between 1 and 200'),
    );
    const zeroLimit = renderAudit('/audit?limit=0');
    expect(await screen.findByText('填写内容有误')).toBeInTheDocument();
    const zeroContainer = zeroLimit.container;
    expect(primaryText(zeroContainer)).not.toMatch(/HTTP 400|Bad Request/);
    expect(advancedText(zeroContainer)).toContain('limit must be between 1 and 200');
    expect(screen.queryByRole('region', { name: '审计记录表格' })).not.toBeInTheDocument();
    expect(requestedUrls()[0].searchParams.get('limit')).toBe('0');
    zeroLimit.unmount();

    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(
      problemResponse(400, 'Bad Request', 'limit must be an integer between 1 and 200'),
    );
    const textLimit = renderAudit('/audit?limit=abc');
    expect(await screen.findByText('填写内容有误')).toBeInTheDocument();
    expect(requestedUrls()[0].searchParams.get('limit')).toBe('NaN');
    textLimit.unmount();
  });

  it('paginates newest-first with next_cursor and returns to the previous page', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.searchParams.get('cursor') === 'audit_cursor_2') {
        return json({ audit_logs: [oldest], has_more: false } satisfies AuditLogPage);
      }
      return json({
        audit_logs: [newest, older],
        next_cursor: 'audit_cursor_2',
        has_more: true,
      } satisfies AuditLogPage);
    });

    renderAudit();
    const initialTable = await screen.findByRole('region', { name: '审计记录表格' });
    const initialRows = within(initialTable).getAllByRole('row').slice(1);
    expect(initialRows[0]).toHaveTextContent('创建站点');
    expect(initialRows[1]).toHaveTextContent('管理员登录');
    expect(screen.getByText(/还有更多审计记录/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    expect(await findAuditCell('修改监听器')).toBeInTheDocument();
    expect(queryAuditCell('创建站点')).not.toBeInTheDocument();
    const cursorCall = requestedUrls().find(
      (url) => url.searchParams.get('cursor') === 'audit_cursor_2',
    );
    expect(cursorCall?.pathname).toBe('/api/v1/audit-logs');
    expect(screen.getByRole('button', { name: '下一页' })).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: '上一页' }));
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    expect(getAuditCell('管理员登录')).toBeInTheDocument();
    expect(queryAuditCell('修改监听器')).not.toBeInTheDocument();
    await waitFor(() => {
      const latest = requestedUrls().at(-1);
      expect(latest?.pathname).toBe('/api/v1/audit-logs');
      expect(latest?.searchParams.has('cursor')).toBe(false);
    });
  });

  it('clears the selected detail when paginating or changing applied filters', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.searchParams.get('cursor') === 'audit_cursor_2') {
        return json({ audit_logs: [oldest], has_more: false } satisfies AuditLogPage);
      }
      if (url.searchParams.get('action') === 'site.create') {
        return json({ audit_logs: [newest], has_more: false } satisfies AuditLogPage);
      }
      return json({
        audit_logs: [newest, older],
        next_cursor: 'audit_cursor_2',
        has_more: true,
      } satisfies AuditLogPage);
    });

    renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '查看创建站点详情' }));
    expect(screen.getByRole('heading', { name: '审计记录详情' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    expect(await findAuditCell('修改监听器')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: '审计记录详情' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '上一页' }));
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '查看创建站点详情' }));
    expect(screen.getByRole('heading', { name: '审计记录详情' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('操作'), { target: { value: 'site.create' } });
    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));
    await waitFor(() => {
      expect(screen.queryByRole('heading', { name: '审计记录详情' })).not.toBeInTheDocument();
    });
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '查看创建站点详情' }));
    expect(screen.getByRole('heading', { name: '审计记录详情' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '清空筛选' }));
    await waitFor(() => {
      expect(screen.queryByRole('heading', { name: '审计记录详情' })).not.toBeInTheDocument();
    });
    expect(await findAuditCell('管理员登录')).toBeInTheDocument();
  });

  it('shows distinct empty states for no records and for filters with no matches', async () => {
    fetchMock.mockResolvedValueOnce(json({ audit_logs: [], has_more: false }));
    const first = renderAudit();
    expect(await screen.findByText('还没有审计记录')).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: '审计记录表格' })).not.toBeInTheDocument();
    first.unmount();

    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce(json({ audit_logs: [], has_more: false }));
    renderAudit('/audit?action=site.create');
    expect(await screen.findByText('没有匹配的审计记录')).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: '清空筛选' }).length).toBeGreaterThan(0);
  });

  it('shows a friendly unavailable state when audit storage returns 503', async () => {
    fetchMock.mockResolvedValueOnce(
      problemResponse(503, 'Service Unavailable', 'audit log is unavailable'),
    );

    const { container } = renderAudit();

    expect(await screen.findByText('服务暂时不可用')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 503|append-only|不会回退/);
    expect(advancedText(container)).toContain('audit log is unavailable');
    expect(screen.queryByRole('region', { name: '审计记录表格' })).not.toBeInTheDocument();
  });

  it('surfaces invalid query problems without HTTP codes or invented records', async () => {
    fetchMock.mockResolvedValueOnce(
      problemResponse(400, 'Bad Request', 'from must be an RFC3339 timestamp'),
    );

    const { container } = renderAudit('/audit?from=yesterday');

    expect(await screen.findByText('填写内容有误')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 400|Bad Request/);
    expect(advancedText(container)).toContain('from must be an RFC3339 timestamp');
    expect(screen.queryByRole('region', { name: '审计记录表格' })).not.toBeInTheDocument();
    expect(requestedUrls()[0].searchParams.get('from')).toBe('yesterday');
  });

  it('exports currently applied filters as CSV with the bounded default limit and triggers a download', async () => {
    const csv = 'id,ts,action\n102,2026-12-15T09:30:00.000000000Z,site.create\n';
    fetchMock
      .mockResolvedValueOnce(json({
        audit_logs: [newest, older],
        has_more: false,
      } satisfies AuditLogPage))
      .mockResolvedValueOnce(exportResponse(csv, 'csv'));

    const { container } = renderAudit(
      '/audit?action=site.create&resource_type=site&actor=admin'
        + '&from=2026-12-15T00:00:00Z&to=2026-12-15T23:59:59Z'
        + '&limit=25&cursor=audit_cursor_2',
    );
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/audit\.export|append-only|detail JSON/);

    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));

    expect(await screen.findByText(/已导出 CSV/)).toBeInTheDocument();
    const exportCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input), 'http://localhost').pathname === '/api/v1/audit-logs/export',
    );
    expect(exportCall).toBeDefined();
    const exportUrl = new URL(String(exportCall![0]), 'http://localhost');
    expect(exportUrl.searchParams.get('format')).toBe('csv');
    expect(exportUrl.searchParams.get('action')).toBe('site.create');
    expect(exportUrl.searchParams.get('resource_type')).toBe('site');
    expect(exportUrl.searchParams.get('actor')).toBe('admin');
    expect(exportUrl.searchParams.get('from')).toBe('2026-12-15T00:00:00Z');
    expect(exportUrl.searchParams.get('to')).toBe('2026-12-15T23:59:59Z');
    expect(exportUrl.searchParams.get('limit')).toBe('1000');
    expect(exportUrl.searchParams.has('cursor')).toBe(false);

    const exportInit = exportCall![1] as RequestInit;
    expect(exportInit.method ?? 'GET').toBe('GET');
    expect(exportInit.credentials).toBe('same-origin');
    expect(new Headers(exportInit.headers).get('accept')).toBe('text/csv');

    expect(createdBlobs).toHaveLength(1);
    expect(createdBlobs[0].type).toBe('text/csv; charset=utf-8');
    await expect(readBlobText(createdBlobs[0])).resolves.toBe(csv);
    expect(clickedAnchors).toHaveLength(1);
    expect(clickedAnchors[0].download).toBe('audit-logs.csv');
    expect(clickedAnchors[0].href).toBe('blob:audit-export');
    await waitFor(() => {
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:audit-export');
    });
    expect(document.querySelector('a[download]')).toBeNull();

    expect(getAuditCell('创建站点')).toBeInTheDocument();
    expect(getAuditCell('管理员登录')).toBeInTheDocument();
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/audit-logs'),
    ).toHaveLength(1);
  });

  it('exports JSONL with a custom bounded limit and uses the server-provided filename', async () => {
    const jsonl = '{"id":101,"action":"auth.login"}\n';
    fetchMock
      .mockResolvedValueOnce(json({ audit_logs: [older], has_more: false } satisfies AuditLogPage))
      .mockResolvedValueOnce(exportResponse(jsonl, 'jsonl'));

    renderAudit('/audit?action=auth.login&actor=anonymous');
    expect(await findAuditCell('管理员登录')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('导出条数'), {
      target: { value: '2500' },
    });
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));

    expect(await screen.findByText(/已导出 JSONL/)).toBeInTheDocument();
    const exportCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input), 'http://localhost').pathname === '/api/v1/audit-logs/export',
    );
    expect(exportCall).toBeDefined();
    const exportUrl = new URL(String(exportCall![0]), 'http://localhost');
    expect(exportUrl.searchParams.get('format')).toBe('jsonl');
    expect(exportUrl.searchParams.get('action')).toBe('auth.login');
    expect(exportUrl.searchParams.get('actor')).toBe('anonymous');
    expect(exportUrl.searchParams.get('limit')).toBe('2500');
    const exportInit = exportCall![1] as RequestInit;
    expect(new Headers(exportInit.headers).get('accept')).toBe('application/x-ndjson');

    expect(createdBlobs).toHaveLength(1);
    expect(createdBlobs[0].type).toBe('application/x-ndjson');
    await expect(readBlobText(createdBlobs[0])).resolves.toBe(jsonl);
    expect(clickedAnchors).toHaveLength(1);
    expect(clickedAnchors[0].download).toBe('audit-logs.jsonl');
    await waitFor(() => {
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:audit-export');
    });
  });

  it('bounds the export limit and reports export problems without changing the list state', async () => {
    fetchMock.mockResolvedValueOnce(
      json({ audit_logs: [newest, older], has_more: false } satisfies AuditLogPage),
    );

    const { container } = renderAudit('/audit?action=site.create');
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    const listCallCount = requestedUrls()
      .filter((url) => url.pathname === '/api/v1/audit-logs')
      .length;

    fireEvent.change(screen.getByLabelText('导出条数'), {
      target: { value: '10001' },
    });
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(screen.getByText('导出条数必须是 1–10000 之间的整数。')).toBeInTheDocument();
    expect(
      requestedUrls().some((url) => url.pathname === '/api/v1/audit-logs/export'),
    ).toBe(false);

    fireEvent.change(screen.getByLabelText('导出条数'), {
      target: { value: '0' },
    });
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));
    expect(screen.getByText('导出条数必须是 1–10000 之间的整数。')).toBeInTheDocument();
    expect(
      requestedUrls().some((url) => url.pathname === '/api/v1/audit-logs/export'),
    ).toBe(false);

    fetchMock.mockResolvedValueOnce(
      problemResponse(503, 'Service Unavailable', 'audit log store is unavailable'),
    );
    fireEvent.change(screen.getByLabelText('导出条数'), {
      target: { value: '1000' },
    });
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));

    expect(await screen.findByText('服务暂时不可用')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 503|审计导出不可用/);
    expect(advancedText(container)).toContain('audit log store is unavailable');
    expect(screen.getByText(/当前列表状态保持不变/)).toBeInTheDocument();
    expect(createdBlobs).toHaveLength(0);
    expect(clickedAnchors).toHaveLength(0);
    expect(getAuditCell('创建站点')).toBeInTheDocument();
    expect(getAuditCell('管理员登录')).toBeInTheDocument();
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/audit-logs').length,
    ).toBe(listCallCount);
  });

  it('shows a clear error and skips the request when browser download APIs are unavailable', async () => {
    fetchMock.mockResolvedValueOnce(
      json({ audit_logs: [newest], has_more: false } satisfies AuditLogPage),
    );

    renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();

    (URL as unknown as { createObjectURL?: unknown }).createObjectURL = undefined;
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));

    expect(await screen.findByText('无法触发浏览器下载')).toBeInTheDocument();
    expect(screen.getByText(/不支持 Blob URL 下载/)).toBeInTheDocument();
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/audit-logs/export'),
    ).toHaveLength(0);
    expect(createdBlobs).toHaveLength(0);
    expect(getAuditCell('创建站点')).toBeInTheDocument();
  });

  it('surfaces export network failures without clearing the current list', async () => {
    fetchMock
      .mockResolvedValueOnce(
        json({ audit_logs: [newest, older], has_more: false } satisfies AuditLogPage),
      )
      .mockRejectedValueOnce(new TypeError('network down'));

    const { container } = renderAudit();
    expect(await findAuditCell('创建站点')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));

    expect(await screen.findByText('无法连接服务')).toBeInTheDocument();
    expect(primaryText(container)).not.toContain('network down');
    expect(advancedText(container)).toContain('network down');
    expect(screen.getByText(/当前列表状态保持不变/)).toBeInTheDocument();
    expect(createdBlobs).toHaveLength(0);
    expect(clickedAnchors).toHaveLength(0);
    expect(getAuditCell('创建站点')).toBeInTheDocument();
    expect(getAuditCell('管理员登录')).toBeInTheDocument();
  });
});
