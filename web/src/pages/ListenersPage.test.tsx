import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { Listener } from '../api/types';
import { ToastProvider } from '../state/ToastContext';
import { ListenersPage, validateListenerForm } from './ListenersPage';
import {
  jsonResponse as json,
  problemResponse as problem,
} from '../test/http';

const fetchMock = vi.fn();

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={['/listeners']}>
          <ListenersPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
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

const existingListener: Listener = {
  id: 'listener_existing',
  bind_address: '192.0.2.30',
  port: 80,
  protocol: 'http',
  http2: false,
  created_at: '2026-12-14T10:00:00Z',
  updated_at: '2026-12-14T10:00:00Z',
};

beforeEach(() => {
  fetchMock.mockReset();
});

describe('ListenersPage workflow with injected fetch', () => {
  it('validates bare IPv4/IPv6 input and displays listener conflicts', async () => {
    let postBody: Record<string, unknown> | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') return json([]);
      if (url === '/api/v1/listeners' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return problem(409, 'Conflict', 'listener address [2001:db8::10]:443 already exists');
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    expect(screen.getByText(/只有选择 HTTPS 监听器的站点才需要选择证书/)).toBeInTheDocument();
    expect(document.querySelector('.page-head')).toBeNull();
    const toolbar = document.querySelector('.page-toolbar') as HTMLElement;
    expect(within(toolbar).getByRole('button', { name: '刷新' })).toBeInTheDocument();
    expect(within(toolbar).getByRole('button', { name: '新建监听器' })).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: '新建监听器' })[0]);
    fireEvent.change(screen.getByLabelText(/绑定地址/), {
      target: { value: '[2001:db8::10]' },
    });
    fireEvent.change(screen.getByLabelText(/端口/), { target: { value: '443' } });
    fireEvent.change(screen.getByLabelText(/协议/), { target: { value: 'https' } });
    expect(screen.getByText(/请到防护站点中为绑定此监听器的站点选择 TLS 证书/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '创建并生效' }));

    expect(await screen.findByText(
      '请输入裸 IPv4 或 IPv6 地址，IPv6 不要加方括号。',
    )).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([, init]) =>
      (init as RequestInit | undefined)?.method === 'POST',
    )).toHaveLength(0);

    fireEvent.change(screen.getByLabelText(/绑定地址/), {
      target: { value: '2001:DB8::10' },
    });
    fireEvent.click(screen.getByRole('button', { name: '创建并生效' }));

    expect(await screen.findByText('操作发生冲突')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 409|listener address|ETag/);
    expect(advancedText(container)).toContain('listener address [2001:db8::10]:443 already exists');
    expect(postBody).toEqual({
      bind_address: '2001:db8::10',
      port: 443,
      protocol: 'https',
      http2: false,
    });
  });

  it('creates an IPv4 listener, edits it with If-Match, then deletes with the refreshed ETag', async () => {
    let listeners: Listener[] = [];
    let etag = '"listener-1"';
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') {
        return json(listeners);
      }
      if (url === '/api/v1/listeners' && method === 'POST') {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const created: Listener = {
          id: 'listener_created',
          bind_address: String(body.bind_address),
          port: Number(body.port),
          protocol: body.protocol === 'https' ? 'https' : 'http',
          http2: Boolean(body.http2),
          created_at: '2026-12-14T12:00:00Z',
          updated_at: '2026-12-14T12:00:00Z',
        };
        listeners = [created];
        return json(created, 201, { etag });
      }
      if (url === '/api/v1/listeners/listener_created' && method === 'GET') {
        return json(listeners[0], 200, { etag });
      }
      if (url === '/api/v1/listeners/listener_created' && method === 'PATCH') {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        listeners = [{
          ...listeners[0],
          bind_address: String(body.bind_address),
          port: Number(body.port),
          protocol: body.protocol === 'https' ? 'https' : 'http',
          http2: Boolean(body.http2),
          updated_at: '2026-12-14T12:05:00Z',
        }];
        etag = '"listener-2"';
        return json(listeners[0], 200, { etag });
      }
      if (url === '/api/v1/listeners/listener_created' && method === 'DELETE') {
        listeners = [];
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: '新建监听器' })[0]);
    fireEvent.change(screen.getByLabelText(/绑定地址/), {
      target: { value: '192.0.2.10' },
    });
    fireEvent.click(screen.getByRole('button', { name: '创建并生效' }));

    await waitFor(() => {
      const table = screen.getByRole('region', { name: '监听器表格' });
      expect(within(table).getByText('http://192.0.2.10:80')).toBeInTheDocument();
    });
    expect(container.textContent).not.toContain('listener_created');
    expect(container.textContent).not.toMatch(/\/api\/v1|GET \/|POST \/|PATCH \/|DELETE \/|ETag|If-Match|证书状态/);
    const createCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'POST',
    );
    expect(JSON.parse(String((createCall?.[1] as RequestInit).body))).toEqual({
      bind_address: '192.0.2.10',
      port: 80,
      protocol: 'http',
      http2: false,
    });

    fireEvent.click(screen.getByRole('button', { name: /编辑/ }));
    expect(await screen.findByRole('heading', { name: '编辑监听器' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/端口/), { target: { value: '8080' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));

    await waitFor(() => {
      const table = screen.getByRole('region', { name: '监听器表格' });
      expect(within(table).getByText('http://192.0.2.10:8080')).toBeInTheDocument();
    });
    const patchCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'PATCH',
    );
    expect(patchCall).toBeDefined();
    expect(new Headers((patchCall?.[1] as RequestInit).headers).get('if-match')).toBe('"listener-1"');
    expect(JSON.parse(String((patchCall?.[1] as RequestInit).body))).toMatchObject({
      bind_address: '192.0.2.10',
      port: 8080,
      protocol: 'http',
    });

    fireEvent.click(screen.getByRole('button', { name: /删除/ }));
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    expect(confirm).toHaveBeenCalled();

    const deleteCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'DELETE',
    );
    expect(deleteCall).toBeDefined();
    expect(new Headers((deleteCall?.[1] as RequestInit).headers).get('if-match')).toBe('"listener-2"');
  });

  it('creates an HTTPS listener without any certificate fields in the payload', async () => {
    let postBody: Record<string, unknown> | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') return json([]);
      if (url === '/api/v1/listeners' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const created: Listener = {
          id: 'listener_tls',
          bind_address: String(postBody.bind_address),
          port: Number(postBody.port),
          protocol: 'https',
          http2: Boolean(postBody.http2),
          created_at: '2026-12-14T12:00:00Z',
          updated_at: '2026-12-14T12:00:00Z',
        };
        return json(created, 201, { etag: '"tls-1"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: '新建监听器' })[0]);
    fireEvent.change(screen.getByLabelText(/绑定地址/), { target: { value: '192.0.2.40' } });
    fireEvent.change(screen.getByLabelText(/端口/), { target: { value: '443' } });
    fireEvent.change(screen.getByLabelText(/协议/), { target: { value: 'https' } });
    fireEvent.click(screen.getByLabelText(/启用 HTTP\/2/));
    fireEvent.click(screen.getByRole('button', { name: '创建并生效' }));

    await waitFor(() => expect(postBody).not.toBeNull());
    expect(postBody).toEqual({
      bind_address: '192.0.2.40',
      port: 443,
      protocol: 'https',
      http2: true,
    });
    expect(postBody).not.toHaveProperty('certificate_id');
    expect(postBody).not.toHaveProperty('default_certificate_path');
    expect(postBody).not.toHaveProperty('default_certificate_key_path');
  });

  it('creates a wildcard listener when bind address is omitted', async () => {
    let listeners: Listener[] = [];
    let postBody: Record<string, unknown> | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') return json(listeners);
      if (url === '/api/v1/listeners' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const created: Listener = {
          id: 'listener_wildcard',
          bind_address: String(postBody.bind_address),
          port: Number(postBody.port),
          protocol: 'http',
          http2: false,
          created_at: '2026-12-14T12:00:00Z',
          updated_at: '2026-12-14T12:00:00Z',
        };
        listeners = [created];
        return json(created, 201, { etag: '"wildcard-1"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole('button', { name: '新建监听器' })[0]);
    fireEvent.change(screen.getByLabelText(/端口/), { target: { value: '8080' } });
    fireEvent.click(screen.getByRole('button', { name: '创建并生效' }));

    await waitFor(() => {
      const table = screen.getByRole('region', { name: '监听器表格' });
      expect(within(table).getByText('http://*:8080')).toBeInTheDocument();
    });
    expect(postBody).toEqual({
      bind_address: '',
      port: 8080,
      protocol: 'http',
      http2: false,
    });
  });

  it('shows a 404 state and reloads the list', async () => {
    let listCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') {
        listCalls += 1;
        return listCalls === 1
          ? problem(404, 'Not Found', 'listener store is unavailable')
          : json([]);
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    expect(await screen.findByText('未找到相关内容')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 404|listener store/);
    expect(advancedText(container)).toContain('listener store is unavailable');
    fireEvent.click(screen.getByRole('button', { name: '重新加载' }));

    expect(await screen.findByText('还没有监听器')).toBeInTheDocument();
    expect(listCalls).toBe(2);
  });

  it('shows a 412 state and reloads the resource ETag before retrying', async () => {
    let detailCalls = 0;
    let patchCalls = 0;
    let patchIfMatch: string | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/listeners' && method === 'GET') {
        return json([existingListener]);
      }
      if (url === '/api/v1/listeners/listener_existing' && method === 'GET') {
        detailCalls += 1;
        return json(existingListener, 200, { etag: detailCalls === 1 ? '"v1"' : '"v2"' });
      }
      if (url === '/api/v1/listeners/listener_existing' && method === 'PATCH') {
        patchCalls += 1;
        patchIfMatch = new Headers((init as RequestInit).headers).get('if-match');
        if (patchCalls === 1) {
          return problem(412, 'Precondition Failed', 'If-Match does not match the current resource');
        }
        return json({ ...existingListener, port: 8080 }, 200, { etag: '"v3"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    await screen.findByRole('region', { name: '监听器表格' });
    fireEvent.click(screen.getByRole('button', { name: /编辑/ }));
    expect(await screen.findByRole('heading', { name: '编辑监听器' })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/端口/), { target: { value: '8080' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));

    expect(await screen.findByText(/内容已更新，请刷新后重试/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 412|ETag|If-Match/);
    expect(advancedText(container)).toContain('If-Match does not match the current resource');
    fireEvent.click(screen.getByRole('button', { name: '重新加载资源' }));

    await waitFor(() => expect(detailCalls).toBe(2));
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));
    await waitFor(() => expect(patchCalls).toBe(2));
    expect(patchIfMatch).toBe('"v2"');
    expect(detailCalls).toBe(2);
  });

  it('normalizes link-local IPv6 and rejects invalid addresses and ports', () => {
    const valid = validateListenerForm({
      bind_address: ' 2001:DB8::10 ',
      port: '8443',
      protocol: 'https',
      http2: true,
    }, null);
    expect(valid.errors).toEqual({});
    expect(valid.input).toEqual({
      bind_address: '2001:db8::10',
      port: 8443,
      protocol: 'https',
      http2: true,
    });

    const wildcard = validateListenerForm({
      bind_address: '   ',
      port: '8080',
      protocol: 'http',
      http2: false,
    }, null);
    expect(wildcard.errors).toEqual({});
    expect(wildcard.input).toEqual({
      bind_address: '',
      port: 8080,
      protocol: 'http',
      http2: false,
    });

    const invalidAddress = validateListenerForm({
      bind_address: '[2001:db8::10]',
      port: '443',
      protocol: 'https',
      http2: false,
    }, null);
    expect(invalidAddress.input).toBeNull();
    expect(invalidAddress.errors.bind_address).toContain('裸 IPv4 或 IPv6');

    const invalidPort = validateListenerForm({
      bind_address: '192.0.2.1',
      port: '70000',
      protocol: 'http',
      http2: false,
    }, null);
    expect(invalidPort.input).toBeNull();
    expect(invalidPort.errors.port).toContain('1-65535');
  });
});
