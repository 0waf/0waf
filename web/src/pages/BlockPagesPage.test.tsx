import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { ToastProvider } from '../state/ToastContext';
import { jsonResponse as json, problemResponse } from '../test/http';
import { BlockPagesPage } from './BlockPagesPage';

const fetchMock = vi.fn();

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={['/block-pages']}>
          <BlockPagesPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('BlockPagesPage', () => {
  it('loads, previews, and saves the global block page with If-Match', async () => {
    const initialDoc = {
      schema_version: 1,
      enabled: false,
      pages: { default: { html: '<h1>old</h1>' } },
    };
    let putBody: Record<string, unknown> | null = null;
    let putIfMatch: string | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/block-page' && method === 'GET') {
        return json(initialDoc, 200, { etag: '"etag-1"' });
      }
      if (url.pathname === '/api/v1/block-page' && method === 'PUT') {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        putIfMatch = new Headers(init?.headers).get('if-match');
        return json(putBody, 200, { etag: '"etag-2"' });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage();
    expect(await screen.findByRole('switch', { name: '启用自定义拦截页面' })).not.toBeChecked();
    const htmlEditor = await screen.findByRole('textbox', {
      name: '默认拦截页 HTML',
    });
    await waitFor(() => expect(htmlEditor).toHaveValue('<h1>old</h1>'));
    expect(
      (await screen.findByTitle('拦截页预览')).getAttribute('srcdoc'),
    ).toContain('Content-Security-Policy');

    fireEvent.click(screen.getByRole('switch', { name: '启用自定义拦截页面' }));
    fireEvent.change(htmlEditor, {
      target: { value: '<h1>blocked</h1>' },
    });
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));

    await waitFor(() => expect(putBody).not.toBeNull());
    expect(putIfMatch).toBe('"etag-1"');
    expect(putBody).toEqual({
      schema_version: 1,
      enabled: true,
      pages: { default: { html: '<h1>blocked</h1>' } },
    });
    expect(await screen.findByText('当前页面配置与已保存版本一致。')).toBeInTheDocument();
  });

  it('shows a reload action when the ETag becomes stale', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/block-page' && method === 'GET') {
        return json(
          { schema_version: 1, enabled: false, pages: {} },
          200,
          { etag: '"etag-1"' },
        );
      }
      if (url.pathname === '/api/v1/block-page' && method === 'PUT') {
        return problemResponse(
          412,
          'Precondition Failed',
          '内容已被其他操作更新，请重新加载后再试',
          { headers: { ETag: '"etag-2"' } },
        );
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage();
    expect(
      await screen.findByRole('switch', { name: '启用自定义拦截页面' }),
    ).toBeInTheDocument();
    await screen.findByText('当前页面配置与已保存版本一致。');
    fireEvent.click(screen.getByRole('switch', { name: '启用自定义拦截页面' }));
    fireEvent.change(screen.getByRole('textbox', { name: '默认拦截页 HTML' }), {
      target: { value: '<h1>blocked</h1>' },
    });
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));

    expect(await screen.findByText(/保存失败/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '重新加载最新配置' })).toBeInTheDocument();
  });
});
