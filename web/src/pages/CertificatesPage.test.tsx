import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { Certificate } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  advancedText,
  expiredCertificate,
  fetchMock,
  futureCertificate,
  panelFor,
  primaryText,
  problem,
  renderPage,
  validCertificate,
} from './CertificatesPage.testUtils';

beforeEach(() => {
  fetchMock.mockReset();
});

describe('CertificatesPage list and detail', () => {
  it('shows readable certificate metadata, Chinese statuses, and collapsed technical details without PEM', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/v1/certificates') {
        return json([validCertificate, expiredCertificate, futureCertificate]);
      }
      if (url === '/api/v1/certificates/cert_01jexample') {
        return json({
          ...validCertificate,
          certificate_pem: 'LEAK_CERT_PEM_SENTINEL',
          private_key_pem: 'LEAK_PRIVATE_KEY_SENTINEL',
        }, 200, { etag: '"cert-v1"' });
      }
      throw new Error(`unexpected request ${url}`);
    });

    const { container } = renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    const listPanel = panelFor('证书列表');
    expect(listPanel).toContainElement(table);

    expect(within(table).getByText('example_com_2026')).toBeInTheDocument();
    expect(within(table).queryByRole('columnheader', { name: '证书 ID' })).not.toBeInTheDocument();
    expect(within(table).queryByText('cert_01jexample')).not.toBeInTheDocument();
    expect(within(table).getByText(/app\.example\.com、www\.example\.com/)).toBeInTheDocument();
    expect(within(table).getByText('CN=Example Test CA,O=Example')).toBeInTheDocument();
    expect(within(table).getByText('有效')).toBeInTheDocument();
    expect(primaryText(table)).not.toContain(validCertificate.fingerprint_sha256);
    expect(primaryText(table)).not.toContain(validCertificate.certificate_path);
    expect(primaryText(table)).not.toContain('DNS:');
    expect(primaryText(table)).not.toContain('expired=');

    const expiredRow = within(table).getByText('expired_example_com').closest('tr') as HTMLElement;
    expect(within(expiredRow).getByText('已过期')).toBeInTheDocument();
    const futureRow = within(table).getByText('future_example_com').closest('tr') as HTMLElement;
    expect(within(futureRow).getByText('尚未生效')).toBeInTheDocument();

    fireEvent.click(within(table).getAllByRole('button', { name: '查看详情' })[0]);

    const detailPanel = panelFor('证书详情');
    await waitFor(() => {
      expect(advancedText(detailPanel)).toContain('"cert-v1"');
    });
    expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/certificates/cert_01jexample');

    const detailPrimary = primaryText(detailPanel);
    expect(detailPrimary).toContain('example_com_2026');
    expect(detailPrimary).toContain('app.example.com');
    expect(detailPrimary).toContain('CN=Example Test CA,O=Example');
    expect(detailPrimary).toContain('有效');
    expect(detailPrimary).toContain('2 张');
    expect(detailPrimary).not.toContain('cert_01jexample');
    expect(detailPrimary).not.toContain(validCertificate.serial);
    expect(detailPrimary).not.toContain(validCertificate.fingerprint_sha256);
    expect(detailPrimary).not.toContain(validCertificate.certificate_path);
    expect(detailPrimary).not.toContain('"cert-v1"');
    expect(detailPrimary).not.toMatch(/Common Name|Fingerprint|ETag|Serial|Key version|物化路径/);

    const advanced = advancedText(detailPanel);
    expect(advanced).toContain('cert_01jexample');
    expect(advanced).toContain(validCertificate.serial);
    expect(advanced).toContain(validCertificate.fingerprint_sha256);
    expect(advanced).toContain(validCertificate.cert_sha256);
    expect(advanced).toContain(validCertificate.key_fingerprint);
    expect(advanced).toContain(validCertificate.key_version);
    expect(advanced).toContain(validCertificate.certificate_path);
    expect(advanced).toContain(validCertificate.key_path);
    expect(within(detailPanel).getByRole('button', { name: /复制证书路径/ })).toBeInTheDocument();
    expect(within(detailPanel).getByRole('button', { name: /复制私钥路径/ })).toBeInTheDocument();

    const mainDomainRow = within(detailPanel).getByText('主域名', { selector: 'dt' }).parentElement as HTMLElement;
    expect(mainDomainRow).toHaveTextContent('app.example.com');
    const dnsRow = within(detailPanel).getByText('域名', { selector: 'dt' }).parentElement as HTMLElement;
    expect(dnsRow).toHaveTextContent('app.example.com');
    expect(dnsRow).toHaveTextContent('www.example.com');
    const ipRow = within(detailPanel).getByText('IP 地址', { selector: 'dt' }).parentElement as HTMLElement;
    expect(ipRow).toHaveTextContent('192.0.2.10');
    const emailRow = within(detailPanel).getByText('电子邮箱', { selector: 'dt' }).parentElement as HTMLElement;
    expect(emailRow).toHaveTextContent('ops@example.com');
    const uriRow = within(detailPanel).getByText('URI', { selector: 'dt' }).parentElement as HTMLElement;
    expect(uriRow).toHaveTextContent('spiffe://example.com/waf');

    expect(container.textContent).not.toContain('LEAK_CERT_PEM_SENTINEL');
    expect(container.textContent).not.toContain('LEAK_PRIVATE_KEY_SENTINEL');
    expect(container.textContent).not.toContain('BEGIN CERTIFICATE');
    expect(container.textContent).not.toContain('PRIVATE KEY');
    expect(primaryText(container)).not.toMatch(
      /\/api\/v1|GET \/|POST \/|DELETE \/|ETag|If-Match|certificate_id|物化/,
    );
  });
});

describe('CertificatesPage delete flow', () => {
  it('confirms delete plainly, sends If-Match and CSRF, accepts 204, and refreshes the list', async () => {
    let certificates: Certificate[] = [validCertificate];
    let deleteHeaders = new Headers();
    let deleteCalls = 0;
    const confirm = vi.spyOn(window, 'confirm')
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') {
        return json(certificates);
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'DELETE') {
        deleteCalls += 1;
        deleteHeaders = new Headers(init?.headers);
        certificates = [];
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage({ csrfToken: 'csrf_cert' });
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => {
      expect(advancedText(detailPanel)).toContain('"cert-v1"');
    });

    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(deleteCalls).toBe(0);

    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    expect(await screen.findByText('证书已删除')).toBeInTheDocument();
    expect(within(panelFor('证书详情')).getByText('尚未选择证书')).toBeInTheDocument();
    expect(deleteCalls).toBe(1);
    expect(deleteHeaders.get('if-match')).toBe('"cert-v1"');
    expect(deleteHeaders.get('x-csrf-token')).toBe('csrf_cert');
    const confirmText = String(confirm.mock.calls[1][0]);
    expect(confirmText).toContain('确认删除证书');
    expect(confirmText).toContain('如果仍有 HTTPS 站点使用该证书，删除会被拒绝');
    expect(confirmText).not.toMatch(/cert_01jexample|ETag|If-Match|HTTP\b/);
  });

  it('explains a referenced certificate on 409 and keeps the selection', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const conflictDetail = 'certificate "example_com_2026" is referenced by listener "listener_https" at path "/var/lib/waf/certs/cert_01jexample/fullchain.pem"';
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'DELETE') {
        return problem(409, 'Conflict', conflictDetail);
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));

    expect(await screen.findByText(/证书仍被 HTTPS 站点引用/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '前往防护站点' })).toHaveAttribute('href', '/sites');
    expect(primaryText(container)).not.toMatch(/HTTP 409|conflictDetail|referenced by listener/);
    expect(advancedText(container)).toContain(conflictDetail);
    expect(within(detailPanel).getByText('example_com_2026')).toBeInTheDocument();
  });

  it('refreshes detail and list on 412 and uses the refreshed ETag on retry', async () => {
    let listCalls = 0;
    let detailCalls = 0;
    const deleteEtags: Array<string | null> = [];
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') {
        listCalls += 1;
        return json([validCertificate]);
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        detailCalls += 1;
        return json(validCertificate, 200, {
          etag: detailCalls === 1 ? '"cert-v1"' : '"cert-v2"',
        });
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'DELETE') {
        const ifMatch = new Headers(init?.headers).get('if-match');
        deleteEtags.push(ifMatch);
        if (ifMatch === '"cert-v1"') {
          return problem(412, 'Precondition Failed', 'If-Match does not match the current resource');
        }
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));

    expect(await screen.findByText(/已重新加载最新内容/)).toBeInTheDocument();
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v2"'));
    await waitFor(() => {
      expect(within(detailPanel).getByRole('button', { name: '删除证书' })).toBeEnabled();
    });
    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));
    await waitFor(() => expect(deleteEtags).toHaveLength(2));
    expect(deleteEtags).toEqual(['"cert-v1"', '"cert-v2"']);
    expect(detailCalls).toBe(2);
    expect(listCalls).toBeGreaterThanOrEqual(2);
  });

  it('clears selection on 404 and explains 503 without removing the selection', async () => {
    let mode: 404 | 503 = 404;
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'DELETE') {
        return mode === 404
          ? problem(404, 'Not Found', 'certificate not found')
          : problem(503, 'Service Unavailable', 'certificate store is unavailable');
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    let detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));

    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));
    expect(await screen.findByText(/证书不存在，可能已被删除/)).toBeInTheDocument();
    expect(within(panelFor('证书详情')).getByText('尚未选择证书')).toBeInTheDocument();

    mode = 503;
    fireEvent.click(screen.getByRole('button', { name: '查看详情' }));
    detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '删除证书' }));
    expect(await screen.findAllByText(/证书服务暂时不可用/)).not.toHaveLength(0);
    expect(within(detailPanel).getByText('example_com_2026')).toBeInTheDocument();
  });
});

describe('CertificatesPage regenerate files flow', () => {
  it('confirms plainly, sends no body with If-Match, keeps version markers stable, and shows feedback', async () => {
    const confirm = vi.spyOn(window, 'confirm')
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    let rematCalls = 0;
    let rematHeaders = new Headers();
    let rematBody: BodyInit | null | undefined;

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rematerialize' && method === 'POST') {
        rematCalls += 1;
        rematHeaders = new Headers(init?.headers);
        rematBody = init?.body;
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage({ csrfToken: 'csrf_cert' });
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));

    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(rematCalls).toBe(0);

    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(await within(detailPanel).findByText('证书文件已重新生成')).toBeInTheDocument();
    expect(within(detailPanel).getByText('证书内容未变更；被站点引用时已重新应用生效。')).toBeInTheDocument();
    expect(rematCalls).toBe(1);
    expect(rematHeaders.get('if-match')).toBe('"cert-v1"');
    expect(rematHeaders.get('x-csrf-token')).toBe('csrf_cert');
    expect(rematHeaders.get('content-type')).toBeNull();
    expect(rematBody).toBeUndefined();

    const confirmText = String(confirm.mock.calls[1][0]);
    expect(confirmText).toContain('确认重新生成证书');
    expect(confirmText).toContain('不会更换证书');
    expect(confirmText).toContain('文件被外部修改，操作会中止');
    expect(confirmText).toContain('证书文件会立即重新生成；若被站点引用，会立即重新应用生效，失败自动回滚');
    expect(confirmText).not.toMatch(/本机控制面|API|ETag|If-Match|NGINX|reload|cert_01jexample/);
    expect(advancedText(detailPanel)).toContain('"cert-v1"');
    expect(primaryText(detailPanel)).not.toMatch(/ETag|If-Match|已生效|reloaded=true/);
    expect(screen.queryByRole('form', { name: '轮换证书表单' })).not.toBeInTheDocument();
  });

  it('refreshes on 412, retries with the new ETag, and handles 409/503/404 honestly', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    let detailCalls = 0;
    const rematEtags: Array<string | null> = [];
    let mode: '412' | '409' | '503' | '404' = '412';
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        detailCalls += 1;
        return json(validCertificate, 200, {
          etag: detailCalls === 1 ? '"cert-v1"' : '"cert-v2"',
        });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rematerialize' && method === 'POST') {
        const ifMatch = new Headers(init?.headers).get('if-match');
        rematEtags.push(ifMatch);
        if (mode === '412' && ifMatch === '"cert-v1"') {
          return problem(412, 'Precondition Failed', 'If-Match does not match the current resource');
        }
        if (mode === '409') {
          return problem(409, 'Conflict', 'certificate materialized files are unsafe');
        }
        if (mode === '503') {
          return problem(503, 'Service Unavailable', 'certificate directory is not configured');
        }
        if (mode === '404') {
          return problem(404, 'Not Found', 'certificate not found');
        }
        return json(validCertificate, 200, { etag: '"cert-v2"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));

    expect(await screen.findByText(/已重新加载最新内容/)).toBeInTheDocument();
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v2"'));
    await waitFor(() => {
      expect(within(detailPanel).getByRole('button', { name: '重新生成证书文件' })).toBeEnabled();
    });
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(await within(detailPanel).findByText('证书文件已重新生成')).toBeInTheDocument();
    expect(rematEtags).toEqual(['"cert-v1"', '"cert-v2"']);

    mode = '409';
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(await screen.findByText(/未覆盖现有文件/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 409|materialized files are unsafe/);
    expect(within(detailPanel).getByText('example_com_2026')).toBeInTheDocument();

    mode = '503';
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(await screen.findByText(/证书服务暂时不可用，请稍后重试/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 503|directory is not configured/);

    mode = '404';
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));
    expect(await screen.findByText(/证书不存在，可能已被删除/)).toBeInTheDocument();
    expect(within(panelFor('证书详情')).getByText('尚未选择证书')).toBeInTheDocument();
  });

  it('disables actions while regenerating files', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    let resolveRemat!: (response: Response) => void;
    const pendingRemat = new Promise<Response>((resolve) => {
      resolveRemat = resolve;
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rematerialize' && method === 'POST') {
        return pendingRemat;
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '重新生成证书文件' }));

    await waitFor(() => {
      expect(within(detailPanel).getByRole('button', { name: '正在重新生成…' })).toBeDisabled();
    });
    expect(within(detailPanel).getByRole('button', { name: '轮换证书' })).toBeDisabled();
    expect(within(detailPanel).getByRole('button', { name: '删除证书' })).toBeDisabled();

    resolveRemat(json(validCertificate, 200, { etag: '"cert-v1"' }));
    expect(await within(detailPanel).findByText('证书文件已重新生成')).toBeInTheDocument();
    expect(within(detailPanel).getByRole('button', { name: '重新生成证书文件' })).toBeEnabled();
    expect(within(detailPanel).getByRole('button', { name: '轮换证书' })).toBeEnabled();
    expect(within(detailPanel).getByRole('button', { name: '删除证书' })).toBeEnabled();
  });
});

describe('CertificatesPage external API key panel', () => {
  it('loads on demand and lets operators generate, save, and clear the API key', async () => {
    let status: { configured: boolean; updated_at?: string } = { configured: false };
    let getCalls = 0;
    let deleteCalls = 0;
    let putBody: Record<string, unknown> | null = null;

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/api-key' && method === 'GET') {
        getCalls += 1;
        return json(status);
      }
      if (url === '/api/v1/certificates/api-key' && method === 'PUT') {
        putBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        status = { configured: true, updated_at: '2026-12-15T10:00:00Z' };
        return json(status);
      }
      if (url === '/api/v1/certificates/api-key' && method === 'DELETE') {
        deleteCalls += 1;
        status = { configured: false };
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage({ csrfToken: 'csrf_cert' });
    await screen.findByRole('region', { name: '证书列表表格' });
    expect(getCalls).toBe(0);

    fireEvent.click(screen.getByRole('tab', { name: '接口导入' }));
    fireEvent.click(screen.getByRole('button', { name: '配置外部 API Key' }));
    const panel = screen.getByRole('heading', { name: '外部 API Key' }).closest('section') as HTMLElement;
    expect(await within(panel).findByText('未配置')).toBeInTheDocument();
    expect(getCalls).toBe(1);

    const input = within(panel).getByLabelText('API Key') as HTMLInputElement;
    fireEvent.click(within(panel).getByRole('button', { name: '生成' }));
    expect(input.value.startsWith('waf_')).toBe(true);
    expect(input.value).toMatch(/^waf_[0-9a-f]{64}$/);
    const generated = input.value;
    fireEvent.click(within(panel).getByRole('button', { name: '保存 API Key' }));

    await waitFor(() => expect(putBody).toEqual({ api_key: generated }));
    expect(await within(panel).findByText('已配置')).toBeInTheDocument();
    expect(within(panel).getByText(/更新于/)).toBeInTheDocument();
    expect(input.value).toBe('');
    expect(within(panel).queryByText(generated)).not.toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: '保存 API Key' })).toBeDisabled();

    fireEvent.click(within(panel).getByRole('button', { name: '清除 API Key' }));
    await waitFor(() => expect(deleteCalls).toBe(1));
    expect(await within(panel).findByText('未配置')).toBeInTheDocument();
    expect(within(panel).getByRole('button', { name: '清除 API Key' })).toBeDisabled();
  });

  it('rejects weak API keys locally before sending them to the server', async () => {
    let putCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/api-key' && method === 'GET') {
        return json({ configured: false });
      }
      if (url === '/api/v1/certificates/api-key' && method === 'PUT') {
        putCalls += 1;
        return json({ configured: true });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(screen.getByRole('tab', { name: '接口导入' }));
    fireEvent.click(screen.getByRole('button', { name: '配置外部 API Key' }));
    const panel = screen.getByRole('heading', { name: '外部 API Key' }).closest('section') as HTMLElement;
    await within(panel).findByText('未配置');
    const input = within(panel).getByLabelText('API Key') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'too-short-key' } });
    fireEvent.click(within(panel).getByRole('button', { name: '保存 API Key' }));
    expect(await within(panel).findByText(/API Key 长度必须为 32-256 个字符/)).toBeInTheDocument();
    fireEvent.change(input, { target: { value: 'has whitespace in this api key 0123456789abcdef' } });
    fireEvent.click(within(panel).getByRole('button', { name: '保存 API Key' }));
    expect(await within(panel).findByText('API Key 只能包含可见 ASCII 字符，不能含空白或控制字符。')).toBeInTheDocument();
    expect(putCalls).toBe(0);
  });
});

describe('CertificatesPage tabs and API import guide', () => {
  it('switches between certificate list, import, and API import tabs with endpoint examples', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const tabs = await screen.findByRole('tablist', { name: '证书管理分区' });
    expect(within(tabs).getAllByRole('tab').map((tab) => tab.textContent)).toEqual([
      '证书列表',
      '证书导入',
      '接口导入',
    ]);
    expect(within(tabs).getByRole('tab', { name: '证书列表' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('region', { name: '证书列表表格' })).toBeInTheDocument();

    fireEvent.click(within(tabs).getByRole('tab', { name: '证书导入' }));
    expect(screen.getByLabelText(/证书名称/)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: '证书列表表格' })).not.toBeInTheDocument();

    fireEvent.click(within(tabs).getByRole('tab', { name: '接口导入' }));
    expect(screen.getByRole('heading', { name: '接口导入说明' })).toBeInTheDocument();
    const origin = window.location.origin;
    const createGuide = screen.getByRole('region', { name: '创建证书接口示例' });
    expect(createGuide.textContent).toContain(`POST ${origin}/api/v1/certificates`);
    expect(createGuide.textContent).toContain('"name": "example.com-2026"');
    expect(createGuide.textContent).toContain('X-API-Key');
    const updateGuide = screen.getByRole('region', { name: '更新证书接口示例' });
    expect(updateGuide.textContent).toContain(`PATCH ${origin}/api/v1/certificates/<证书ID>`);
    expect(updateGuide.textContent).toContain('X-API-Key');
    expect(updateGuide.textContent).toContain('"privkey"');
    const targetSelect = within(updateGuide).getByLabelText('目标证书') as HTMLSelectElement;
    await waitFor(() => {
      expect(within(targetSelect).getByRole('option', {
        name: /example_com_2026（cert_01jexample）/,
      })).toBeInTheDocument();
    });
    fireEvent.change(targetSelect, { target: { value: 'cert_01jexample' } });
    expect(updateGuide.textContent).toContain(
      `PATCH ${origin}/api/v1/certificates/cert_01jexample`,
    );
    expect(updateGuide.textContent).not.toContain('/api/v1/certificates/<证书ID>');
    expect(screen.getByRole('heading', { name: '外部 API Key' })).toBeInTheDocument();

    fireEvent.click(within(tabs).getByRole('tab', { name: '证书列表' }));
    expect(await screen.findByRole('region', { name: '证书列表表格' })).toBeInTheDocument();
  });

  it('keeps the PATCH ID placeholder and disables selection when no certificates exist', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([]);
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: '接口导入' }));
    const updateGuide = screen.getByRole('region', { name: '更新证书接口示例' });
    const targetSelect = within(updateGuide).getByLabelText('目标证书') as HTMLSelectElement;
    expect(targetSelect).toBeDisabled();
    expect(within(targetSelect).getByRole('option', { name: '暂无已导入证书' })).toBeInTheDocument();
    expect(updateGuide.textContent).toContain(
      `${window.location.origin}/api/v1/certificates/<证书ID>`,
    );
  });
});
