import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { Certificate } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  advancedText,
  fakeCertificatePem,
  fakePrivateKeyPem,
  fetchMock,
  panelFor,
  primaryText,
  problem,
  renderPage,
  rotatedCertificate,
  validCertificate,
} from './CertificatesPage.testUtils';

beforeEach(() => {
  fetchMock.mockReset();
});

describe('CertificatesPage import flow', () => {
  it('confirms import, posts PEM JSON, clears the private key, and shows the created record', async () => {
    const createdCertificate: Certificate = {
      ...validCertificate,
      id: 'cert_created',
      name: 'created_example_com',
      common_name: 'created.example.com',
      certificate_path: '/var/lib/waf/certs/cert_created/fullchain.pem',
      key_path: '/var/lib/waf/certs/cert_created/key.pem',
    };
    let certificates: Certificate[] = [];
    let postBody: Record<string, unknown> | null = null;
    const confirm = vi.spyOn(window, 'confirm')
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') {
        return json(certificates);
      }
      if (url === '/api/v1/certificates' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        certificates = [createdCertificate];
        return json(createdCertificate, 201, {
          etag: '"cert-created"',
          location: `/api/v1/certificates/${createdCertificate.id}`,
        });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage({ csrfToken: 'csrf_cert' });
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: '证书导入' }));

    fireEvent.change(screen.getByLabelText(/证书名称/), {
      target: { value: 'created_example_com' },
    });
    fireEvent.change(screen.getByLabelText(/证书链 PEM/), {
      target: { value: fakeCertificatePem },
    });
    fireEvent.change(screen.getByLabelText(/私钥 PEM/), {
      target: { value: fakePrivateKeyPem },
    });

    fireEvent.click(screen.getByRole('button', { name: '导入证书' }));
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls.filter(([, init]) =>
      (init as RequestInit | undefined)?.method === 'POST',
    )).toHaveLength(0);
    expect(screen.getByLabelText(/私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    fireEvent.click(screen.getByRole('button', { name: '导入证书' }));
    await waitFor(() => {
      const detailPanel = panelFor('证书详情');
      expect(primaryText(detailPanel)).toContain('created_example_com');
      expect(advancedText(detailPanel)).toContain('cert_created');
      expect(advancedText(detailPanel)).toContain('"cert-created"');
    });

    const postCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'POST',
    );
    expect(postCall).toBeDefined();
    expect(postCall?.[0]).toBe('/api/v1/certificates');
    const postInit = postCall?.[1] as RequestInit;
    expect(new Headers(postInit.headers).get('content-type')).toBe('application/json');
    expect(new Headers(postInit.headers).get('x-csrf-token')).toBe('csrf_cert');
    expect(postBody).toEqual({
      name: 'created_example_com',
      certificate_pem: fakeCertificatePem,
      private_key_pem: fakePrivateKeyPem,
    });

    expect(await screen.findByText('证书已导入')).toBeInTheDocument();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    expect(within(table).getByText('created_example_com')).toBeInTheDocument();
    expect(confirm).toHaveBeenCalledTimes(2);
    const confirmText = String(confirm.mock.calls[1][0]);
    expect(confirmText).toContain('加密保存证书与私钥');
    expect(confirmText).not.toMatch(/本机控制面|API|ETag|If-Match|HTTP|created_cert/);
    expect(confirmText).not.toContain(fakePrivateKeyPem);
    expect(window.localStorage.length).toBe(0);
    expect(JSON.stringify(window.localStorage)).not.toContain('TEST_PRIVATE_KEY_ONLY');

    fireEvent.click(screen.getByRole('tab', { name: '证书导入' }));
    expect(screen.getByLabelText(/私钥 PEM/)).toHaveValue('');
    expect(screen.getByLabelText(/证书链 PEM/)).toHaveValue('');
    expect(screen.getByLabelText(/证书名称/)).toHaveValue('');
    expect(screen.queryByDisplayValue(fakePrivateKeyPem)).not.toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/\/api\/v1|ETag|If-Match|location/);
  });

  it('shows friendly validation, duplicate, and unavailable guidance without HTTP copy', async () => {
    let mode: 400 | 409 | 503 = 400;
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') {
        return json([]);
      }
      if (url === '/api/v1/certificates' && method === 'POST') {
        if (mode === 400) {
          return problem(400, 'Bad Request', 'private key does not match leaf certificate');
        }
        if (mode === 409) {
          return problem(409, 'Conflict', 'certificate name already exists');
        }
        return problem(
          503,
          'Service Unavailable',
          'certificate encryption master key is not configured',
        );
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    const page = container.querySelector('.page') as HTMLElement;
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: '证书导入' }));
    fireEvent.change(screen.getByLabelText(/证书名称/), {
      target: { value: 'validation_example_com' },
    });
    fireEvent.change(screen.getByLabelText(/证书链 PEM/), {
      target: { value: fakeCertificatePem },
    });
    fireEvent.change(screen.getByLabelText(/私钥 PEM/), {
      target: { value: fakePrivateKeyPem },
    });

    fireEvent.click(screen.getByRole('button', { name: '导入证书' }));
    expect(await screen.findByText(/证书或私钥校验未通过/)).toBeInTheDocument();
    expect(primaryText(page)).not.toMatch(/HTTP 400|private key does not match/);
    expect(advancedText(page)).toContain('private key does not match leaf certificate');
    expect(screen.getByLabelText(/私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    mode = 409;
    fireEvent.click(screen.getByRole('button', { name: '导入证书' }));
    expect(await screen.findByText(/证书名称已存在/)).toBeInTheDocument();
    expect(primaryText(page)).not.toMatch(/HTTP 409|certificate name already exists/);
    expect(advancedText(page)).toContain('certificate name already exists');
    expect(screen.getByLabelText(/私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    mode = 503;
    fireEvent.click(screen.getByRole('button', { name: '导入证书' }));
    expect(await screen.findByText(/证书服务暂时不可用，请稍后重试或联系管理员/)).toBeInTheDocument();
    expect(primaryText(page)).not.toMatch(/HTTP 503|master key/);
    expect(advancedText(page)).toContain('certificate encryption master key is not configured');
    expect(screen.getByLabelText(/私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    expect(confirm).toHaveBeenCalledTimes(3);
    fireEvent.click(screen.getByRole('tab', { name: '证书列表' }));
    expect(await screen.findByText('尚未导入证书')).toBeInTheDocument();
    expect(within(panelFor('证书详情')).getByText('尚未选择证书')).toBeInTheDocument();
  });
});

describe('CertificatesPage rotate flow', () => {
  it('validates, confirms plainly, rotates with If-Match, clears PEMs, updates detail, and reloads the list', async () => {
    const newCertPem = '-----BEGIN CERTIFICATE-----\nNEW_CERT\n-----END CERTIFICATE-----';
    const newKeyPem = '-----BEGIN PRIVATE KEY-----\nNEW_KEY\n-----END PRIVATE KEY-----';
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let listCalls = 0;
    let rotateBody: Record<string, unknown> | null = null;
    let rotateHeaders = new Headers();

    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') {
        listCalls += 1;
        return json([validCertificate]);
      }
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rotate' && method === 'POST') {
        rotateBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        rotateHeaders = new Headers(init?.headers);
        return json(rotatedCertificate, 200, { etag: '"cert-v2"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage({ csrfToken: 'csrf_cert' });
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));

    fireEvent.click(within(detailPanel).getByRole('button', { name: '轮换证书' }));
    const rotateForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    expect(within(rotateForm).getByLabelText(/新证书链 PEM/)).toHaveValue('');
    expect(within(rotateForm).getByLabelText(/新私钥 PEM/)).toHaveValue('');
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));
    expect(within(rotateForm).getByText('请粘贴新的未加密 PEM 私钥。')).toBeInTheDocument();
    expect(confirm).not.toHaveBeenCalled();

    fireEvent.change(within(rotateForm).getByLabelText(/新证书链 PEM/), {
      target: { value: newCertPem },
    });
    fireEvent.change(within(rotateForm).getByLabelText(/新私钥 PEM/), {
      target: { value: newKeyPem },
    });
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));

    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v2"'));
    expect(confirm).toHaveBeenCalledTimes(1);
    const confirmText = String(confirm.mock.calls[0][0]);
    expect(confirmText).toContain('确认轮换证书');
    expect(confirmText).toContain('替换当前证书材料并保留证书名称');
    expect(confirmText).toContain('输入框会立即清空');
    expect(confirmText).toContain('证书更新会立即保存；若被站点引用，会立即重新应用生效，失败自动回滚');
    expect(confirmText).not.toMatch(/本机控制面|API|ETag|If-Match|NGINX|reload|cert_01jexample/);

    expect(rotateHeaders.get('if-match')).toBe('"cert-v1"');
    expect(rotateHeaders.get('x-csrf-token')).toBe('csrf_cert');
    expect(rotateBody).toEqual({
      certificate_pem: newCertPem,
      private_key_pem: newKeyPem,
    });

    expect(primaryText(detailPanel)).toContain('rotated.example.com');
    expect(within(detailPanel).getByText('轮换完成')).toBeInTheDocument();
    expect(within(detailPanel).getByText('证书材料已更新；被站点引用时已重新应用生效。')).toBeInTheDocument();
    expect(await screen.findByText('证书已轮换')).toBeInTheDocument();
    const updatedRotateForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    expect(within(updatedRotateForm).getByLabelText(/新私钥 PEM/)).toHaveValue('');
    expect(within(updatedRotateForm).getByLabelText(/新证书链 PEM/)).toHaveValue('');
    expect(advancedText(detailPanel)).toContain('"cert-v2"');
    expect(primaryText(detailPanel)).not.toMatch(/ETag|If-Match|HTTP|已生效|reloaded=true/);
    expect(listCalls).toBeGreaterThanOrEqual(2);
    expect(window.localStorage.length).toBe(0);
    expect(container.textContent).not.toContain('NEW_KEY');
  });

  it('refreshes on 412, preserves rotation inputs, and retries with the new ETag', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    let detailCalls = 0;
    const rotateEtags: Array<string | null> = [];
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
      if (url === '/api/v1/certificates/cert_01jexample/rotate' && method === 'POST') {
        const ifMatch = new Headers(init?.headers).get('if-match');
        rotateEtags.push(ifMatch);
        if (ifMatch === '"cert-v1"') {
          return problem(412, 'Precondition Failed', 'If-Match does not match the current resource');
        }
        return json(rotatedCertificate, 200, { etag: '"cert-v3"' });
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '轮换证书' }));
    const rotateForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    fireEvent.change(within(rotateForm).getByLabelText(/新证书链 PEM/), {
      target: { value: fakeCertificatePem },
    });
    fireEvent.change(within(rotateForm).getByLabelText(/新私钥 PEM/), {
      target: { value: fakePrivateKeyPem },
    });
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));

    expect(await screen.findByText(/已重新加载最新内容/)).toBeInTheDocument();
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v2"'));
    const refreshedForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    expect(within(refreshedForm).getByLabelText(/新私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    fireEvent.click(within(refreshedForm).getByRole('button', { name: '确认轮换' }));
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v3"'));
    expect(rotateEtags).toEqual(['"cert-v1"', '"cert-v2"']);
    expect(confirm).toHaveBeenCalledTimes(2);
  });

  it('shows friendly 400, 409, and 503 rotate guidance without false success', async () => {
    let mode: 400 | 409 | 503 = 400;
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rotate' && method === 'POST') {
        if (mode === 400) {
          return problem(400, 'Bad Request', 'new private key does not match leaf certificate');
        }
        if (mode === 409) {
          return problem(409, 'Conflict', 'certificate materialized files conflict');
        }
        return problem(503, 'Service Unavailable', 'certificate master key is not configured');
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    const { container } = renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '轮换证书' }));
    const rotateForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    fireEvent.change(within(rotateForm).getByLabelText(/新证书链 PEM/), {
      target: { value: fakeCertificatePem },
    });
    fireEvent.change(within(rotateForm).getByLabelText(/新私钥 PEM/), {
      target: { value: fakePrivateKeyPem },
    });

    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));
    expect(await screen.findByText(/新证书或私钥校验未通过/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 400|private key does not match/);
    expect(advancedText(container)).toContain('new private key does not match leaf certificate');
    expect(within(rotateForm).getByLabelText(/新私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    mode = 409;
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));
    expect(await screen.findByText(/证书文件存在冲突或已被其他操作修改/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 409|materialized files conflict/);
    expect(within(rotateForm).getByLabelText(/新私钥 PEM/)).toHaveValue(fakePrivateKeyPem);

    mode = 503;
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));
    expect(await screen.findByText(/证书服务暂时不可用，现有证书未被修改/)).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/HTTP 503|master key/);
    expect(within(detailPanel).getByText('example_com_2026')).toBeInTheDocument();
    expect(within(detailPanel).queryByText('轮换完成')).not.toBeInTheDocument();
  });

  it('clears selection on 404 and disables actions while rotation is in flight', async () => {
    let resolveRotate!: (response: Response) => void;
    const pendingRotate = new Promise<Response>((resolve) => {
      resolveRotate = resolve;
    });
    let mode: 'pending' | '404' = 'pending';
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url === '/api/v1/certificates' && method === 'GET') return json([validCertificate]);
      if (url === '/api/v1/certificates/cert_01jexample' && method === 'GET') {
        return json(validCertificate, 200, { etag: '"cert-v1"' });
      }
      if (url === '/api/v1/certificates/cert_01jexample/rotate' && method === 'POST') {
        if (mode === '404') return problem(404, 'Not Found', 'certificate not found');
        return pendingRotate;
      }
      throw new Error(`unexpected request ${method} ${url}`);
    });

    renderPage();
    const table = await screen.findByRole('region', { name: '证书列表表格' });
    fireEvent.click(within(table).getByRole('button', { name: '查看详情' }));
    const detailPanel = panelFor('证书详情');
    await waitFor(() => expect(advancedText(detailPanel)).toContain('"cert-v1"'));
    fireEvent.click(within(detailPanel).getByRole('button', { name: '轮换证书' }));
    const rotateForm = within(detailPanel).getByRole('form', { name: '轮换证书表单' });
    fireEvent.change(within(rotateForm).getByLabelText(/新证书链 PEM/), {
      target: { value: fakeCertificatePem },
    });
    fireEvent.change(within(rotateForm).getByLabelText(/新私钥 PEM/), {
      target: { value: fakePrivateKeyPem },
    });
    fireEvent.click(within(rotateForm).getByRole('button', { name: '确认轮换' }));

    await waitFor(() => {
      expect(within(detailPanel).getByRole('button', { name: '轮换中…' })).toBeDisabled();
    });
    expect(within(detailPanel).getByRole('button', { name: '重新生成证书文件' })).toBeDisabled();
    expect(within(detailPanel).getByRole('button', { name: '删除证书' })).toBeDisabled();
    expect(within(detailPanel).getByRole('button', { name: '取消轮换' })).toBeDisabled();
    expect(within(table).getByRole('button', { name: '查看详情' })).toBeDisabled();

    mode = '404';
    resolveRotate(problem(404, 'Not Found', 'certificate not found'));
    expect(await screen.findByText(/证书不存在，可能已被删除/)).toBeInTheDocument();
    expect(within(panelFor('证书详情')).getByText('尚未选择证书')).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: '轮换证书表单' })).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue(fakePrivateKeyPem)).not.toBeInTheDocument();
  });
});
