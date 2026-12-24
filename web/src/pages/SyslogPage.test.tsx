import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type {
  SyslogConfig,
  SyslogResponse,
  SyslogRuntimeStatus,
} from '../api/types';
import { ToastProvider } from '../state/ToastContext';
import { jsonResponse as json, problemResponse as problem } from '../test/http';
import { SyslogPage } from './SyslogPage';

const fetchMock = vi.fn();

function makeConfig(overrides: Partial<SyslogConfig> = {}): SyslogConfig {
  return {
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
    ...overrides,
  };
}

function makeRuntime(overrides: Partial<SyslogRuntimeStatus> = {}): SyslogRuntimeStatus {
  const lane = {
    enabled: true,
    sent: 12,
    failed: 1,
    queue_dropped: 0,
    oversized_dropped: 0,
    queue_depth: 0,
    queue_capacity: 2048,
    queue_bytes: 0,
    queue_max_bytes: 8388608,
  };
  return {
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
    lanes: { events: lane, audit: { ...lane, enabled: false }, ops: { ...lane, enabled: false } },
    ingest_rejected: 0,
    config_change_dropped: 0,
    ...overrides,
  };
}

function makeResponse(
  config = makeConfig(),
  overrides: Partial<SyslogResponse> = {},
): SyslogResponse {
  return {
    config,
    source: 'config',
    has_override: false,
    baseline: config,
    runtime: makeRuntime(),
    ...overrides,
  };
}

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  client.setCsrfToken('csrf-syslog');
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={['/syslog']}>
          <SyslogPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

function pathOf(input: RequestInfo | URL): string {
  return new URL(String(input), 'http://localhost').pathname;
}

function callsFor(path: string, method: string) {
  return fetchMock.mock.calls.filter(([input, init]) => (
    pathOf(input as RequestInfo | URL) === path
    && (((init as RequestInit | undefined)?.method ?? 'GET') === method)
  ));
}

beforeEach(() => {
  fetchMock.mockReset();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('SyslogPage status and configuration', () => {
  it('renders default source switches, runtime status, and per-source counters', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      if (pathOf(input) === '/api/v1/syslog') return json(makeResponse());
      throw new Error(`unexpected request ${pathOf(input)}`);
    });
    renderPage();

    expect(await screen.findByRole('heading', { name: '日志外发' })).toBeInTheDocument();
    expect(await screen.findByText('已连接')).toBeInTheDocument();
    expect(screen.getByText('配置文件')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: '启用日志外发' })).toBeChecked();
    expect(screen.getByRole('switch', { name: 'WAF 安全事件' })).toBeChecked();
    expect(screen.getByRole('switch', { name: '审计日志' })).not.toBeChecked();
    expect(screen.getByRole('switch', { name: '收集运维日志' })).not.toBeChecked();
    expect(screen.queryByRole('switch', { name: 'NGINX 错误日志' })).not.toBeInTheDocument();
    const stats = screen.getByRole('region', { name: '日志来源发送统计' });
    expect(within(stats).getAllByText('12').length).toBeGreaterThan(0);
    expect(within(stats).getByText('已开启')).toBeInTheDocument();
  });

  it('saves TLS transport, source switches, and explicit insecure skip with CSRF', async () => {
    let putBody: SyslogConfig | null = null;
    const initial = makeConfig();
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = pathOf(input);
      const method = init?.method ?? 'GET';
      if (path === '/api/v1/syslog' && method === 'GET') return json(makeResponse(initial));
      if (path === '/api/v1/syslog' && method === 'PUT') {
        putBody = JSON.parse(String(init?.body)) as SyslogConfig;
        return json(makeResponse(putBody, {
          source: 'override',
          has_override: true,
          runtime: makeRuntime({
            transport: 'tls',
            address: putBody.address,
            tls_insecure_skip_verify: true,
            lanes: {
              events: {
                ...makeRuntime().lanes.events,
                enabled: true,
              },
              audit: {
                ...makeRuntime().lanes.audit,
                enabled: true,
              },
              ops: {
                ...makeRuntime().lanes.ops,
                enabled: true,
              },
            },
          }),
        }));
      }
      throw new Error(`unexpected request ${method} ${path}`);
    });

    renderPage();
    await screen.findByRole('heading', { name: '日志外发' });

    fireEvent.change(screen.getByLabelText(/传输方式/), { target: { value: 'tls' } });
    fireEvent.change(screen.getByLabelText(/目标地址/), {
      target: { value: 'siem.example:6514' },
    });
    fireEvent.change(screen.getByLabelText('CA 文件'), {
      target: { value: '/run/secrets/syslog-ca.pem' },
    });
    fireEvent.click(screen.getByRole('switch', { name: '跳过 TLS 证书校验（不安全）' }));
    expect(await screen.findByText(/已允许跳过 TLS 证书校验/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('switch', { name: '审计日志' }));
    fireEvent.click(screen.getByRole('switch', { name: '收集运维日志' }));
    fireEvent.change(screen.getByLabelText('运维日志最小级别'), {
      target: { value: 'debug' },
    });
    fireEvent.click(screen.getByRole('button', { name: '保存并应用' }));

    await waitFor(() => expect(putBody).not.toBeNull());
    const call = callsFor('/api/v1/syslog', 'PUT')[0];
    const init = call[1] as RequestInit;
    expect(new Headers(init.headers).get('content-type')).toBe('application/json');
    expect(new Headers(init.headers).get('x-csrf-token')).toBe('csrf-syslog');
    expect(putBody).toMatchObject({
      enabled: true,
      transport: 'tls',
      address: 'siem.example:6514',
      sources: {
        events: true,
        audit: true,
        ops: {
          enabled: true,
          min_level: 'debug',
        },
      },
      tls: {
        ca_file: '/run/secrets/syslog-ca.pem',
        insecure_skip_verify: true,
      },
    });
    expect(putBody).not.toBeNull();
    expect(JSON.stringify(putBody)).not.toContain('PRIVATE KEY');

    expect(await screen.findByText('UI 覆盖')).toBeInTheDocument();
    expect(await screen.findByText('日志外发配置已保存并应用')).toBeInTheDocument();
  });

  it('validates required connection fields before sending a request', async () => {
    const initial = makeConfig({
      enabled: false,
      transport: '',
      address: '',
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      if (pathOf(input) === '/api/v1/syslog') return json(makeResponse(initial));
      throw new Error(`unexpected request ${pathOf(input)}`);
    });
    renderPage();
    await screen.findByRole('heading', { name: '日志外发' });

    fireEvent.click(screen.getByRole('switch', { name: '启用日志外发' }));
    fireEvent.click(screen.getByRole('button', { name: '保存并应用' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      '启用日志外发时必须选择传输方式。',
    );
    expect(callsFor('/api/v1/syslog', 'PUT')).toHaveLength(0);

    fireEvent.change(screen.getByLabelText(/传输方式/), { target: { value: 'tcp' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并应用' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      '启用日志外发时必须填写目标地址。',
    );
    expect(callsFor('/api/v1/syslog', 'PUT')).toHaveLength(0);
  });

  it('preserves user input and reports server apply failures', async () => {
    const initial = makeConfig();
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (pathOf(input) === '/api/v1/syslog' && method === 'GET') {
        return json(makeResponse(initial));
      }
      if (pathOf(input) === '/api/v1/syslog' && method === 'PUT') {
        return problem(422, 'Unprocessable Entity', 'TLS file missing');
      }
      throw new Error(`unexpected request ${method} ${pathOf(input)}`);
    });
    renderPage();
    await screen.findByRole('heading', { name: '日志外发' });
    const address = screen.getByLabelText(/目标地址/) as HTMLInputElement;
    fireEvent.change(address, { target: { value: 'changed.example:514' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并应用' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('配置校验失败');
    expect(address.value).toBe('changed.example:514');
    expect(await screen.findByText('保存日志外发配置失败')).toBeInTheDocument();
    expect(screen.getByText('有未保存修改')).toBeInTheDocument();
  });

  it('resets the UI override only after confirmation and updates state', async () => {
    const baseline = makeConfig({
      address: 'baseline.example:514',
    });
    const override = makeConfig({
      address: 'override.example:514',
      sources: { ...baseline.sources, audit: true },
    });
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (pathOf(input) === '/api/v1/syslog' && method === 'GET') {
        return json(makeResponse(override, {
          source: 'override',
          has_override: true,
          baseline,
        }));
      }
      if (pathOf(input) === '/api/v1/syslog' && method === 'DELETE') {
        return json(makeResponse(baseline, {
          source: 'config',
          has_override: false,
          baseline,
        }));
      }
      throw new Error(`unexpected request ${method} ${pathOf(input)}`);
    });
    renderPage();
    await screen.findByRole('heading', { name: '日志外发' });
    expect(screen.getByText('UI 覆盖')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: '恢复配置文件默认' }));

    await waitFor(() => expect(confirm).toHaveBeenCalled());
    await waitFor(() => expect(callsFor('/api/v1/syslog', 'DELETE')).toHaveLength(1));
    expect(new Headers((callsFor('/api/v1/syslog', 'DELETE')[0][1] as RequestInit).headers)
      .get('x-csrf-token')).toBe('csrf-syslog');
    expect(await screen.findByText('配置文件')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '恢复配置文件默认' })).toBeDisabled();
    expect(screen.getByLabelText(/目标地址/)).toHaveValue('baseline.example:514');
  });

  it('sends a test message and shows both success and failure feedback', async () => {
    let attempts = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (pathOf(input) === '/api/v1/syslog' && method === 'GET') {
        return json(makeResponse());
      }
      if (pathOf(input) === '/api/v1/syslog/test' && method === 'POST') {
        attempts += 1;
        if (attempts === 1) {
          return json({ ok: true, tested_at: '2026-12-21T08:05:00Z' });
        }
        return problem(502, 'Bad Gateway', 'connection refused');
      }
      throw new Error(`unexpected request ${method} ${pathOf(input)}`);
    });
    renderPage();
    await screen.findByRole('heading', { name: '日志外发' });
    fireEvent.click(screen.getByRole('button', { name: '发送测试日志' }));
    expect(await screen.findByText(/测试日志已发送（/)).toBeInTheDocument();
    expect(callsFor('/api/v1/syslog/test', 'POST')).toHaveLength(1);

    fireEvent.click(screen.getByRole('button', { name: '发送测试日志' }));
    expect(await screen.findByText('发送测试日志失败')).toBeInTheDocument();
    expect(callsFor('/api/v1/syslog/test', 'POST')).toHaveLength(2);
  });

  it('shows unavailable runtime and invalid override guidance', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      if (pathOf(input) === '/api/v1/syslog') {
        return json(makeResponse(makeConfig(), {
          source: 'override_invalid',
          has_override: true,
          override_error: 'persisted syslog config checksum mismatch',
          runtime: {
            ...makeRuntime(),
            available: false,
            connected: false,
            enabled: false,
            last_error: 'logd syslog control socket is unavailable',
          },
        }));
      }
      throw new Error(`unexpected request ${pathOf(input)}`);
    });
    renderPage();
    expect(await screen.findByText('覆盖无效')).toBeInTheDocument();
    expect(await screen.findByText(/已保存的 UI 覆盖配置无效/)).toBeInTheDocument();
    expect(await screen.findByText(/无法读取 logd 运行状态/)).toBeInTheDocument();
    expect(screen.getByText('控制通道不可用')).toBeInTheDocument();
  });
});
