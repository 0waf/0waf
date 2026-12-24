import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createHttpClient } from './client';
import type { SyslogConfig, SyslogResponse } from './types';
import { jsonResponse as json } from '../test/http';

const fetchMock = vi.fn();

function client() {
  return createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
}

const config: SyslogConfig = {
  enabled: true,
  transport: 'tls',
  address: 'siem.example:6514',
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
};

const response: SyslogResponse = {
  config,
  source: 'override',
  has_override: true,
  baseline: config,
  runtime: {
    available: true,
    enabled: true,
    connected: true,
    transport: 'tls',
    address: 'siem.example:6514',
    reconnects: 0,
    lanes: {
      events: {
        enabled: true,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
      audit: {
        enabled: false,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
      ops: {
        enabled: false,
        sent: 0,
        failed: 0,
        queue_dropped: 0,
        oversized_dropped: 0,
        queue_depth: 0,
        queue_capacity: 2048,
        queue_bytes: 0,
        queue_max_bytes: 8388608,
      },
    },
    ingest_rejected: 0,
    config_change_dropped: 0,
  },
};

beforeEach(() => {
  fetchMock.mockReset();
});

describe('syslog API endpoints', () => {
  it('gets, updates, resets, and tests syslog configuration with CSRF', async () => {
    const api = client();
    api.setCsrfToken('csrf-syslog');
    fetchMock
      .mockResolvedValueOnce(json(response))
      .mockResolvedValueOnce(json(response))
      .mockResolvedValueOnce(json({ ...response, source: 'config', has_override: false }))
      .mockResolvedValueOnce(json({ ok: true, tested_at: '2026-12-21T08:00:00Z' }));

    await expect(api.getSyslog()).resolves.toMatchObject({ has_override: true });
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/syslog');

    await api.updateSyslog(config);
    const putInit = fetchMock.mock.calls[1][1] as RequestInit;
    expect((fetchMock.mock.calls[1][0] as string)).toBe('/api/v1/syslog');
    expect(putInit.method).toBe('PUT');
    expect(JSON.parse(String(putInit.body))).toEqual(config);
    expect(new Headers(putInit.headers).get('x-csrf-token')).toBe('csrf-syslog');

    await api.resetSyslog();
    const deleteInit = fetchMock.mock.calls[2][1] as RequestInit;
    expect((fetchMock.mock.calls[2][0] as string)).toBe('/api/v1/syslog');
    expect(deleteInit.method).toBe('DELETE');
    expect(new Headers(deleteInit.headers).get('x-csrf-token')).toBe('csrf-syslog');

    await expect(api.testSyslog()).resolves.toEqual({
      ok: true,
      tested_at: '2026-12-21T08:00:00Z',
    });
    const testInit = fetchMock.mock.calls[3][1] as RequestInit;
    expect(fetchMock.mock.calls[3][0]).toBe('/api/v1/syslog/test');
    expect(testInit.method).toBe('POST');
    expect(new Headers(testInit.headers).get('x-csrf-token')).toBe('csrf-syslog');
  });
});
