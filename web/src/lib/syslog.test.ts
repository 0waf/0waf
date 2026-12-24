import { describe, expect, it } from 'vitest';
import type { SyslogConfig } from '../api/types';
import { syslogRuntimePresentation, validateSyslogConfig } from './syslog';

function config(overrides: Partial<SyslogConfig> = {}): SyslogConfig {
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

describe('syslog form helpers', () => {
  it('accepts valid TCP/TLS configs including explicit skip verification', () => {
    expect(validateSyslogConfig(config())).toBeNull();
    expect(validateSyslogConfig(config({
      transport: 'tls',
      address: '[::1]:6514',
      tls: {
        server_name: 'localhost',
        ca_file: '/run/secrets/ca.pem',
        client_cert_file: '/run/secrets/client.crt',
        client_key_file: '/run/secrets/client.key',
        insecure_skip_verify: true,
      },
    }))).toBeNull();
  });

  it('rejects missing required fields, bad TLS combinations, and invalid ranges', () => {
    expect(validateSyslogConfig(config({ transport: '' }))).toContain('传输方式');
    expect(validateSyslogConfig(config({ address: '' }))).toContain('目标地址');
    expect(validateSyslogConfig(config({ address: 'siem.example' }))).toContain('host:port');
    expect(validateSyslogConfig(config({ timeout: '2m' }))).toContain('超时');
    expect(validateSyslogConfig(config({ max_message_bytes: 100 }))).toContain('最大消息');
    expect(validateSyslogConfig(config({
      transport: 'udp',
      max_message_bytes: 65520,
    }))).toContain('65507');
    expect(validateSyslogConfig(config({
      tls: { ...config().tls, ca_file: '/run/secrets/ca.pem' },
    }))).toContain('仅');
    expect(validateSyslogConfig(config({
      transport: 'tls',
      tls: { ...config().tls, client_cert_file: '/run/secrets/client.crt' },
    }))).toContain('同时配置');
  });

  it('presents runtime connection states without leaking raw status values', () => {
    const lane = {
      enabled: true,
      sent: 0,
      failed: 0,
      queue_dropped: 0,
      oversized_dropped: 0,
      queue_depth: 0,
      queue_capacity: 2048,
      queue_bytes: 0,
      queue_max_bytes: 8388608,
    };
    const runtime = {
      available: true,
      enabled: true,
      connected: true,
      reconnects: 0,
      lanes: { events: lane, audit: lane, ops: lane },
      ingest_rejected: 0,
      config_change_dropped: 0,
    };
    expect(syslogRuntimePresentation(config(), runtime)).toEqual({
      label: '已连接',
      tone: 'ok',
    });
    expect(syslogRuntimePresentation(config(), { ...runtime, connected: false })).toEqual({
      label: '已启用，未连接',
      tone: 'warn',
    });
    expect(syslogRuntimePresentation(config({ enabled: false }), runtime)).toEqual({
      label: '未启用',
      tone: 'neutral',
    });
    expect(syslogRuntimePresentation(config(), { ...runtime, available: false })).toEqual({
      label: '控制通道不可用',
      tone: 'danger',
    });
  });
});
