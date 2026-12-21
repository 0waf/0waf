import { describe, expect, it } from 'vitest';
import {
  auditActionLabel,
  auditDetailEntries,
  auditResourceTypeLabel,
} from './auditPresentation';

describe('syslog audit presentation', () => {
  it('labels syslog actions, resource, and non-secret detail fields', () => {
    expect(auditActionLabel('syslog.configure')).toBe('配置日志外发');
    expect(auditActionLabel('syslog.reset')).toBe('恢复日志外发默认配置');
    expect(auditResourceTypeLabel('syslog')).toBe('日志外发');
    expect(auditDetailEntries({
      enabled: true,
      transport: 'tls',
      sources_audit: false,
      tls_insecure_skip_verify: true,
      ca_file: '/run/secrets/ca.pem',
    })).toEqual([
      { key: 'enabled', label: '启用状态', value: '是' },
      { key: 'transport', label: '传输方式', value: 'tls' },
      { key: 'sources_audit', label: '审计日志来源', value: '否' },
      { key: 'tls_insecure_skip_verify', label: '跳过 TLS 校验', value: '是' },
    ]);
  });
});
