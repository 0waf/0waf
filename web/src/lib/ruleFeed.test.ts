import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import {
  MAX_RULE_PACKAGE_BYTES,
  channelLabel,
  checkStatusPresentation,
  isRuleHistoryActive,
  redactURLSecrets,
  ruleImportFailureMessage,
  sanitizeRuleFeedError,
  sourceLabel,
  validateRulePackageFile,
  validateRulePackageText,
} from './ruleFeed';

function file(name: string, size: number, type = 'application/json') {
  return { name, size, type } as Pick<File, 'name' | 'size' | 'type'>;
}

describe('rule feed presentation helpers', () => {
  it('maps source, channel, and check states to operator-facing labels', () => {
    expect(sourceLabel('feed')).toBe('在线规则源');
    expect(sourceLabel('offline')).toBe('离线导入');
    expect(sourceLabel('none')).toBe('未加载');
    expect(sourceLabel('custom')).toBe('custom');
    expect(channelLabel('free')).toBe('免费通道');
    expect(channelLabel('subscription')).toBe('订阅通道');
    expect(channelLabel('offline')).toBe('离线导入');
    expect(channelLabel('')).toBe('—');
    expect(checkStatusPresentation('ok')).toEqual({ label: '成功', tone: 'ok' });
    expect(checkStatusPresentation('failed')).toEqual({ label: '失败', tone: 'danger' });
    expect(checkStatusPresentation('')).toEqual({ label: '尚未检查', tone: 'neutral' });
    expect(checkStatusPresentation('other')).toEqual({ label: '未知', tone: 'neutral' });
  });

  it('treats either the active flag or active history id as the current version', () => {
    expect(isRuleHistoryActive({ id: 'rfh_1', active: true }, 'rfh_2')).toBe(true);
    expect(isRuleHistoryActive({ id: 'rfh_2', active: false }, 'rfh_2')).toBe(true);
    expect(isRuleHistoryActive({ id: 'rfh_1', active: false }, 'rfh_2')).toBe(false);
  });

  it('redacts secrets and bearer values from backend error details', () => {
    const secret = 'wrm_live_token_123456';
    expect(sanitizeRuleFeedError(
      new Error(`upstream rejected ${secret} with Authorization: Bearer another-secret`),
      [secret],
    )).toBe(
      'upstream rejected [REDACTED] with Authorization: Bearer [REDACTED]',
    );
    expect(sanitizeRuleFeedError('line one\nline two')).toBe('line one line two');
    expect(sanitizeRuleFeedError('')).toBe('操作未完成，请稍后重试。');
  });

  it('redacts URL userinfo, query values, and fragments from errors and displays', () => {
    const raw = 'Get "https://user:pass@rules.example.com/feed?token=QUERY_SECRET&channel=x#frag": dial failed';
    expect(redactURLSecrets(raw)).toBe(
      'Get "https://rules.example.com/feed?[REDACTED]": dial failed',
    );
    const message = sanitizeRuleFeedError(raw);
    expect(message).toContain('[REDACTED]');
    expect(message).not.toContain('QUERY_SECRET');
    expect(message).not.toContain('user:pass');
    expect(message).not.toContain('#frag');
    expect(redactURLSecrets('/feed?token=REL_SECRET&next=1'))
      .toBe('/feed?token=[REDACTED]&next=[REDACTED]');
  });

  it('returns status-based safe copy for offline import failures', () => {
    const error = new ApiError({
      type: 'about:blank',
      title: 'Bad Request',
      status: 400,
      detail: '规则包无效：SECRET_FILE_CONTENT',
    });
    const message = ruleImportFailureMessage(error);
    expect(message).toContain('规则包格式或内容校验失败');
    expect(message).not.toContain('SECRET_FILE_CONTENT');
    expect(ruleImportFailureMessage(new ApiError({
      type: 'about:blank',
      title: 'Unauthorized',
      status: 401,
    }))).toContain('登录状态已失效');
    expect(ruleImportFailureMessage(new Error('network down')))
      .toContain('无法连接控制面');
  });
});

describe('rule package validation', () => {
  it('reports file format, empty file, and size errors with the actual size', () => {
    expect(validateRulePackageFile(file('rules.txt', 12))).toContain('.json');
    expect(validateRulePackageFile(file('rules.json', 0))).toContain('0 B');
    const oversized = validateRulePackageFile(
      file('rules.json', MAX_RULE_PACKAGE_BYTES + 1),
    );
    expect(oversized).toContain('文件过大');
    expect(oversized).toContain('8.0 MiB');
    expect(validateRulePackageFile(file('RULES.JSON', 128))).toBeNull();
  });

  it('validates JSON syntax and basic package shape without echoing file text', () => {
    const marker = 'UNIQUE_RULE_PACKAGE_MARKER';
    expect(validateRulePackageText('')).toContain('文件为空');
    expect(validateRulePackageText(`{"rules": ["${marker}"`))
      .toBe('文件不是有效的 JSON 格式，请检查规则包文件。');
    expect(validateRulePackageText('[]')).toContain('根节点必须是 JSON 对象');
    expect(validateRulePackageText(`{"rules": "${marker}"}`)).toContain('rules 必须是数组');
    expect(validateRulePackageText('{"schema_version": "1", "rules": []}'))
      .toContain('schema_version 必须是数字');
    expect(validateRulePackageText(`{"schema_version": 1, "rules": []} // ${marker}`))
      .not.toContain(marker);
    expect(validateRulePackageText('{"schema_version":1,"rules":[]}')).toBeNull();
    expect(validateRulePackageText(JSON.stringify({
      key_id: 'v1',
      algorithm: 'ed25519',
      signature: 'c2lnbmF0dXJl',
      payload: {
        schema_version: 1,
        sequence: 4,
        published_at: '2026-12-20T10:00:00Z',
        ruleset_version: 'sha256:abc',
        rules: [],
      },
    }))).toBeNull();
  });
});
