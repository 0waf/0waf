import { toProblem } from '../api/client';
import type { RuleFeedHistoryEntry } from '../api/types';
import { formatBytes } from './format';

export const MAX_RULE_PACKAGE_BYTES = 8 * 1024 * 1024;

export function sourceLabel(source: string): string {
  switch (source) {
    case 'feed':
      return '在线规则源';
    case 'offline':
      return '离线导入';
    case 'none':
    case '':
      return '未加载';
    default:
      return source;
  }
}

export function channelLabel(channel: string): string {
  switch (channel) {
    case 'free':
      return '免费通道';
    case 'subscription':
      return '订阅通道';
    case 'offline':
      return '离线导入';
    case '':
      return '—';
    default:
      return channel;
  }
}

export function checkStatusPresentation(status: string): {
  label: string;
  tone: 'ok' | 'danger' | 'neutral';
} {
  switch (status) {
    case 'ok':
      return { label: '成功', tone: 'ok' };
    case 'failed':
      return { label: '失败', tone: 'danger' };
    case '':
      return { label: '尚未检查', tone: 'neutral' };
    default:
      return { label: '未知', tone: 'neutral' };
  }
}

export function isRuleHistoryActive(
  entry: Pick<RuleFeedHistoryEntry, 'id' | 'active'>,
  activeHistoryId?: string,
): boolean {
  return entry.active || Boolean(activeHistoryId && entry.id === activeHistoryId);
}

function scrubSecrets(value: string, secrets: string[]): string {
  let output = value.replace(
    /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi,
    'Bearer [REDACTED]',
  );
  const candidates = [...new Set(secrets.flatMap((secret) => [secret, secret.trim()]))]
    .filter((secret) => secret.length >= 3)
    .sort((left, right) => right.length - left.length);
  for (const secret of candidates) {
    output = output.split(secret).join('[REDACTED]');
  }
  return output;
}

const ABSOLUTE_URL_PATTERN = /\b[a-z][a-z0-9+.-]*:\/\/[^\s<>"'`]+/gi;
const QUERY_PARAM_PATTERN = /([?&][A-Za-z0-9_.~%:-]+=)([^&#\s"'<>]+)/g;

/**
 * Removes URL userinfo, query values, and fragments from diagnostics and
 * operator-facing URL displays. Query parameters are replaced with a marker so
 * secrets never reach the UI or copied error text.
 */
export function redactURLSecrets(value: string): string {
  if (!value) return value;
  const redacted = value.replace(ABSOLUTE_URL_PATTERN, (match) => {
    let candidate = match;
    let trailing = '';
    while (candidate.length > 0 && /[.,;:)\]}]+$/.test(candidate)) {
      trailing = candidate.slice(-1) + trailing;
      candidate = candidate.slice(0, -1);
    }
    try {
      const parsed = new URL(candidate);
      const hadQuery = parsed.search.length > 0 || candidate.includes('?');
      parsed.username = '';
      parsed.password = '';
      parsed.search = '';
      parsed.hash = '';
      return `${parsed.toString()}${hadQuery ? '?[REDACTED]' : ''}${trailing}`;
    } catch {
      let fallback = candidate;
      const scheme = fallback.indexOf('://');
      const at = fallback.lastIndexOf('@');
      if (scheme >= 0 && at > scheme + 3) {
        fallback = `${fallback.slice(0, scheme + 3)}${fallback.slice(at + 1)}`;
      }
      const query = fallback.indexOf('?');
      if (query >= 0) fallback = `${fallback.slice(0, query)}?[REDACTED]`;
      const fragment = fallback.indexOf('#');
      if (fragment >= 0) fallback = fallback.slice(0, fragment);
      return `${fallback}${trailing}`;
    }
  });
  return redacted.replace(QUERY_PARAM_PATTERN, '$1[REDACTED]');
}

/**
 * Returns a single-line operator-facing error message. Any supplied secrets
 * and Bearer values are redacted, and URL userinfo/query/fragment secrets are
 * removed before display.
 */
export function sanitizeRuleFeedError(
  error: unknown,
  secrets: string[] = [],
): string {
  const problem = toProblem(error);
  const raw = typeof error === 'string'
    ? error
    : problem.detail?.trim() || problem.title || '';
  const sanitized = redactURLSecrets(scrubSecrets(raw, secrets))
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 500);
  return sanitized || '操作未完成，请稍后重试。';
}

/**
 * Offline import failures intentionally show only status-based copy so an
 * uploaded rule package's contents can never be echoed back into the UI.
 */
export function ruleImportFailureMessage(error: unknown): string {
  const { status } = toProblem(error);
  switch (status) {
    case 0:
      return '无法连接控制面，规则包未导入，当前规则保持不变。';
    case 400:
      return '规则包格式或内容校验失败，当前规则保持不变。';
    case 401:
      return '登录状态已失效，请重新登录后再导入。';
    case 403:
      return '没有导入规则包的权限。';
    case 409:
      return '规则包与当前策略或已引用规则冲突，规则保持不变。';
    case 413:
      return '规则包超过允许大小，未上传。';
    case 422:
      return '规则包未通过校验，当前规则保持不变。';
    case 503:
      return '规则部署服务暂时不可用，规则包未应用，当前规则保持不变。';
    default:
      return '导入规则包失败，当前规则保持不变，请稍后重试。';
  }
}

export function validateRulePackageFile(
  file: Pick<File, 'name' | 'size' | 'type'>,
): string | null {
  if (!file.name.trim().toLowerCase().endsWith('.json')) {
    return '文件格式不支持；请选择 .json 规则包文件。';
  }
  if (file.size <= 0) {
    return '文件为空（0 B），请选择有效的 JSON 规则包。';
  }
  if (file.size > MAX_RULE_PACKAGE_BYTES) {
    return `文件过大（${formatBytes(file.size)}），规则包不能超过 ${formatBytes(MAX_RULE_PACKAGE_BYTES)}。`;
  }
  return null;
}

export function validateRulePackageText(text: string): string | null {
  if (!text.trim()) {
    return '文件为空，请选择有效的 JSON 规则包。';
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return '文件不是有效的 JSON 格式，请检查规则包文件。';
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return '规则包格式错误：根节点必须是 JSON 对象。';
  }
  const record = parsed as Record<string, unknown>;
  if ('rules' in record && !Array.isArray(record.rules)) {
    return '规则包格式错误：rules 必须是数组。';
  }
  if (
    'schema_version' in record
    && (typeof record.schema_version !== 'number' || !Number.isFinite(record.schema_version))
  ) {
    return '规则包格式错误：schema_version 必须是数字。';
  }
  return null;
}

export function readRulePackageFile(file: File): Promise<string> {
  if (typeof file.text === 'function') {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      resolve(typeof reader.result === 'string' ? reader.result : '');
    };
    reader.onerror = () => reject(new Error('file read failed'));
    reader.readAsText(file);
  });
}
