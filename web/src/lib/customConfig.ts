import { utf8ByteLength } from './policyRules';

export const MAX_CUSTOM_CONFIG_BYTES = 16 * 1024;

/** Mirror the Go normalizer for the optional per-site NGINX snippet. */
export function normalizeCustomConfig(value: string): string {
  return value.replace(/\r\n?/g, '\n').trim();
}

/** Validate the bounded server-block snippet before submitting it. */
export function validateCustomConfig(value: string): string | null {
  const normalized = value.replace(/\r\n?/g, '\n');
  if (utf8ByteLength(normalized) > MAX_CUSTOM_CONFIG_BYTES) {
    return `附加配置超过 ${MAX_CUSTOM_CONFIG_BYTES} 字节上限。`;
  }
  for (let index = 0; index < normalized.length; index += 1) {
    const code = normalized.charCodeAt(index);
    if (code === 0x0a || code === 0x09) continue;
    if (code < 0x20 || code === 0x7f) {
      return '附加配置包含非法控制字符。';
    }
  }

  let state: 'normal' | 'single' | 'double' | 'comment' = 'normal';
  let depth = 0;
  for (let index = 0; index < normalized.length; index += 1) {
    const ch = normalized[index];
    if (state === 'comment') {
      if (ch === '\n') state = 'normal';
      continue;
    }
    if (state === 'single' || state === 'double') {
      if (ch === '\\' && index + 1 < normalized.length) {
        index += 1;
        continue;
      }
      if ((state === 'single' && ch === '\'') || (state === 'double' && ch === '"')) {
        state = 'normal';
      }
      continue;
    }
    if (ch === '#') {
      state = 'comment';
    } else if (ch === '\'') {
      state = 'single';
    } else if (ch === '"') {
      state = 'double';
    } else if (ch === '\\') {
      if (index + 1 < normalized.length) index += 1;
    } else if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth < 0) return '附加配置包含多余的右花括号。';
    }
  }
  if (state === 'single' || state === 'double') {
    return '附加配置包含未闭合的引号。';
  }
  if (depth !== 0) {
    return '附加配置花括号不匹配。';
  }
  return null;
}
