import { describe, expect, it } from 'vitest';
import {
  MAX_CUSTOM_CONFIG_BYTES,
  normalizeCustomConfig,
  validateCustomConfig,
} from './customConfig';

describe('custom config helpers', () => {
  it('normalizes CRLF and trims outer whitespace', () => {
    expect(normalizeCustomConfig('  # note\r\nadd_header X-Test 1 always;\r\n')).toBe(
      '# note\nadd_header X-Test 1 always;',
    );
  });

  it('accepts balanced directives, nested blocks, comments, and quoted braces', () => {
    expect(validateCustomConfig('')).toBeNull();
    expect(validateCustomConfig(`
      # comment with unbalanced }
      add_header X-Test "a { b }" always;
      location /health {
        return 200;
      }
    `)).toBeNull();
  });

  it('rejects unbalanced braces, quotes, control characters, and oversized input', () => {
    expect(validateCustomConfig('location /x {')).toBe('附加配置花括号不匹配。');
    expect(validateCustomConfig('}')).toBe('附加配置包含多余的右花括号。');
    expect(validateCustomConfig('add_header X "bad;')).toBe('附加配置包含未闭合的引号。');
    expect(validateCustomConfig('add_header X 1\x00;')).toBe('附加配置包含非法控制字符。');
    expect(validateCustomConfig('x'.repeat(MAX_CUSTOM_CONFIG_BYTES + 1)))
      .toContain('字节上限');
  });
});
