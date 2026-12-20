import type {
  AllowlistPath,
  BodyMode,
  BodyOverflow,
  CCAction,
  CCPathKey,
  GeoMode,
  GeoUnknown,
} from '../api/types';

export const POLICY_SCHEMA_VERSION = 1;

export const MAX_CUSTOM_RULE_REFS = 256;
export const MAX_CUSTOM_RULE_ID_BYTES = 256;

export const HTTP_METHODS = [
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
  'CONNECT',
  'TRACE',
] as const;

export const BYPASS_BITS = {
  geo: 1,
  cc: 2,
  http: 4,
  common: 8,
  vuln: 16,
  ban: 32,
} as const;

export const MAX_BYPASS_MASK = 63;
export const MAX_RULE_ID_BYTES = 256;
export const MAX_ALLOWLIST_RULES = 4096;
export const MAX_CIDR_BYTES = 64;
export const MAX_POLICY_PATH_BYTES = 4096;
export const MAX_EXCEPTION_RULES = 4096;
export const MAX_EXCEPTION_CIDRS = 64;
export const MAX_EXCEPTION_TARGET_BYTES = 512;
export const MAX_CC_RULES = 4096;
export const MIN_CC_THRESHOLD = 1;
export const MAX_CC_THRESHOLD = 1_000_000;
export const MIN_CC_WINDOW_SECONDS = 1;
export const MAX_CC_WINDOW_SECONDS = 86_400;
export const MIN_CC_STATUS = 400;
export const MAX_CC_STATUS = 599;
export const MAX_GEO_COUNTRIES = 249;
export const MIN_WINDOW_BYTES = 8192;
export const MAX_WINDOW_BYTES = 1_048_576;
export const MIN_OVERLAP_BYTES = 1024;
export const MIN_STREAM_LIMIT_BYTES = 1;
export const MAX_STREAM_LIMIT_BYTES = 1_073_741_824;
export const MIN_HTTP_URL_BYTES = 1;
export const MAX_HTTP_URL_BYTES = 1_048_576;
export const MIN_HTTP_HEADER_COUNT = 1;
export const MAX_HTTP_HEADER_COUNT = 10_000;
export const MIN_HTTP_HEADER_BYTES = 1;
export const MAX_HTTP_HEADER_BYTES = 16_777_216;
export const MIN_HTTP_BODY_BYTES = 1;
export const MAX_HTTP_BODY_BYTES = 1_073_741_824;
export const MIN_HTTP_UPLOAD_BYTES = 0;
export const MAX_HTTP_UPLOAD_BYTES = 1_073_741_824;
export const MAX_ALLOWED_CONTENT_TYPES = 64;
export const MAX_CONTENT_TYPE_BYTES = 256;
export const MAX_RULE_OVERRIDES = 4096;

export function utf8ByteLength(value: string): number {
  let bytes = 0;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        index += 1;
      } else {
        bytes += 3;
      }
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

export function isStandardHttpMethod(value: string): boolean {
  return (HTTP_METHODS as readonly string[]).includes(value);
}

export function isPolicyMode(value: unknown): value is 'observe' | 'enforce' {
  return value === 'observe' || value === 'enforce';
}

export function isPolicyFailMode(value: unknown): value is 'open' | 'closed' {
  return value === 'open' || value === 'closed';
}

export function isPolicyBlockLevel(value: unknown): value is 'high' | 'medium' | 'low' {
  return value === 'high' || value === 'medium' || value === 'low';
}

export function isGeoModeValue(value: unknown): value is GeoMode {
  return value === 'block' || value === 'observe';
}

export function isGeoUnknownValue(value: unknown): value is GeoUnknown {
  return value === 'allow' || value === 'block';
}

export function isCCKeyValue(value: unknown): value is CCPathKey {
  return value === 'ip' || value === 'ip+path';
}

export function isCCActionValue(value: unknown): value is CCAction {
  return value === 'block' || value === 'observe';
}

export function isBodyModeValue(value: unknown): value is BodyMode {
  return value === 'header_only' || value === 'stream' || value === 'buffer';
}

export function isBodyOverflowValue(value: unknown): value is BodyOverflow {
  return value === 'block' || value === 'observe' || value === 'allow';
}

export function isPolicyPathType(value: unknown): value is AllowlistPath['type'] {
  return value === 'any' || value === 'exact' || value === 'prefix';
}

export function isValidCountryCode(value: string): boolean {
  return /^[A-Z]{2}$/.test(value);
}

export function customRuleRefCountError(count: number): string | null {
  if (count <= MAX_CUSTOM_RULE_REFS) return null;
  return `自定义规则引用最多允许 ${MAX_CUSTOM_RULE_REFS} 条（当前 ${count} 条）。`;
}

export function customRuleRefIdError(
  ruleId: string,
  duplicate: boolean,
): string | null {
  if (ruleId === '') return '规则 ID 不能为空。';
  if (utf8ByteLength(ruleId) > MAX_CUSTOM_RULE_ID_BYTES) {
    return `规则 ID 超过 ${MAX_CUSTOM_RULE_ID_BYTES} 字节上限。`;
  }
  if (duplicate) return '规则 ID 重复。';
  return null;
}

export function customRuleRefEnabledError(enabled: unknown): string | null {
  if (enabled === undefined || enabled === null || typeof enabled === 'boolean') {
    return null;
  }
  return '规则启用状态必须是布尔值。';
}

export function customRuleRefModeError(mode: unknown): string | null {
  if (mode === undefined || mode === null) return null;
  if (mode !== 'observe' && mode !== 'block') {
    return '规则模式必须是 observe 或 block。';
  }
  return null;
}
