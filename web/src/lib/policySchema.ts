import type {
  AllowlistPolicy,
  AllowlistPath,
  AllowlistRule,
  BodyWafPolicy,
  CCRule,
  CCPolicy,
  CommonWafPolicy,
  CustomRuleRef,
  ExceptionPath,
  ExceptionRule,
  ExceptionTarget,
  ExceptionsPolicy,
  GeoPolicy,
  HttpPolicy,
  PolicyDocument,
  VulnWafPolicy,
  WafPolicy,
} from '../api/types';
import {
  MAX_CC_STATUS,
  MAX_CC_THRESHOLD,
  MAX_CC_WINDOW_SECONDS,
  MIN_CC_STATUS,
  MIN_CC_THRESHOLD,
  MIN_CC_WINDOW_SECONDS,
  customRuleRefCountError,
  customRuleRefEnabledError,
  customRuleRefIdError,
  customRuleRefModeError,
  isBodyModeValue,
  isBodyOverflowValue,
  isPolicyBlockLevel,
  isPolicyFailMode,
  isPolicyMode,
  isCCActionValue,
  isCCKeyValue,
  isGeoModeValue,
  isGeoUnknownValue,
  isPolicyPathType,
  isValidCountryCode,
} from './policyRules';


function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function normalizeBooleanRecord(value: unknown, field: string): Record<string, boolean> {
  if (value === undefined || value === null) return {};
  if (!isRecord(value)) {
    throw new Error(`${field} 必须是布尔值映射。`);
  }
  const normalized: Record<string, boolean> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item !== 'boolean') {
      throw new Error(`${field}.${key} 必须是布尔值。`);
    }
    normalized[key] = item;
  }
  return normalized;
}

export function normalizeCustomRuleRefs(value: unknown): CustomRuleRef[] {
  if (!Array.isArray(value)) {
    throw new Error('waf.vuln.custom_rules 必须是自定义规则引用数组。');
  }
  const countError = customRuleRefCountError(value.length);
  if (countError) {
    throw new Error(`waf.vuln.custom_rules：${countError}`);
  }
  const seen = new Set<string>();
  return value.map((item, index) => {
    const prefix = `waf.vuln.custom_rules[${index}]`;
    if (!isRecord(item)) {
      throw new Error(`${prefix} 必须是对象。`);
    }
    if (typeof item.rule_id !== 'string') {
      throw new Error(`${prefix}.rule_id 必须是字符串。`);
    }
    const idError = customRuleRefIdError(item.rule_id, seen.has(item.rule_id));
    if (idError) {
      throw new Error(`${prefix}.rule_id：${idError}`);
    }
    seen.add(item.rule_id);
    const ref: CustomRuleRef = { rule_id: item.rule_id };
    const enabledError = customRuleRefEnabledError(item.enabled);
    if (enabledError) {
      throw new Error(`${prefix}.enabled：${enabledError}`);
    }
    if (item.enabled !== undefined && item.enabled !== null) {
      ref.enabled = item.enabled as boolean;
    }
    const modeError = customRuleRefModeError(item.mode);
    if (modeError) {
      throw new Error(`${prefix}.mode：${modeError}`);
    }
    if (item.mode !== undefined && item.mode !== null) {
      ref.mode = item.mode as CustomRuleRef['mode'];
    }
    return ref;
  });
}

function isExceptionTarget(value: unknown): value is ExceptionTarget {
  return isRecord(value) &&
    (value.kind === 'rule_id' || value.kind === 'family') &&
    typeof value.value === 'string';
}

function isExceptionPath(value: unknown): value is ExceptionPath {
  return isRecord(value) &&
    (value.type === 'any' || value.type === 'exact' || value.type === 'prefix') &&
    (value.value === undefined || typeof value.value === 'string');
}

function isExceptionRule(value: unknown): value is ExceptionRule {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === 'string' &&
    isExceptionTarget(value.target) &&
    isExceptionPath(value.path) &&
    isStringArray(value.methods) &&
    isStringArray(value.cidrs) &&
    (value.expires_at === null || typeof value.expires_at === 'string') &&
    typeof value.enabled === 'boolean' &&
    (value.expired === undefined || typeof value.expired === 'boolean')
  );
}

function normalizeExceptions(value: unknown): ExceptionsPolicy {
  if (!isRecord(value) || typeof value.enabled !== 'boolean') {
    throw new Error('exceptions.enabled 必须是布尔值。');
  }
  if (!Array.isArray(value.rules) || !value.rules.every(isExceptionRule)) {
    throw new Error('exceptions.rules 必须是当前 Go API 定义的例外规则数组。');
  }
  return {
    enabled: value.enabled,
    rules: value.rules.map((rule) => ({
      id: rule.id,
      target: { kind: rule.target.kind, value: rule.target.value },
      path: rule.path.value === undefined
        ? { type: rule.path.type }
        : { type: rule.path.type, value: rule.path.value },
      methods: [...rule.methods],
      cidrs: [...rule.cidrs],
      expires_at: rule.expires_at,
      enabled: rule.enabled,
      ...(rule.expired === undefined ? {} : { expired: rule.expired }),
    })),
  };
}

function normalizeGeo(value: unknown): GeoPolicy {
  if (
    !isRecord(value) ||
    typeof value.enabled !== 'boolean' ||
    !isGeoModeValue(value.mode) ||
    !Array.isArray(value.countries) ||
    !value.countries.every((country) => typeof country === 'string') ||
    !isGeoUnknownValue(value.unknown)
  ) {
    throw new Error('geo 必须是当前 Go API 定义的对象。');
  }
  for (const country of value.countries) {
    if (!isValidCountryCode(country)) {
      throw new Error('geo.countries 必须是两个大写 ASCII 字母组成的国家代码。');
    }
  }
  return {
    enabled: value.enabled,
    mode: value.mode,
    countries: [...value.countries],
    unknown: value.unknown,
  };
}

function normalizeCCPath(value: unknown): AllowlistPath {
  if (
    !isRecord(value) ||
    !isPolicyPathType(value.type) ||
    (value.value !== undefined && typeof value.value !== 'string')
  ) {
    throw new Error('cc.rules[].path 必须是 any、exact 或 prefix 路径对象。');
  }
  return value.value === undefined
    ? { type: value.type }
    : { type: value.type, value: value.value };
}

function normalizeCCRule(value: unknown): CCRule {
  if (!isRecord(value)) {
    throw new Error('cc.rules 必须是当前 Go API 定义的 CC 规则数组。');
  }
  if (typeof value.id !== 'string') {
    throw new Error('cc.rules[].id 必须是字符串。');
  }
  if (!isCCKeyValue(value.key)) {
    throw new Error('cc.rules[].key 必须是 ip 或 ip+path。');
  }
  if (
    !Number.isInteger(value.threshold) ||
    (value.threshold as number) < MIN_CC_THRESHOLD ||
    (value.threshold as number) > MAX_CC_THRESHOLD
  ) {
    throw new Error(
      `cc.rules[].threshold 必须是 ${MIN_CC_THRESHOLD}-${MAX_CC_THRESHOLD} 的整数。`,
    );
  }
  if (
    !Number.isInteger(value.window_seconds) ||
    (value.window_seconds as number) < MIN_CC_WINDOW_SECONDS ||
    (value.window_seconds as number) > MAX_CC_WINDOW_SECONDS
  ) {
    throw new Error(
      `cc.rules[].window_seconds 必须是 ${MIN_CC_WINDOW_SECONDS}-${MAX_CC_WINDOW_SECONDS} 的整数。`,
    );
  }
  if (!isCCActionValue(value.action)) {
    throw new Error('cc.rules[].action 必须是 block 或 observe。');
  }
  if (
    !Number.isInteger(value.status) ||
    (value.status as number) < MIN_CC_STATUS ||
    (value.status as number) > MAX_CC_STATUS
  ) {
    throw new Error(
      `cc.rules[].status 必须是 ${MIN_CC_STATUS}-${MAX_CC_STATUS} 的整数。`,
    );
  }
  if (value.expires_at !== null && typeof value.expires_at !== 'string') {
    throw new Error('cc.rules[].expires_at 必须是 RFC3339 字符串或 null。');
  }
  if (typeof value.enabled !== 'boolean') {
    throw new Error('cc.rules[].enabled 必须是布尔值。');
  }
  if (value.expired !== undefined && typeof value.expired !== 'boolean') {
    throw new Error('cc.rules[].expired 必须是布尔值。');
  }
  return {
    id: value.id,
    path: normalizeCCPath(value.path),
    key: value.key,
    threshold: value.threshold as number,
    window_seconds: value.window_seconds as number,
    action: value.action,
    status: value.status as number,
    expires_at: value.expires_at,
    enabled: value.enabled,
    ...(value.expired === undefined ? {} : { expired: value.expired }),
  };
}

function normalizeCC(value: unknown): CCPolicy {
  if (!isRecord(value) || typeof value.enabled !== 'boolean') {
    throw new Error('cc.enabled 必须是布尔值。');
  }
  if (!Array.isArray(value.rules)) {
    throw new Error('cc.rules 必须是当前 Go API 定义的 CC 规则数组。');
  }
  return {
    enabled: value.enabled,
    rules: value.rules.map(normalizeCCRule),
  };
}

function normalizeAllowlistPath(value: unknown, field: string): AllowlistPath {
  if (
    !isRecord(value) ||
    !isPolicyPathType(value.type) ||
    (value.value !== undefined && typeof value.value !== 'string')
  ) {
    throw new Error(`${field} 必须是 any、exact 或 prefix 路径对象。`);
  }
  return value.value === undefined
    ? { type: value.type }
    : { type: value.type, value: value.value };
}

function normalizeAllowlistRule(value: unknown, index: number): AllowlistRule {
  const field = `allowlist.rules[${index}]`;
  if (!isRecord(value)) {
    throw new Error(`${field} 必须是当前 Go API 定义的允许规则对象。`);
  }
  if (typeof value.id !== 'string' || typeof value.cidr !== 'string') {
    throw new Error(`${field} 缺少 id 或 cidr 字段。`);
  }
  if (!isStringArray(value.methods)) {
    throw new Error(`${field}.methods 必须是字符串数组。`);
  }
  if (typeof value.bypass_mask !== 'number') {
    throw new Error(`${field}.bypass_mask 必须是数字。`);
  }
  if (value.expires_at !== null && typeof value.expires_at !== 'string') {
    throw new Error(`${field}.expires_at 必须是 RFC3339 字符串或 null。`);
  }
  if (typeof value.enabled !== 'boolean') {
    throw new Error(`${field}.enabled 必须是布尔值。`);
  }
  if (value.expired !== undefined && typeof value.expired !== 'boolean') {
    throw new Error(`${field}.expired 必须是布尔值。`);
  }
  return {
    id: value.id,
    cidr: value.cidr,
    path: normalizeAllowlistPath(value.path, `${field}.path`),
    methods: [...value.methods],
    expires_at: value.expires_at,
    bypass_mask: value.bypass_mask,
    enabled: value.enabled,
    ...(value.expired === undefined ? {} : { expired: value.expired }),
  };
}

function normalizeAllowlist(value: unknown): AllowlistPolicy {
  if (
    !isRecord(value) ||
    typeof value.enabled !== 'boolean' ||
    !Array.isArray(value.rules)
  ) {
    throw new Error('allowlist 必须是当前 Go API 定义的对象。');
  }
  return {
    enabled: value.enabled,
    rules: value.rules.map(normalizeAllowlistRule),
  };
}

function normalizeHttp(value: unknown): HttpPolicy {
  if (
    !isRecord(value) ||
    typeof value.enabled !== 'boolean' ||
    !isStringArray(value.allowed_methods) ||
    !isStringArray(value.allowed_content_types) ||
    typeof value.max_url_bytes !== 'number' ||
    typeof value.max_header_count !== 'number' ||
    typeof value.max_header_bytes !== 'number' ||
    typeof value.max_body_bytes !== 'number' ||
    typeof value.max_upload_bytes !== 'number'
  ) {
    throw new Error('http 必须是当前 Go API 定义的对象。');
  }
  return {
    enabled: value.enabled,
    allowed_methods: [...value.allowed_methods],
    max_url_bytes: value.max_url_bytes,
    max_header_count: value.max_header_count,
    max_header_bytes: value.max_header_bytes,
    max_body_bytes: value.max_body_bytes,
    max_upload_bytes: value.max_upload_bytes,
    allowed_content_types: [...value.allowed_content_types],
  };
}

function normalizeCommonWaf(value: unknown): CommonWafPolicy {
  if (
    !isRecord(value) ||
    typeof value.enabled !== 'boolean' ||
    !isPolicyBlockLevel(value.block_level)
  ) {
    throw new Error('waf.common 必须是当前 Go API 定义的对象。');
  }
  return {
    enabled: value.enabled,
    block_level: value.block_level,
    family_overrides: normalizeBooleanRecord(
      value.family_overrides,
      'waf.common.family_overrides',
    ),
  };
}

function normalizeVulnWaf(value: unknown): VulnWafPolicy {
  if (!isRecord(value) || typeof value.enabled !== 'boolean') {
    throw new Error('waf.vuln 必须是当前 Go API 定义的对象。');
  }
  const vuln: VulnWafPolicy = {
    enabled: value.enabled,
    family_overrides: normalizeBooleanRecord(
      value.family_overrides,
      'waf.vuln.family_overrides',
    ),
    rule_overrides: normalizeBooleanRecord(
      value.rule_overrides,
      'waf.vuln.rule_overrides',
    ),
  };
  if (value.custom_rules !== undefined && value.custom_rules !== null) {
    vuln.custom_rules = normalizeCustomRuleRefs(value.custom_rules);
  }
  return vuln;
}

function normalizeBodyWaf(value: unknown): BodyWafPolicy {
  if (
    !isRecord(value) ||
    !isBodyModeValue(value.mode) ||
    typeof value.window_bytes !== 'number' ||
    typeof value.overlap_bytes !== 'number' ||
    typeof value.stream_limit !== 'number' ||
    typeof value.stream_forward !== 'boolean' ||
    !isBodyOverflowValue(value.overflow)
  ) {
    throw new Error('waf.body 必须是当前 Go API 定义的对象。');
  }
  return {
    mode: value.mode,
    window_bytes: value.window_bytes,
    overlap_bytes: value.overlap_bytes,
    stream_limit: value.stream_limit,
    stream_forward: value.stream_forward,
    overflow: value.overflow,
  };
}

function normalizeWaf(value: unknown): WafPolicy {
  if (!isRecord(value)) {
    throw new Error('waf 必须是当前 Go API 定义的对象。');
  }
  return {
    common: normalizeCommonWaf(value.common),
    vuln: normalizeVulnWaf(value.vuln),
    body: normalizeBodyWaf(value.body),
  };
}

/**
 * Normalize one policy response/document into a fully typed document and drop
 * unknown fields. Structural checks do not duplicate every Go policy rule;
 * the control plane remains the authority for final validation.
 */
export function normalizePolicyDocument(value: unknown): PolicyDocument {
  if (!isRecord(value)) {
    throw new Error('策略必须是 JSON 对象。');
  }
  if (
    typeof value.schema_version !== 'number' ||
    !isPolicyMode(value.mode) ||
    !isPolicyFailMode(value.fail_mode)
  ) {
    throw new Error('缺少当前 Go API 所需的策略字段。');
  }
  return {
    schema_version: value.schema_version,
    mode: value.mode,
    fail_mode: value.fail_mode,
    allowlist: normalizeAllowlist(value.allowlist),
    http: normalizeHttp(value.http),
    exceptions: normalizeExceptions(value.exceptions),
    geo: normalizeGeo(value.geo),
    cc: normalizeCC(value.cc),
    waf: normalizeWaf(value.waf),
  };
}

/**
 * Structural guard for the JSON editor. It intentionally checks shape, not
 * policy semantics; the Go API remains the authority for validation.
 */
export function clonePolicy(document: PolicyDocument): PolicyDocument {
  return JSON.parse(JSON.stringify(document)) as PolicyDocument;
}

/** Default policy document matching the Go control-plane defaults. */
export function defaultPolicyDocument(): PolicyDocument {
  return {
    schema_version: 1,
    mode: 'observe',
    fail_mode: 'open',
    allowlist: { enabled: false, rules: [] },
    http: {
      enabled: false,
      allowed_methods: ['GET', 'HEAD', 'POST'],
      max_url_bytes: 8192,
      max_header_count: 100,
      max_header_bytes: 65536,
      max_body_bytes: 16777216,
      max_upload_bytes: 16777216,
      allowed_content_types: [],
    },
    exceptions: { enabled: false, rules: [] },
    geo: { enabled: false, mode: 'block', countries: [], unknown: 'allow' },
    cc: { enabled: false, rules: [] },
    waf: {
      common: { enabled: true, block_level: 'medium', family_overrides: {} },
      vuln: { enabled: true, family_overrides: {}, rule_overrides: {} },
      body: {
        mode: 'stream',
        window_bytes: 65536,
        overlap_bytes: 4096,
        stream_limit: 16777216,
        stream_forward: false,
        overflow: 'block',
      },
    },
  };
}

/**
 * The Go API rejects the response-only `expired` marker on all rule sections
 * and recomputes expiry itself. Keep the marker in responses/UI, but never
 * send it back in validate or save bodies.
 */
export function policyForWrite(document: PolicyDocument): PolicyDocument {
  const copy = clonePolicy(document);
  for (const rule of [
    ...copy.allowlist.rules,
    ...copy.exceptions.rules,
    ...copy.cc.rules,
  ]) {
    delete rule.expired;
  }
  const refs = copy.waf.vuln.custom_rules;
  if (refs !== undefined) {
    if (refs.length === 0) {
      delete copy.waf.vuln.custom_rules;
    } else {
      copy.waf.vuln.custom_rules = refs.map((ref) => ({
        rule_id: ref.rule_id,
        ...(ref.enabled !== undefined ? { enabled: ref.enabled } : {}),
        ...(ref.mode !== undefined ? { mode: ref.mode } : {}),
      }));
    }
  }
  return copy;
}

export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(',')}}`;
}

/** Return the first unused deterministic rule ID for a new structured rule. */
export function nextRuleId(prefix: string, existing: Iterable<string>): string {
  const used = new Set(existing);
  for (let index = 1; ; index += 1) {
    const candidate = `${prefix}.${index}`;
    if (!used.has(candidate)) return candidate;
  }
}

/** Split comma/newline separated operator input into trimmed non-empty items. */
export function splitListInput(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/** Convert an RFC3339 timestamp to the local value consumed by datetime-local. */
export function toDateTimeLocalValue(iso: string | null | undefined): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`
    + `T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

/** Convert a datetime-local value to a whole-second RFC3339 UTC string or null. */
export function fromDateTimeLocalValue(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const iso = date.toISOString();
  return iso.endsWith('.000Z') ? `${iso.slice(0, -5)}Z` : iso;
}
