import type {
  AllowlistPolicy,
  BodyWafPolicy,
  CCPolicy,
  CustomRuleRef,
  ExceptionsPolicy,
  GeoPolicy,
  HttpPolicy,
  PolicyDocument,
} from '../api/types';
import { validateCidr } from './ip';
import {
  MAX_ALLOWED_CONTENT_TYPES,
  MAX_ALLOWLIST_RULES,
  MAX_BYPASS_MASK,
  MAX_CC_RULES,
  MAX_CC_STATUS,
  MAX_CC_THRESHOLD,
  MAX_CC_WINDOW_SECONDS,
  MAX_CONTENT_TYPE_BYTES,
  MAX_EXCEPTION_CIDRS,
  MAX_EXCEPTION_RULES,
  MAX_EXCEPTION_TARGET_BYTES,
  MAX_GEO_COUNTRIES,
  MAX_HTTP_BODY_BYTES,
  MAX_HTTP_HEADER_BYTES,
  MAX_HTTP_HEADER_COUNT,
  MAX_HTTP_UPLOAD_BYTES,
  MAX_HTTP_URL_BYTES,
  MAX_POLICY_PATH_BYTES,
  MAX_RULE_ID_BYTES,
  MAX_RULE_OVERRIDES,
  MIN_STREAM_LIMIT_BYTES,
  MAX_STREAM_LIMIT_BYTES,
  MAX_WINDOW_BYTES,
  MIN_CC_STATUS,
  MIN_CC_THRESHOLD,
  MIN_CC_WINDOW_SECONDS,
  MIN_HTTP_BODY_BYTES,
  MIN_HTTP_HEADER_BYTES,
  MIN_HTTP_HEADER_COUNT,
  MIN_HTTP_URL_BYTES,
  MIN_OVERLAP_BYTES,
  MIN_WINDOW_BYTES,
  POLICY_SCHEMA_VERSION,
  customRuleRefCountError,
  customRuleRefIdError,
  customRuleRefModeError,
  isBodyModeValue,
  isBodyOverflowValue,
  isCCActionValue,
  isCCKeyValue,
  isGeoModeValue,
  isGeoUnknownValue,
  isPolicyBlockLevel,
  isPolicyFailMode,
  isPolicyMode,
  isPolicyPathType,
  isStandardHttpMethod,
  isValidCountryCode,
  utf8ByteLength,
} from './policyRules';


function countLimitError(maxRules: number, message: string) {
  return (count: number): string | null => (
    count > maxRules ? message : null
  );
}

function validateRuleSection<T>(
  rules: T[],
  idOf: (rule: T) => string,
  countError: (count: number) => string | null,
  validateRow: (rule: T, duplicate: boolean) => Record<string, string>,
): RuleSectionValidation {
  const generalErrors: string[] = [];
  const countMessage = countError(rules.length);
  if (countMessage) {
    generalErrors.push(countMessage);
  }
  const idCounts = countIds(rules.map(idOf));
  const rowErrors = rules.map((rule) => {
    const id = idOf(rule);
    return validateRow(rule, (idCounts.get(id) ?? 0) > 1);
  });
  return {
    valid: generalErrors.length === 0
      && rowErrors.every((errors) => Object.keys(errors).length === 0),
    generalErrors,
    rowErrors,
  };
}

function validateRuleMethods(
  methods: string[],
  errors: Record<string, string>,
  field = 'methods',
) {
  for (const method of methods) {
    if (!isStandardHttpMethod(method)) {
      errors[field] = '请求方法不在支持范围内。';
      return;
    }
  }
}

function validateExpiryField(
  expiresAt: string | null,
  errors: Record<string, string>,
) {
  const expiresError = validateExpiresAt(expiresAt);
  if (expiresError) errors.expires_at = expiresError;
}

export function validateCustomRuleRefs(refs: CustomRuleRef[]): RuleSectionValidation {
  return validateRuleSection(
    refs,
    (ref) => ref.rule_id,
    customRuleRefCountError,
    (ref, duplicate) => {
      const errors: Record<string, string> = {};
      const idError = customRuleRefIdError(ref.rule_id, duplicate);
      if (idError) errors.rule_id = idError;
      const modeError = customRuleRefModeError(ref.mode);
      if (modeError) errors.mode = modeError;
      return errors;
    },
  );
}

/** Validate an exact/prefix request path, optionally rejecting query/fragment. */
export function validatePolicyPath(
  type: string,
  value: string | undefined,
  options: { rejectQuery?: boolean } = {},
): string | null {
  if (type === 'any') return null;
  if (!isPolicyPathType(type)) return '路径类型无效。';
  const text = value ?? '';
  if (text === '') return '路径不能为空。';
  if (!text.startsWith('/')) return '路径必须以 / 开头。';
  if (text.includes('\0')) return '路径包含非法字符。';
  if (utf8ByteLength(text) > MAX_POLICY_PATH_BYTES) {
    return `路径超过 ${MAX_POLICY_PATH_BYTES} 字节上限。`;
  }
  if (options.rejectQuery && /[?#]/.test(text)) {
    return '路径不能包含查询参数或锚点。';
  }
  return null;
}

export function validateExpiresAt(value: string | null): string | null {
  if (value === null || value === '') return null;
  return Number.isNaN(Date.parse(value)) ? '到期时间格式无效。' : null;
}

export interface RuleSectionValidation {
  valid: boolean;
  generalErrors: string[];
  rowErrors: Array<Record<string, string>>;
}

function validateRuleIdField(
  id: string,
  duplicate: boolean,
): string | null {
  if (id === '') return '内部标识不能为空。';
  if (utf8ByteLength(id) > MAX_RULE_ID_BYTES) {
    return `内部标识超过 ${MAX_RULE_ID_BYTES} 字节上限。`;
  }
  if (duplicate) return '内部标识重复。';
  return null;
}

function countIds(ids: string[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const id of ids) {
    counts.set(id, (counts.get(id) ?? 0) + 1);
  }
  return counts;
}

function validateRuleId(errors: Record<string, string>, duplicate: boolean, id: string) {
  const idError = validateRuleIdField(id, duplicate);
  if (idError) errors.id = idError;
}

export function validateAllowlistPolicy(allowlist: AllowlistPolicy): RuleSectionValidation {
  return validateRuleSection(
    allowlist.rules,
    (rule) => rule.id,
    countLimitError(MAX_ALLOWLIST_RULES, `白名单最多允许 ${MAX_ALLOWLIST_RULES} 条规则。`),
    (rule, duplicate) => {
      const errors: Record<string, string> = {};
      validateRuleId(errors, duplicate, rule.id);
      const cidrError = validateCidr(rule.cidr);
      if (cidrError) errors.cidr = cidrError;
      const pathError = validatePolicyPath(rule.path.type, rule.path.value);
      if (pathError) errors.path = pathError;
      validateRuleMethods(rule.methods, errors);
      validateExpiryField(rule.expires_at, errors);
      if (
        !Number.isInteger(rule.bypass_mask)
        || rule.bypass_mask < 0
        || rule.bypass_mask > MAX_BYPASS_MASK
      ) {
        errors.bypass_mask = '跳过项配置无效。';
      }
      return errors;
    },
  );
}

export function validateExceptionsPolicy(
  exceptions: ExceptionsPolicy,
): RuleSectionValidation {
  return validateRuleSection(
    exceptions.rules,
    (rule) => rule.id,
    countLimitError(MAX_EXCEPTION_RULES, `例外规则最多允许 ${MAX_EXCEPTION_RULES} 条。`),
    (rule, duplicate) => {
      const errors: Record<string, string> = {};
      validateRuleId(errors, duplicate, rule.id);

      if (rule.target.kind !== 'rule_id' && rule.target.kind !== 'family') {
        errors.target = '目标类型无效。';
      } else if (rule.target.value.trim() === '') {
        errors.target = rule.target.kind === 'rule_id'
          ? '请选择要排除的规则。'
          : '请选择要排除的规则类型。';
      } else if (utf8ByteLength(rule.target.value) > MAX_EXCEPTION_TARGET_BYTES) {
        errors.target = `目标值超过 ${MAX_EXCEPTION_TARGET_BYTES} 字节上限。`;
      }

      const pathError = validatePolicyPath(rule.path.type, rule.path.value, {
        rejectQuery: true,
      });
      if (pathError) errors.path = pathError;
      validateRuleMethods(rule.methods, errors);
      if (rule.cidrs.length > MAX_EXCEPTION_CIDRS) {
        errors.cidrs = `CIDR 列表最多允许 ${MAX_EXCEPTION_CIDRS} 项。`;
      } else {
        for (const cidr of rule.cidrs) {
          const cidrError = validateCidr(cidr);
          if (cidrError) {
            errors.cidrs = cidrError;
            break;
          }
        }
      }
      validateExpiryField(rule.expires_at, errors);
      return errors;
    },
  );
}

export function validateCCPolicy(cc: CCPolicy): RuleSectionValidation {
  return validateRuleSection(
    cc.rules,
    (rule) => rule.id,
    countLimitError(MAX_CC_RULES, `CC 限速最多允许 ${MAX_CC_RULES} 条规则。`),
    (rule, duplicate) => {
      const errors: Record<string, string> = {};
      validateRuleId(errors, duplicate, rule.id);
      const pathError = validatePolicyPath(rule.path.type, rule.path.value);
      if (pathError) errors.path = pathError;
      if (!isCCKeyValue(rule.key)) {
        errors.key = '计数方式无效。';
      }
      validateIntegerRange(
        'threshold',
        rule.threshold,
        MIN_CC_THRESHOLD,
        MAX_CC_THRESHOLD,
        '阈值',
        errors,
      );
      validateIntegerRange(
        'window_seconds',
        rule.window_seconds,
        MIN_CC_WINDOW_SECONDS,
        MAX_CC_WINDOW_SECONDS,
        '统计窗口',
        errors,
        '秒',
      );
      if (!isCCActionValue(rule.action)) {
        errors.action = '动作无效。';
      }
      validateIntegerRange(
        'status',
        rule.status,
        MIN_CC_STATUS,
        MAX_CC_STATUS,
        '状态码',
        errors,
      );
      validateExpiryField(rule.expires_at, errors);
      return errors;
    },
  );
}

export function validateGeoPolicy(geo: GeoPolicy): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!isGeoModeValue(geo.mode)) errors.push('地域模式无效。');
  if (!isGeoUnknownValue(geo.unknown)) errors.push('未知国家处理方式无效。');
  if (geo.countries.length > MAX_GEO_COUNTRIES) {
    errors.push(`国家或地区最多选择 ${MAX_GEO_COUNTRIES} 个。`);
  }
  for (const country of geo.countries) {
    if (!isValidCountryCode(country)) {
      errors.push('国家或地区代码必须是两个大写字母。');
      break;
    }
  }
  return { valid: errors.length === 0, errors };
}

export interface FieldValidation {
  valid: boolean;
  fieldErrors: Record<string, string>;
  generalErrors: string[];
}

function validateIntegerRange(
  field: string,
  value: number,
  min: number,
  max: number,
  label: string,
  errors: Record<string, string>,
  suffix = '',
) {
  if (!Number.isInteger(value) || value < min || value > max) {
    errors[field] = `${label}必须是 ${min}-${max}${suffix ? ` ${suffix}` : ''} 的整数。`;
  }
}

export function validateHttpPolicy(http: HttpPolicy): FieldValidation {
  const fieldErrors: Record<string, string> = {};
  const generalErrors: string[] = [];

  for (const method of http.allowed_methods) {
    if (!isStandardHttpMethod(method)) {
      fieldErrors.allowed_methods = '包含不支持的请求方法。';
      break;
    }
  }
  validateIntegerRange('max_url_bytes', http.max_url_bytes, MIN_HTTP_URL_BYTES, MAX_HTTP_URL_BYTES, '最大 URL 长度', fieldErrors);
  validateIntegerRange('max_header_count', http.max_header_count, MIN_HTTP_HEADER_COUNT, MAX_HTTP_HEADER_COUNT, '最大请求头数量', fieldErrors);
  validateIntegerRange('max_header_bytes', http.max_header_bytes, MIN_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_BYTES, '最大请求头大小', fieldErrors);
  validateIntegerRange('max_body_bytes', http.max_body_bytes, MIN_HTTP_BODY_BYTES, MAX_HTTP_BODY_BYTES, '最大请求体大小', fieldErrors);
  if (
    !Number.isInteger(http.max_upload_bytes)
    || http.max_upload_bytes < 0
    || http.max_upload_bytes > MAX_HTTP_UPLOAD_BYTES
  ) {
    fieldErrors.max_upload_bytes = `最大上传大小必须是 0-${MAX_HTTP_UPLOAD_BYTES} 的整数。`;
  }

  if (
    !fieldErrors.max_header_bytes
    && !fieldErrors.max_header_count
    && http.max_header_bytes < http.max_header_count
  ) {
    fieldErrors.max_header_bytes = '最大请求头大小不能小于最大请求头数量。';
  }
  if (
    !fieldErrors.max_url_bytes
    && !fieldErrors.max_header_bytes
    && http.max_url_bytes > http.max_header_bytes
  ) {
    fieldErrors.max_url_bytes = '最大 URL 长度不能超过最大请求头大小。';
  }
  if (
    !fieldErrors.max_upload_bytes
    && !fieldErrors.max_body_bytes
    && http.max_upload_bytes > http.max_body_bytes
  ) {
    fieldErrors.max_upload_bytes = '最大上传大小不能超过最大请求体大小。';
  }

  if (http.allowed_content_types.length > MAX_ALLOWED_CONTENT_TYPES) {
    fieldErrors.allowed_content_types = `最多允许 ${MAX_ALLOWED_CONTENT_TYPES} 个 Content-Type。`;
  } else {
    for (const contentType of http.allowed_content_types) {
      if (
        contentType.length > MAX_CONTENT_TYPE_BYTES
        || !/^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+$/.test(contentType)
      ) {
        fieldErrors.allowed_content_types = 'Content-Type 格式无效，应为具体的类型/子类型，例如 application/json。';
        break;
      }
    }
  }

  return {
    valid: generalErrors.length === 0 && Object.keys(fieldErrors).length === 0,
    fieldErrors,
    generalErrors,
  };
}

export function validateBodyPolicy(body: BodyWafPolicy): FieldValidation {
  const fieldErrors: Record<string, string> = {};

  if (!isBodyModeValue(body.mode)) {
    fieldErrors.mode = '请求体检查模式无效。';
  }
  validateIntegerRange('window_bytes', body.window_bytes, MIN_WINDOW_BYTES, MAX_WINDOW_BYTES, '检测窗口大小', fieldErrors);
  if (!Number.isInteger(body.overlap_bytes) || body.overlap_bytes < MIN_OVERLAP_BYTES) {
    fieldErrors.overlap_bytes = `窗口重叠大小必须是不小于 ${MIN_OVERLAP_BYTES} 的整数。`;
  } else if (!fieldErrors.window_bytes && body.overlap_bytes >= body.window_bytes) {
    fieldErrors.overlap_bytes = '窗口重叠大小必须小于检测窗口大小。';
  }
  validateIntegerRange('stream_limit', body.stream_limit, MIN_STREAM_LIMIT_BYTES, MAX_STREAM_LIMIT_BYTES, '流式检测上限', fieldErrors);
  if (body.stream_forward && body.mode !== 'stream') {
    fieldErrors.stream_forward = '提前转发请求体仅在流式检查模式下可用。';
  }
  if (!isBodyOverflowValue(body.overflow)) {
    fieldErrors.overflow = '超出上限策略无效。';
  }

  return {
    valid: Object.keys(fieldErrors).length === 0,
    fieldErrors,
    generalErrors: [],
  };
}

function validateOverrideMap(
  overrides: Record<string, boolean>,
  noun: string,
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  const entries = Object.entries(overrides);
  if (entries.length > MAX_RULE_OVERRIDES) {
    errors.push(`${noun}覆盖最多允许 ${MAX_RULE_OVERRIDES} 条。`);
  }
  for (const [id, enabled] of entries) {
    if (id.trim() === '') {
      errors.push(`${noun}标识不能为空。`);
      break;
    }
    if (utf8ByteLength(id) > MAX_RULE_ID_BYTES) {
      errors.push(`${noun}标识超过 ${MAX_RULE_ID_BYTES} 字节上限。`);
      break;
    }
    if (typeof enabled !== 'boolean') {
      errors.push(`${noun}开关必须是布尔值。`);
      break;
    }
  }
  return { valid: errors.length === 0, errors };
}

export function validateCommonFamilyOverrides(
  overrides: Record<string, boolean>,
): { valid: boolean; errors: string[] } {
  return validateOverrideMap(overrides, '通用漏洞防护子类');
}

export function validateVulnFamilyOverrides(
  overrides: Record<string, boolean>,
): { valid: boolean; errors: string[] } {
  return validateOverrideMap(overrides, '漏洞防护规则子类');
}

export function validateVulnRuleOverrides(
  overrides: Record<string, boolean>,
): { valid: boolean; errors: string[] } {
  return validateOverrideMap(overrides, '漏洞防护规则');
}

export interface PolicyEditingValidation {
  valid: boolean;
  allowlist: RuleSectionValidation;
  exceptions: RuleSectionValidation;
  cc: RuleSectionValidation;
  geo: { valid: boolean; errors: string[] };
  http: FieldValidation;
  body: FieldValidation;
  custom: RuleSectionValidation;
  common: { valid: boolean; errors: string[] };
  vuln: { valid: boolean; errors: string[] };
  generalErrors: string[];
  allErrors: string[];
}

/** Client-side preflight validation for every structured policy section. */
export function validatePolicyForEditing(document: PolicyDocument): PolicyEditingValidation {
  const generalErrors: string[] = [];
  if (document.schema_version !== POLICY_SCHEMA_VERSION) {
    generalErrors.push('策略格式版本不受支持。');
  }
  if (!isPolicyMode(document.mode)) {
    generalErrors.push('防护模式无效。');
  }
  if (!isPolicyFailMode(document.fail_mode)) {
    generalErrors.push('故障模式无效。');
  }
  const commonErrors: string[] = [];
  if (!isPolicyBlockLevel(document.waf.common.block_level)) {
    commonErrors.push('通用检测档位无效。');
  }
  const commonFamily = validateCommonFamilyOverrides(
    document.waf.common.family_overrides,
  );
  commonErrors.push(...commonFamily.errors);
  const common = { valid: commonErrors.length === 0, errors: commonErrors };

  const allowlist = validateAllowlistPolicy(document.allowlist);
  const exceptions = validateExceptionsPolicy(document.exceptions);
  const cc = validateCCPolicy(document.cc);
  const geo = validateGeoPolicy(document.geo);
  const http = validateHttpPolicy(document.http);
  const body = validateBodyPolicy(document.waf.body);
  const custom = validateCustomRuleRefs(document.waf.vuln.custom_rules ?? []);
  const vulnFamily = validateVulnFamilyOverrides(document.waf.vuln.family_overrides);
  const vulnRule = validateVulnRuleOverrides(document.waf.vuln.rule_overrides);
  const vuln = {
    valid: vulnFamily.valid && vulnRule.valid,
    errors: [...vulnFamily.errors, ...vulnRule.errors],
  };

  const allErrors: string[] = [...generalErrors];
  allErrors.push(...common.errors, ...vuln.errors);
  allErrors.push(...allowlist.generalErrors, ...exceptions.generalErrors, ...cc.generalErrors);
  allErrors.push(...geo.errors, ...http.generalErrors, ...body.generalErrors);
  allErrors.push(...custom.generalErrors);
  for (const errors of [allowlist.rowErrors, exceptions.rowErrors, cc.rowErrors, custom.rowErrors]) {
    for (const row of errors) {
      allErrors.push(...Object.values(row));
    }
  }
  allErrors.push(...Object.values(http.fieldErrors), ...Object.values(body.fieldErrors));

  const valid = allErrors.length === 0;

  return {
    valid,
    allowlist,
    exceptions,
    cc,
    geo,
    http,
    body,
    custom,
    common,
    vuln,
    generalErrors,
    allErrors,
  };
}
