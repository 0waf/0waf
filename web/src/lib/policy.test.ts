import { describe, expect, it } from 'vitest';
import type {
  CustomRuleRef,
  ExceptionRule,
  PolicyDocument,
} from '../api/types';
import {
  fromDateTimeLocalValue,
  MAX_CUSTOM_RULE_ID_BYTES,
  MAX_CUSTOM_RULE_REFS,
  nextRuleId,
  normalizePolicyDocument,
  policyForWrite,
  splitListInput,
  toDateTimeLocalValue,
  validateAllowlistPolicy,
  validateBodyPolicy,
  validateCCPolicy,
  validateCustomRuleRefs,
  validateExceptionsPolicy,
  validateGeoPolicy,
  validateHttpPolicy,
  validatePolicyForEditing,
  validateCommonFamilyOverrides,
  validateVulnFamilyOverrides,
  validateVulnRuleOverrides,
} from './policy';
import { validateCidr } from './ip';

function parsePolicyText(text: string): PolicyDocument {
  return normalizePolicyDocument(JSON.parse(text) as unknown);
}

function prettyPolicy(document: PolicyDocument): string {
  return JSON.stringify(document, null, 2);
}

import {
  BLOCK_LEVEL_OPTIONS,
  blockLevelDescription,
  countryDisplayName,
  countryOptionLabel,
  ISO_COUNTRY_CODES,
} from './policyDisplay';

function legacyPolicy(): Record<string, unknown> {
  return {
    schema_version: 1,
    mode: 'observe',
    fail_mode: 'open',
    allowlist: { enabled: false, rules: [] },
    http: {
      enabled: true,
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
      vuln: { enabled: false, family_overrides: {}, rule_overrides: {} },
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

const exceptionRule: ExceptionRule = {
  id: 'exc_a',
  target: { kind: 'family', value: 'common' },
  path: { type: 'exact', value: '/health' },
  methods: ['GET'],
  cidrs: ['10.0.0.0/8'],
  expires_at: null,
  enabled: true,
};

function policyWithCustomRuleRefs(customRules: unknown): Record<string, unknown> {
  const base = legacyPolicy();
  const waf = base.waf as Record<string, unknown>;
  const vuln = waf.vuln as Record<string, unknown>;
  return {
    ...base,
    waf: { ...waf, vuln: { ...vuln, custom_rules: customRules } },
  };
}

describe('policy exceptions normalization', () => {
  it('rejects responses missing the exceptions section', () => {
    const { exceptions: _exceptions, ...missing } = legacyPolicy();
    expect(() => normalizePolicyDocument(missing)).toThrow(/exceptions/);
  });

  it('preserves every exception field, including response-only expiry markers', () => {
    const rule = { ...exceptionRule, expired: true };
    const normalized = normalizePolicyDocument({
      ...legacyPolicy(),
      exceptions: { enabled: true, rules: [rule] },
    });

    expect(normalized.exceptions).toEqual({ enabled: true, rules: [rule] });
    expect(normalized.exceptions.rules[0]).toEqual(rule);
    expect(JSON.parse(prettyPolicy(normalized)).exceptions.rules[0]).toEqual(rule);
  });

  it('rejects malformed exceptions instead of silently dropping them', () => {
    expect(() => normalizePolicyDocument({
      ...legacyPolicy(),
      exceptions: { enabled: true, rules: [{ id: 'broken' }] },
    })).toThrow(/exceptions\.rules/);
  });

  it('rejects responses missing the geo and cc sections', () => {
    const { geo: _geo, ...missingGeo } = legacyPolicy();
    expect(() => normalizePolicyDocument(missingGeo)).toThrow(/geo/);
    const { cc: _cc, ...missingCC } = legacyPolicy();
    expect(() => normalizePolicyDocument(missingCC)).toThrow(/cc/);
  });

  it('preserves geo and nested CC rules, while omitting the computed expired marker on write', () => {
    const geo = {
      enabled: true,
      mode: 'observe',
      countries: ['DE', 'US'],
      unknown: 'block',
    };
    const cc = {
      enabled: true,
      rules: [
        {
          id: 'cc_a',
          path: { type: 'any' },
          key: 'ip',
          threshold: 100,
          window_seconds: 60,
          action: 'block',
          status: 429,
          expires_at: null,
          enabled: true,
        },
        {
          id: 'cc_b',
          path: { type: 'prefix', value: '/api' },
          key: 'ip+path',
          threshold: 1000,
          window_seconds: 10,
          action: 'observe',
          status: 429,
          expires_at: '2099-01-01T19:04:05Z',
          enabled: true,
          expired: true,
        },
      ],
    };

    const normalized = normalizePolicyDocument({
      ...legacyPolicy(),
      geo,
      cc,
    });
    expect(normalized.geo).toEqual(geo);
    expect(normalized.cc).toEqual(cc);
    expect(parsePolicyText(prettyPolicy(normalized)).cc).toEqual(cc);

    const written = policyForWrite(normalized);
    expect(written.geo).toEqual(geo);
    expect(written.cc.rules[0]).toEqual(cc.rules[0]);
    expect(written.cc.rules[1].expired).toBeUndefined();
    expect(written.cc.rules[1]).toMatchObject({
      id: 'cc_b',
      path: { type: 'prefix', value: '/api' },
      key: 'ip+path',
    });
  });

  it('rejects malformed geo and cc sections instead of dropping them', () => {
    expect(() => normalizePolicyDocument({
      ...legacyPolicy(),
      geo: { enabled: true, mode: 'block', countries: ['de'], unknown: 'allow' },
    })).toThrow(/geo\.countries/);

    expect(() => normalizePolicyDocument({
      ...legacyPolicy(),
      cc: {
        enabled: true,
        rules: [{
          id: 'cc_bad',
          path: { type: 'any' },
          key: 'cookie',
          threshold: 10,
          window_seconds: 60,
          action: 'block',
          status: 429,
          expires_at: null,
          enabled: true,
        }],
      },
    })).toThrow(/cc\.rules\[0\]\.key|cc\.rules\[\]\.key/);
  });

  it('strips response-only expired markers from every rule section on write', () => {
    const allowRule = {
      id: 'allow_expired',
      cidr: '192.0.2.1/32',
      path: { type: 'any' },
      methods: ['GET'],
      expires_at: '2020-01-01T00:00:00Z',
      bypass_mask: 0,
      enabled: true,
      expired: true,
    };
    const exception = { ...exceptionRule, expired: true };
    const ccRule = {
      id: 'cc_expired',
      path: { type: 'any' },
      key: 'ip',
      threshold: 100,
      window_seconds: 60,
      action: 'block',
      status: 429,
      expires_at: '2020-01-01T00:00:00Z',
      enabled: true,
      expired: true,
    };
    const normalized = normalizePolicyDocument({
      ...legacyPolicy(),
      allowlist: { enabled: true, rules: [allowRule] },
      exceptions: { enabled: true, rules: [exception] },
      cc: { enabled: true, rules: [ccRule] },
    });

    expect(normalized.allowlist.rules[0].expired).toBe(true);
    expect(normalized.exceptions.rules[0].expired).toBe(true);
    expect(normalized.cc.rules[0].expired).toBe(true);

    const written = policyForWrite(normalized);
    expect(written.allowlist.rules[0]).not.toHaveProperty('expired');
    expect(written.exceptions.rules[0]).not.toHaveProperty('expired');
    expect(written.cc.rules[0]).not.toHaveProperty('expired');
  });
});

describe('policy custom rule reference normalization', () => {
  it('keeps absent custom_rules absent', () => {
    const normalized = normalizePolicyDocument(legacyPolicy());
    expect(normalized.waf.vuln).not.toHaveProperty('custom_rules');
    expect(JSON.parse(prettyPolicy(normalized)).waf.vuln).not.toHaveProperty('custom_rules');

    const written = policyForWrite(normalized);
    expect(written.waf.vuln).not.toHaveProperty('custom_rules');
    expect(JSON.parse(JSON.stringify(written)).waf.vuln).not.toHaveProperty('custom_rules');

    const withNull = normalizePolicyDocument(policyWithCustomRuleRefs(null));
    expect(withNull.waf.vuln).not.toHaveProperty('custom_rules');
    expect(policyForWrite(withNull).waf.vuln).not.toHaveProperty('custom_rules');
  });

  it('preserves references and overrides, and clones on write', () => {
    const refs = [
      { rule_id: 'custom.b', enabled: true, mode: 'block' },
      { rule_id: 'custom.a' },
      { rule_id: 'custom.c', enabled: false },
    ];
    const normalized = normalizePolicyDocument(policyWithCustomRuleRefs(refs));
    expect(normalized.waf.vuln.custom_rules).toEqual(refs);
    expect(JSON.parse(prettyPolicy(normalized)).waf.vuln.custom_rules).toEqual(refs);

    const written = policyForWrite(normalized);
    expect(written.waf.vuln.custom_rules).toEqual(refs);
    expect(written.waf.vuln.custom_rules?.[0]).not.toBe(normalized.waf.vuln.custom_rules?.[0]);

    written.waf.vuln.custom_rules![0].enabled = false;
    expect(normalized.waf.vuln.custom_rules?.[0].enabled).toBe(true);

    expect(parsePolicyText(prettyPolicy(normalized)).waf.vuln.custom_rules).toEqual(refs);
  });

  it('rejects malformed custom rule references and enforces limits', () => {
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs({}))).toThrow(/custom_rules/);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs(['r1']))).toThrow(
      /custom_rules\[0\]/,
    );
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      { rule_id: '' },
    ]))).toThrow(/rule_id/);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      { rule_id: 'custom.a', enabled: 'yes' },
    ]))).toThrow(/enabled/);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      { rule_id: 'custom.a', mode: 'blocking' },
    ]))).toThrow(/mode/);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      { rule_id: 'custom.a' },
      { rule_id: 'custom.a' },
    ]))).toThrow(/重复/);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      { rule_id: 'i'.repeat(MAX_CUSTOM_RULE_ID_BYTES + 1) },
    ]))).toThrow(/256 字节/);

    const maxRefs = Array.from({ length: MAX_CUSTOM_RULE_REFS }, (_, index) => ({
      rule_id: `custom.${String(index).padStart(3, '0')}`,
    }));
    expect(
      normalizePolicyDocument(policyWithCustomRuleRefs(maxRefs)).waf.vuln.custom_rules,
    ).toHaveLength(MAX_CUSTOM_RULE_REFS);
    expect(() => normalizePolicyDocument(policyWithCustomRuleRefs([
      ...maxRefs,
      { rule_id: 'custom.extra' },
    ]))).toThrow(/256/);
  });
});

describe('custom rule reference validation helper', () => {
  it('accepts valid references and reports per-row errors', () => {
    const validRules: CustomRuleRef[] = [
      { rule_id: 'custom.a', enabled: true, mode: 'block' },
      { rule_id: 'custom.b' },
    ];
    expect(validateCustomRuleRefs(validRules)).toEqual({
      valid: true,
      rowErrors: [{}, {}],
      generalErrors: [],
    });

    const invalid: CustomRuleRef[] = [
      { rule_id: '', mode: 'watch' as CustomRuleRef['mode'] },
      { rule_id: 'custom.dup' },
      { rule_id: 'custom.dup' },
    ];
    const result = validateCustomRuleRefs(invalid);
    expect(result.valid).toBe(false);
    expect(result.rowErrors[0].rule_id).toMatch(/不能为空/);
    expect(result.rowErrors[0].mode).toMatch(/规则模式/);
    expect(result.rowErrors[1].rule_id).toMatch(/重复/);
    expect(result.rowErrors[2].rule_id).toMatch(/重复/);

    const many: CustomRuleRef[] = Array.from(
      { length: MAX_CUSTOM_RULE_REFS + 1 },
      (_, index) => ({ rule_id: `custom.${index}` }),
    );
    const count = validateCustomRuleRefs(many);
    expect(count.valid).toBe(false);
    expect(count.generalErrors.join(' ')).toMatch(/256/);
  });
});

function fullPolicy(): PolicyDocument {
  return normalizePolicyDocument({
    ...legacyPolicy(),
    allowlist: {
      enabled: true,
      rules: [{
        id: 'allow.keep',
        cidr: '192.0.2.0/24',
        path: { type: 'exact', value: '/health' },
        methods: ['GET'],
        expires_at: '2099-01-01T00:00:00Z',
        bypass_mask: 3,
        enabled: true,
      }],
    },
    exceptions: {
      enabled: true,
      rules: [{
        id: 'exc.keep',
        target: { kind: 'rule_id', value: 'sqli.union' },
        path: { type: 'prefix', value: '/api' },
        methods: ['GET', 'POST'],
        cidrs: ['10.0.0.0/8', '2001:db8::/32'],
        expires_at: null,
        enabled: true,
      }],
    },
    geo: {
      enabled: true,
      mode: 'block',
      countries: ['CN', 'US'],
      unknown: 'allow',
    },
    cc: {
      enabled: true,
      rules: [{
        id: 'cc.keep',
        path: { type: 'any' },
        key: 'ip',
        threshold: 100,
        window_seconds: 60,
        action: 'block',
        status: 429,
        expires_at: null,
        enabled: true,
      }],
    },
    waf: {
      ...(legacyPolicy().waf as Record<string, unknown>),
    },
  });
}

describe('structured policy editing helpers', () => {
  it('generates unique rule IDs, splits list input, and converts datetime values', () => {
    expect(nextRuleId('allowlist', [])).toBe('allowlist.1');
    expect(nextRuleId('allowlist', ['allowlist.1', 'allowlist.3'])).toBe('allowlist.2');
    expect(splitListInput('10.0.0.0/8, 192.168.0.0/16\n 172.16.0.0/12 , ')).toEqual([
      '10.0.0.0/8',
      '192.168.0.0/16',
      '172.16.0.0/12',
    ]);

    const local = '2099-01-01T12:30';
    const iso = fromDateTimeLocalValue(local);
    const expected = `${new Date(local).toISOString().slice(0, 19)}Z`;
    expect(iso).toBe(expected);
    expect(toDateTimeLocalValue(iso)).toBe(local);
    expect(fromDateTimeLocalValue('')).toBeNull();
    expect(toDateTimeLocalValue(null)).toBe('');
  });

  it('validates canonical IPv4/IPv6 addresses and CIDR networks', () => {
    expect(validateCidr('192.0.2.0/24')).toBeNull();
    expect(validateCidr('192.0.2.10')).toBeNull();
    expect(validateCidr('2001:db8::/32')).toBeNull();
    expect(validateCidr('2001:db8::1')).toBeNull();
    expect(validateCidr('::1')).toBeNull();
    expect(validateCidr('0.0.0.0/0')).toBeNull();
    expect(validateCidr('::/0')).toBeNull();

    expect(validateCidr('')).toMatch(/不能为空/);
    expect(validateCidr('not-a-cidr')).toMatch(/有效的 IP 或 CIDR/);
    expect(validateCidr('192.0.2.1/24')).toMatch(/主机位必须为 0/);
    expect(validateCidr('2001:db8::1/32')).toMatch(/主机位必须为 0/);
    expect(validateCidr('10.0.0.0/33')).toMatch(/0-32/);
    expect(validateCidr('2001:db8::/129')).toMatch(/0-128/);
    expect(validateCidr('fe80::1%eth0')).toMatch(/区域标识/);
  });

  it('validates every structured policy section and reports field errors', () => {
    const valid = fullPolicy();
    expect(validatePolicyForEditing(valid).valid).toBe(true);

    const badAllowlist = fullPolicy();
    badAllowlist.allowlist.rules[0] = {
      ...badAllowlist.allowlist.rules[0],
      cidr: '192.0.2.1/24',
      path: { type: 'exact', value: 'health' },
      bypass_mask: 64,
    };
    const allowlistErrors = validateAllowlistPolicy(badAllowlist.allowlist);
    expect(allowlistErrors.valid).toBe(false);
    expect(allowlistErrors.rowErrors[0].cidr).toMatch(/主机位/);
    expect(allowlistErrors.rowErrors[0].path).toMatch(/\/ 开头/);
    expect(allowlistErrors.rowErrors[0].bypass_mask).toMatch(/跳过项/);

    const duplicateAllowlist = fullPolicy();
    duplicateAllowlist.allowlist.rules = [
      ...duplicateAllowlist.allowlist.rules,
      { ...duplicateAllowlist.allowlist.rules[0] },
    ];
    expect(validateAllowlistPolicy(duplicateAllowlist.allowlist).rowErrors[0].id)
      .toMatch(/重复/);

    const badExceptions = fullPolicy();
    badExceptions.exceptions.rules[0] = {
      ...badExceptions.exceptions.rules[0],
      target: { kind: 'rule_id', value: '' },
      path: { type: 'prefix', value: '/api?x=1' },
      cidrs: ['not-a-cidr'],
    };
    const exceptionErrors = validateExceptionsPolicy(badExceptions.exceptions);
    expect(exceptionErrors.valid).toBe(false);
    expect(exceptionErrors.rowErrors[0].target).toMatch(/请选择/);
    expect(exceptionErrors.rowErrors[0].path).toMatch(/查询参数/);
    expect(exceptionErrors.rowErrors[0].cidrs).toMatch(/有效的 IP 或 CIDR/);

    const badCC = fullPolicy();
    badCC.cc.rules[0] = {
      ...badCC.cc.rules[0],
      threshold: 0,
      window_seconds: 0,
      status: 399,
    };
    const ccErrors = validateCCPolicy(badCC.cc);
    expect(ccErrors.valid).toBe(false);
    expect(ccErrors.rowErrors[0].threshold).toMatch(/1-1000000/);
    expect(ccErrors.rowErrors[0].window_seconds).toMatch(/1-86400/);
    expect(ccErrors.rowErrors[0].status).toMatch(/400-599/);

    const badGeo = fullPolicy();
    badGeo.geo.countries = ['cn'];
    expect(validateGeoPolicy(badGeo.geo).valid).toBe(false);

    const badHttp = fullPolicy();
    badHttp.http.max_upload_bytes = badHttp.http.max_body_bytes + 1;
    badHttp.http.allowed_content_types = ['*/*'];
    const httpErrors = validateHttpPolicy(badHttp.http);
    expect(httpErrors.valid).toBe(false);
    expect(httpErrors.fieldErrors.max_upload_bytes).toMatch(/不能超过最大请求体大小/);
    expect(httpErrors.fieldErrors.allowed_content_types).toMatch(/格式无效/);

    const badBody = fullPolicy();
    badBody.waf.body.mode = 'buffer';
    badBody.waf.body.overlap_bytes = badBody.waf.body.window_bytes;
    badBody.waf.body.stream_forward = true;
    const bodyErrors = validateBodyPolicy(badBody.waf.body);
    expect(bodyErrors.valid).toBe(false);
    expect(bodyErrors.fieldErrors.overlap_bytes).toMatch(/必须小于检测窗口/);
    expect(bodyErrors.fieldErrors.stream_forward).toMatch(/流式检查模式/);

    expect(validateCommonFamilyOverrides({ '': false }).valid).toBe(false);
    expect(validateVulnFamilyOverrides({ '': false }).valid).toBe(false);
    expect(validateVulnRuleOverrides({ '': true }).valid).toBe(false);

    const invalidCustom = fullPolicy();
    invalidCustom.waf.vuln.custom_rules = [
      { rule_id: '', mode: 'watch' as CustomRuleRef['mode'] },
    ];
    const result = validatePolicyForEditing(invalidCustom);
    expect(result.valid).toBe(false);
    expect(result.custom.rowErrors[0].rule_id).toMatch(/不能为空/);
    expect(result.custom.rowErrors[0].mode).toMatch(/规则模式/);
  });
});

describe('policy display helpers', () => {
  it('provides the complete ISO-3166 country set with Chinese names', () => {
    expect(ISO_COUNTRY_CODES).toHaveLength(249);
    expect(new Set(ISO_COUNTRY_CODES).size).toBe(249);
    expect(ISO_COUNTRY_CODES).toContain('CN');
    expect(ISO_COUNTRY_CODES).toContain('US');
    expect(countryOptionLabel('CN')).toContain('中国');
    expect(countryOptionLabel('CN')).toContain('(CN)');
    expect(countryDisplayName('TW')).toBe('中国台湾');
    expect(countryOptionLabel('TW')).toBe('中国台湾 (TW)');
    expect(BLOCK_LEVEL_OPTIONS.map((option) => option.value)).toEqual(['high', 'medium', 'low']);
    expect(blockLevelDescription('high')).toContain('高置信度');
    expect(blockLevelDescription('medium')).toContain('中置信度');
    expect(blockLevelDescription('low')).toContain('2 条及以上不同规则');
  });
});
