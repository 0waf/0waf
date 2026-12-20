import type { PolicyEditingValidation } from './policyValidation';

export type PolicySection =
  | 'basics'
  | 'allowlist'
  | 'exceptions'
  | 'geo'
  | 'cc'
  | 'http'
  | 'body'
  | 'custom';

export const POLICY_SECTIONS: Array<{ id: PolicySection; label: string }> = [
  { id: 'basics', label: '基础防护' },
  { id: 'allowlist', label: '白名单' },
  { id: 'exceptions', label: '例外规则' },
  { id: 'geo', label: '地域策略' },
  { id: 'cc', label: 'CC 限速' },
  { id: 'http', label: 'HTTP 限制' },
  { id: 'body', label: '请求体检查' },
  { id: 'custom', label: '自定义规则' },
];

export function policySectionInvalidMap(
  validation: PolicyEditingValidation | null,
): Record<PolicySection, boolean> {
  if (!validation) {
    return Object.fromEntries(
      POLICY_SECTIONS.map((section) => [section.id, false]),
    ) as Record<PolicySection, boolean>;
  }
  return {
    basics: validation.generalErrors.length > 0
      || !validation.common.valid
      || !validation.vuln.valid,
    allowlist: !validation.allowlist.valid,
    exceptions: !validation.exceptions.valid,
    geo: !validation.geo.valid,
    cc: !validation.cc.valid,
    http: !validation.http.valid,
    body: !validation.body.valid,
    custom: !validation.custom.valid,
  };
}
