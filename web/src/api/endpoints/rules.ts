import type {
  CustomRuleTestResult,
  DefaultProtectionPolicy,
  GlobalCustomRule,
  RuleCatalog,
  RulePolicyResponse,
} from '../types';
import type { Transport } from '../transport';

export interface RuleEndpoints {
  getRuleCatalog(): Promise<RuleCatalog>;
  getRulePolicy(): Promise<RulePolicyResponse>;
  updateDefaultProtectionPolicy(policy: DefaultProtectionPolicy): Promise<DefaultProtectionPolicy>;
  createCustomRule(rule: GlobalCustomRule): Promise<GlobalCustomRule>;
  updateCustomRule(id: string, rule: GlobalCustomRule): Promise<GlobalCustomRule>;
  testCustomRule(rule: GlobalCustomRule, testRequest: string): Promise<CustomRuleTestResult>;
  deleteCustomRule(id: string): Promise<void>;
}

export function createRuleEndpoints(transport: Transport): RuleEndpoints {
  return {
    async getRuleCatalog() {
      const { body } = await transport.request<RuleCatalog>('/rules');
      return body;
    },

    async getRulePolicy() {
      const { body } = await transport.request<RulePolicyResponse>('/rule-policy');
      return body;
    },

    async updateDefaultProtectionPolicy(policy) {
      const { body } = await transport.jsonRequest<DefaultProtectionPolicy>(
        '/rule-policy/default',
        'PUT',
        policy,
      );
      return body;
    },

    async createCustomRule(rule) {
      const { body } = await transport.jsonRequest<GlobalCustomRule>(
        '/custom-rules',
        'POST',
        rule,
      );
      return body;
    },

    async updateCustomRule(id, rule) {
      const { body } = await transport.jsonRequest<GlobalCustomRule>(
        `/custom-rules/${encodeURIComponent(id)}`,
        'PUT',
        rule,
      );
      return body;
    },

    async testCustomRule(rule, testRequest) {
      const { body } = await transport.jsonRequest<CustomRuleTestResult>(
        '/custom-rule-test',
        'POST',
        { rule, test_request: testRequest },
      );
      return body;
    },

    async deleteCustomRule(id) {
      await transport.request<void>(
        `/custom-rules/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
        { allowEmpty: true },
      );
    },
  };
}
