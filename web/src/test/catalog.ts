import type { RuleCatalog } from '../api/types';

// Shared rule-catalog fixture for event-related page tests. The vuln entry
// carries only base fields; tests that exercise extended metadata add
// confidence/matcher/fields via spread.
export function makeRuleCatalog(): RuleCatalog {
  return {
    common: [{
      id: 'semantic.sqli.union_select',
      name: '联合查询注入',
      family: 'sqli',
      family_name: 'SQL 注入',
      description: 'UNION SELECT 注入',
    }],
    vuln: [{
      id: 'vendor.xss.script',
      name: '脚本标签注入',
      family: 'xss',
      family_name: '跨站脚本',
    }],
    families: [
      { id: 'sqli', name: 'SQL 注入' },
      { id: 'xss', name: '跨站脚本' },
    ],
  };
}
