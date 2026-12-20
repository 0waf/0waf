import type {
  RuleCatalog,
  RuleDisplayVuln,
  VulnWafPolicy,
} from '../../api/types';

export interface VulnFamilyGroup {
  id: string;
  name: string;
  rules: RuleDisplayVuln[];
}

export function buildVulnFamilies(catalog?: RuleCatalog): VulnFamilyGroup[] {
  const catalogFamilies = new Map(
    (catalog?.families ?? []).map((family) => [family.id, family.name]),
  );
  const byID = new Map<string, VulnFamilyGroup>();
  for (const rule of catalog?.vuln ?? []) {
    let group = byID.get(rule.family);
    if (!group) {
      group = {
        id: rule.family,
        name: rule.family_name || catalogFamilies.get(rule.family) || rule.family,
        rules: [],
      };
      byID.set(rule.family, group);
    }
    group.rules.push(rule);
  }
  const ordered: VulnFamilyGroup[] = [];
  for (const family of catalog?.families ?? []) {
    const group = byID.get(family.id);
    if (group) {
      ordered.push(group);
      byID.delete(family.id);
    }
  }
  ordered.push(...byID.values());
  return ordered;
}

export function ruleEffectiveEnabled(
  policy: VulnWafPolicy,
  rule: RuleDisplayVuln,
): boolean {
  if (policy.family_overrides[rule.family] === false) return false;
  if (Object.prototype.hasOwnProperty.call(policy.rule_overrides, rule.id)) {
    return policy.rule_overrides[rule.id];
  }
  return rule.default_enabled ?? true;
}
