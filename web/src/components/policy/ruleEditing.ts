import type {
  AllowlistPath,
  AllowlistPathType,
  ExceptionPath,
} from '../../api/types';
import { nextRuleId } from '../../lib/policy';

export type EditablePolicyPath = AllowlistPath | ExceptionPath;

export function nextPathForType(
  current: EditablePolicyPath,
  type: AllowlistPathType,
): AllowlistPath {
  return type === 'any' ? { type } : { type, value: current.value ?? '' };
}

export function removeRuleAt<T>(rules: T[], index: number): T[] {
  return rules.filter((_, ruleIndex) => ruleIndex !== index);
}

export function updateRuleAt<T>(
  rules: T[],
  index: number,
  mutate: (rule: T) => void,
): void {
  const rule = rules[index];
  if (rule) mutate(rule);
}

export function updateRuleExpiry<T extends { expires_at: string | null; expired?: boolean }>(
  rules: T[],
  index: number,
  expiresAt: string | null,
): void {
  updateRuleAt(rules, index, (rule) => {
    rule.expires_at = expiresAt;
    delete rule.expired;
  });
}

export function updateRulePathType<T extends { path: EditablePolicyPath }>(
  rules: T[],
  index: number,
  type: AllowlistPathType,
): void {
  updateRuleAt(rules, index, (rule) => {
    rule.path = nextPathForType(rule.path, type);
  });
}

export function updateRulePathValue<T extends { path: EditablePolicyPath }>(
  rules: T[],
  index: number,
  value: string,
): void {
  updateRuleAt(rules, index, (rule) => {
    if (rule.path.type === 'any') return;
    rule.path = { ...rule.path, value };
  });
}

export function useRuleCollection<
  T extends { id: string; expires_at: string | null; expired?: boolean },
  P extends { enabled: boolean; rules: T[] },
>({
  onChange,
  maxRules,
  idPrefix,
  createRule,
}: {
  onChange: (mutate: (next: P) => void) => void;
  maxRules: number;
  idPrefix: string;
  createRule: (id: string) => T;
}) {
  return {
    addRule: () => onChange((next) => {
      if (next.rules.length >= maxRules) return;
      next.rules = [
        ...next.rules,
        createRule(nextRuleId(idPrefix, next.rules.map((rule) => rule.id))),
      ];
    }),
    removeRule: (index: number) => onChange((next) => {
      next.rules = removeRuleAt(next.rules, index);
    }),
    setExpiry: (index: number, expiresAt: string | null) => onChange((next) => {
      updateRuleExpiry(next.rules, index, expiresAt);
    }),
    setEnabled: (enabled: boolean) => onChange((next) => {
      next.enabled = enabled;
    }),
  };
}
