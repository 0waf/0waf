import { useEffect, useMemo, useState } from 'react';
import type {
  RuleCatalog,
  RuleDisplayVuln,
  VulnWafPolicy,
} from '../../api/types';
import { InlineNote, LoadingBlock, Tag } from '../ui';
import { OverrideRows } from './VulnOverrideRows';
import {
  VulnFamilyList,
  VulnFamilyPanel,
} from './VulnFamilyPanel';
import { buildVulnFamilies } from './vulnRulesModel';

export function VulnRulesEditor({
  policy,
  catalog,
  loading,
  error,
  onRetry,
  onChange,
}: {
  policy: VulnWafPolicy;
  catalog?: RuleCatalog;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  onChange: (mutate: (next: VulnWafPolicy) => void) => void;
}) {
  const [selectedFamilyID, setSelectedFamilyID] = useState<string | null>(null);

  const families = useMemo(() => buildVulnFamilies(catalog), [catalog]);

  useEffect(() => {
    if (selectedFamilyID && families.some((family) => family.id === selectedFamilyID)) {
      return;
    }
    setSelectedFamilyID(families[0]?.id ?? null);
  }, [families, selectedFamilyID]);

  const sourceByRuleID = useMemo(() => {
    const map = new Map<string, RuleDisplayVuln>();
    for (const group of families) {
      for (const rule of group.rules) map.set(rule.id, rule);
    }
    return map;
  }, [families]);

  const selectedFamily = families.find((family) => family.id === selectedFamilyID)
    ?? families[0]
    ?? null;
  const familyOverrideCount = Object.keys(policy.family_overrides).length;
  const ruleOverrideCount = Object.keys(policy.rule_overrides).length;
  const disabledFamilyCount = Object.values(policy.family_overrides)
    .filter((enabled) => !enabled).length;
  const hasOverrides = familyOverrideCount > 0 || ruleOverrideCount > 0;

  const setFamilyEnabled = (familyID: string, enabled: boolean) => {
    onChange((next) => {
      if (enabled) delete next.family_overrides[familyID];
      else next.family_overrides[familyID] = false;
    });
  };

  const setExplicitFamilyOverride = (familyID: string, enabled: boolean) => {
    onChange((next) => {
      next.family_overrides[familyID] = enabled;
    });
  };

  const setExplicitRuleOverride = (ruleID: string, enabled: boolean) => {
    onChange((next) => {
      next.rule_overrides[ruleID] = enabled;
    });
  };

  const resetFamily = (familyID: string) => {
    onChange((next) => {
      delete next.family_overrides[familyID];
      for (const [ruleID, rule] of sourceByRuleID) {
        if (rule.family === familyID) delete next.rule_overrides[ruleID];
      }
    });
  };

  const resetRule = (ruleID: string) => {
    onChange((next) => {
      delete next.rule_overrides[ruleID];
    });
  };

  const setRuleEnabled = (rule: RuleDisplayVuln, enabled: boolean) => {
    const defaultEnabled = rule.default_enabled ?? true;
    onChange((next) => {
      if (enabled === defaultEnabled) delete next.rule_overrides[rule.id];
      else next.rule_overrides[rule.id] = enabled;
    });
  };

  const resetAll = () => {
    onChange((next) => {
      for (const key of Object.keys(next.family_overrides)) delete next.family_overrides[key];
      for (const key of Object.keys(next.rule_overrides)) delete next.rule_overrides[key];
    });
  };

  const knownFamilyIDs = new Set(families.map((family) => family.id));
  const familyEntries = Object.entries(policy.family_overrides);
  const ruleEntries = Object.entries(policy.rule_overrides);
  const extraFamilyEntries = familyEntries
    .filter(([familyID]) => !knownFamilyIDs.has(familyID));
  const extraRuleEntries = ruleEntries
    .filter(([ruleID]) => !sourceByRuleID.has(ruleID));
  const shouldShowExtra = Boolean(catalog)
    && (extraFamilyEntries.length > 0 || extraRuleEntries.length > 0);

  return (
    <div className="stack gap-10">
      <div className="exception-summary-head">
        <div className="actions">
          <Tag tone={hasOverrides ? 'warn' : 'neutral'}>
            已停用 {disabledFamilyCount} 个子类 · 已调整 {ruleOverrideCount} 条规则
          </Tag>
          {catalog && (
            <span className="micro muted">
              共 {families.length} 个子类 / {catalog.vuln.length} 条规则
            </span>
          )}
        </div>
        <button
          type="button"
          className="button small"
          onClick={resetAll}
          disabled={!hasOverrides}
        >
          全部恢复默认
        </button>
      </div>

      {loading && !catalog && (
        <LoadingBlock rows={3} label="正在加载漏洞防护规则目录" />
      )}

      {Boolean(error) && !catalog && (
        <InlineNote tone="warn">
          <div className="stack gap-10">
            <span>规则目录暂时无法加载，仍可切换或恢复已有覆盖。</span>
            <div>
              <button type="button" className="button small" onClick={onRetry}>
                重试加载规则目录
              </button>
            </div>
          </div>
        </InlineNote>
      )}

      {!catalog && (
        hasOverrides ? (
          <OverrideRows
            familyEntries={familyEntries}
            ruleEntries={ruleEntries}
            onResetFamily={(familyID) => onChange((next) => {
              delete next.family_overrides[familyID];
            })}
            onToggleFamily={setExplicitFamilyOverride}
            onResetRule={resetRule}
            onToggleRule={setExplicitRuleOverride}
          />
        ) : (
          <div className="empty-inline">当前没有自定义覆盖。</div>
        )
      )}

      {catalog && families.length === 0 && (
        <div className="empty-inline">当前没有可配置的漏洞防护规则。</div>
      )}

      {catalog && selectedFamily && (
        <div className="vuln-family-layout">
          <VulnFamilyList
            families={families}
            selectedFamilyID={selectedFamily.id}
            policy={policy}
            onSelect={setSelectedFamilyID}
          />
          <VulnFamilyPanel
            family={selectedFamily}
            policy={policy}
            onToggleFamily={setFamilyEnabled}
            onResetFamily={resetFamily}
            onToggleRule={setRuleEnabled}
          />
        </div>
      )}

      {shouldShowExtra && (
        <details className="vuln-rule-details">
          <summary>
            未在当前目录中的覆盖（{extraFamilyEntries.length + extraRuleEntries.length}）
          </summary>
          <div style={{ marginTop: 10 }}>
            <OverrideRows
              familyEntries={extraFamilyEntries}
              ruleEntries={extraRuleEntries}
              onResetFamily={(familyID) => onChange((next) => {
                delete next.family_overrides[familyID];
              })}
              onToggleFamily={setExplicitFamilyOverride}
              onResetRule={resetRule}
              onToggleRule={setExplicitRuleOverride}
            />
          </div>
        </details>
      )}
    </div>
  );
}
