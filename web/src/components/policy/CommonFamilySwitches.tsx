import { useMemo } from 'react';
import type { RuleCatalog } from '../../api/types';
import { InlineNote, LoadingBlock, Toggle } from '../ui';

interface CommonFamilyOption {
  id: string;
  name: string;
  ruleCount: number;
}

export function CommonFamilySwitches({
  overrides,
  disabled,
  catalog,
  loading,
  error,
  onRetry,
  onChange,
}: {
  overrides: Record<string, boolean>;
  disabled: boolean;
  catalog?: RuleCatalog;
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  onChange: (mutate: (next: Record<string, boolean>) => void) => void;
}) {
  const families = useMemo(() => {
    const byID = new Map<string, CommonFamilyOption>();
    const catalogFamilies = new Map(
      (catalog?.families ?? []).map((family) => [family.id, family.name]),
    );
    for (const rule of catalog?.common ?? []) {
      let family = byID.get(rule.family);
      if (!family) {
        family = {
          id: rule.family,
          name: rule.family_name || catalogFamilies.get(rule.family) || rule.family,
          ruleCount: 0,
        };
        byID.set(rule.family, family);
      }
      family.ruleCount += 1;
    }
    const orderedIDs: string[] = [];
    for (const family of catalog?.families ?? []) {
      if (byID.has(family.id)) orderedIDs.push(family.id);
    }
    for (const familyID of byID.keys()) {
      if (!orderedIDs.includes(familyID)) orderedIDs.push(familyID);
    }
    for (const familyID of Object.keys(overrides)) {
      if (byID.has(familyID)) continue;
      byID.set(familyID, {
        id: familyID,
        name: catalogFamilies.get(familyID) || familyID,
        ruleCount: 0,
      });
      orderedIDs.push(familyID);
    }
    return orderedIDs.map((id) => byID.get(id)).filter(Boolean) as CommonFamilyOption[];
  }, [catalog, overrides]);

  const setFamilyEnabled = (familyID: string, enabled: boolean) => {
    onChange((next) => {
      if (enabled) delete next[familyID];
      else next[familyID] = false;
    });
  };

  return (
    <div className="stack gap-10">
      {loading && !catalog && (
        <LoadingBlock rows={2} label="正在加载通用漏洞子类" />
      )}
      {Boolean(error) && !catalog && (
        <InlineNote tone="warn">
          <div className="stack gap-10">
            <span>规则目录暂时无法加载，仍可保存或恢复已有子类开关。</span>
            <div>
              <button type="button" className="button small" onClick={onRetry}>
                重试加载规则目录
              </button>
            </div>
          </div>
        </InlineNote>
      )}
      {families.length === 0 && !loading && !error && (
        <div className="empty-inline">当前没有可配置的通用漏洞子类。</div>
      )}
      {families.length > 0 && (
        <div
          className="common-family-grid"
          role="group"
          aria-label="通用漏洞防护子类"
        >
          {families.map((family) => {
            const enabled = overrides[family.id] !== false;
            return (
              <div key={family.id} className="form-switch-cell">
                <Toggle
                  label={family.name}
                  description={`${family.ruleCount > 0 ? `${family.ruleCount} 条通用规则 · ` : ''}${enabled ? '已启用' : '已停用'}`}
                  checked={enabled}
                  disabled={disabled}
                  onChange={(checked) => setFamilyEnabled(family.id, checked)}
                />
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
