import type { GlobalCustomRule, RuleMode, VulnWafPolicy } from '../../api/types';
import { customRuleDisplayName } from '../../lib/ruleLabels';
import { InlineNote, LoadingBlock } from '../ui';
import { CustomRuleSummary } from './CustomRuleSummary';
import { RuleCard, ValidationErrors } from './primitives';

export function CustomRuleRefsEditor({
  policy,
  definitions,
  siteMode,
  validation,
  loading,
  error,
  onRetry,
  onChange,
}: {
  policy: VulnWafPolicy;
  definitions: GlobalCustomRule[];
  siteMode: 'observe' | 'enforce';
  validation: { generalErrors: string[]; rowErrors: Array<Record<string, string>> };
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  onChange: (mutate: (next: VulnWafPolicy) => void) => void;
}) {
  const refs = policy.custom_rules ?? [];
  const knownIDs = new Set(definitions.map((rule) => rule.id));
  const unknownRefs = refs.filter((ref) => !knownIDs.has(ref.rule_id));

  const setRef = (rule: GlobalCustomRule, patch: Partial<{ enabled: boolean; mode: RuleMode }>) => {
    onChange((next) => {
      const current = next.custom_rules ?? [];
      const index = current.findIndex((ref) => ref.rule_id === rule.id);
      if (index < 0) {
        next.custom_rules = [...current, { rule_id: rule.id, ...patch }];
      } else {
        next.custom_rules = current.map((ref, refIndex) => (
          refIndex === index ? { ...ref, ...patch } : ref
        ));
      }
    });
  };

  const removeRef = (ruleID: string) => {
    onChange((next) => {
      const remaining = (next.custom_rules ?? []).filter((ref) => ref.rule_id !== ruleID);
      if (remaining.length === 0) {
        delete next.custom_rules;
      } else {
        next.custom_rules = remaining;
      }
    });
  };

  const toggleReferenced = (rule: GlobalCustomRule, checked: boolean) => {
    if (checked) {
      onChange((next) => {
        const current = next.custom_rules ?? [];
        if (current.some((ref) => ref.rule_id === rule.id)) return;
        next.custom_rules = [...current, { rule_id: rule.id }];
      });
    } else {
      removeRef(rule.id);
    }
  };

  return (
    <section className="stack gap-10" role="region" aria-label="自定义规则引用">
      <div className="section-heading">
        <div>
          <div className="form-section-title">自定义规则</div>
          <span className="micro muted">
            引用“防护策略 · 自定义规则”中定义的全局规则；站点模式为观察时规则强制观察。
          </span>
        </div>
      </div>
      <InlineNote tone="info">
        站点模式为阻断时，可对每条引用规则选择观察或阻断；未单独覆盖时继承全局规则的默认开关与默认模式。
      </InlineNote>
      <ValidationErrors errors={validation.generalErrors} />
      {unknownRefs.length > 0 && (
        <InlineNote tone="warn">
          <div className="stack gap-6">
            <span>存在未知的全局规则引用，请移除后再保存：</span>
            {unknownRefs.map((ref) => (
              <div key={ref.rule_id} className="actions">
                <code className="mono">{ref.rule_id}</code>
                <button
                  type="button"
                  className="button small"
                  onClick={() => removeRef(ref.rule_id)}
                >
                  移除引用
                </button>
              </div>
            ))}
          </div>
        </InlineNote>
      )}
      {loading && definitions.length === 0 && (
        <LoadingBlock rows={3} label="正在加载全局自定义规则" />
      )}
      {Boolean(error) && definitions.length === 0 && (
        <InlineNote tone="warn">
          <div className="stack gap-10">
            <span>全局自定义规则暂时无法加载，仍可保存或移除已有引用。</span>
            <div>
              <button type="button" className="button small" onClick={onRetry}>
                重试加载自定义规则
              </button>
            </div>
          </div>
        </InlineNote>
      )}
      {!loading && !error && definitions.length === 0 && (
        <div className="empty-inline">
          当前没有全局自定义规则。请先到“防护策略”菜单创建。
        </div>
      )}
      {definitions.map((rule) => {
        const refIndex = refs.findIndex((ref) => ref.rule_id === rule.id);
        const ref = refIndex >= 0 ? refs[refIndex] : null;
        const referenced = ref !== null;
        const enabled = referenced ? (ref.enabled ?? rule.default_enabled) : false;
        const mode = siteMode === 'observe'
          ? 'observe'
          : (ref?.mode ?? rule.default_mode);
        const rowErrors = refIndex >= 0 ? (validation.rowErrors[refIndex] ?? {}) : {};
        const invalid = Object.keys(rowErrors).length > 0;
        return (
          <RuleCard
            key={rule.id}
            title={customRuleDisplayName(rule)}
            invalid={invalid}
          >
            <div className="stack gap-6">
              <CustomRuleSummary rule={rule} defaultPrefix="全局默认" />
              {Object.values(rowErrors).map((message) => (
                <span key={message} className="error-text" role="alert">{message}</span>
              ))}
              <div className="form-grid three">
                <label className="micro" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="checkbox"
                    aria-label={`引用规则 ${customRuleDisplayName(rule)}`}
                    checked={referenced}
                    onChange={(event) => toggleReferenced(rule, event.target.checked)}
                  />
                  引用此规则
                </label>
                <label className="micro" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="checkbox"
                    aria-label={`启用引用规则 ${customRuleDisplayName(rule)}`}
                    checked={enabled}
                    disabled={!referenced}
                    onChange={(event) => setRef(rule, { enabled: event.target.checked })}
                  />
                  启用
                </label>
                <label className="micro" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  模式：
                  <select
                    className="select"
                    aria-label={`规则模式 ${customRuleDisplayName(rule)}`}
                    value={mode}
                    disabled={!referenced || siteMode === 'observe'}
                    onChange={(event) => setRef(rule, {
                      mode: event.target.value as RuleMode,
                    })}
                  >
                    <option value="observe">仅观察</option>
                    <option value="block">阻断</option>
                  </select>
                </label>
              </div>
              {siteMode === 'observe' && (
                <span className="micro muted">站点为观察模式，引用规则强制仅观察。</span>
              )}
            </div>
          </RuleCard>
        );
      })}
    </section>
  );
}
