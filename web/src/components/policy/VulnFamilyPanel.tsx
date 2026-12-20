import type { RuleDisplayVuln, VulnWafPolicy } from '../../api/types';
import {
  confidenceLabel,
  confidenceTone,
  vulnFieldLabel,
} from '../../lib/ruleLabels';
import { Tag, Toggle } from '../ui';
import { InlineSwitch } from './primitives';
import {
  ruleEffectiveEnabled,
  type VulnFamilyGroup,
} from './vulnRulesModel';

export function VulnFamilyList({
  families,
  selectedFamilyID,
  policy,
  onSelect,
}: {
  families: VulnFamilyGroup[];
  selectedFamilyID: string;
  policy: VulnWafPolicy;
  onSelect: (familyID: string) => void;
}) {
  return (
    <div
      className="vuln-family-list"
      role="tablist"
      aria-label="漏洞子类"
      aria-orientation="vertical"
    >
      {families.map((family) => {
        const active = family.id === selectedFamilyID;
        const enabled = policy.family_overrides[family.id] !== false;
        return (
          <button
            key={family.id}
            type="button"
            role="tab"
            id={`vuln-family-tab-${family.id}`}
            aria-selected={active}
            aria-controls={`vuln-family-panel-${family.id}`}
            className={`vuln-family-item ${active ? 'active' : ''}`}
            onClick={() => onSelect(family.id)}
          >
            <span className="stack gap-2">
              <strong>{family.name}</strong>
              <span className="micro muted">{family.rules.length} 条规则</span>
            </span>
            {!enabled && <Tag tone="neutral">已停用</Tag>}
          </button>
        );
      })}
    </div>
  );
}

function VulnRuleRow({
  rule,
  policy,
  familyEnabled,
  onToggle,
}: {
  rule: RuleDisplayVuln;
  policy: VulnWafPolicy;
  familyEnabled: boolean;
  onToggle: (rule: RuleDisplayVuln, enabled: boolean) => void;
}) {
  const effectiveEnabled = ruleEffectiveEnabled(policy, rule);
  const defaultEnabled = rule.default_enabled ?? true;
  const isOverridden = Object.prototype.hasOwnProperty.call(
    policy.rule_overrides,
    rule.id,
  );
  const fields = rule.fields && rule.fields.length > 0
    ? rule.fields.map(vulnFieldLabel).join('、')
    : '全部字段';
  return (
    <div className="vuln-rule-row">
      <div className="stack gap-4">
        <strong>{rule.name}</strong>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
          <Tag tone={confidenceTone(rule.confidence)}>
            置信度：{confidenceLabel(rule.confidence)}
          </Tag>
          <Tag tone={defaultEnabled ? 'ok' : 'neutral'}>
            默认{defaultEnabled ? '启用' : '停用'}
          </Tag>
          <Tag tone={effectiveEnabled ? 'ok' : 'neutral'}>
            {effectiveEnabled ? '当前启用' : '当前停用'}
          </Tag>
          {isOverridden && <Tag tone="warn">已覆盖</Tag>}
          {!familyEnabled && <Tag tone="neutral">子类已停用</Tag>}
        </div>
        <span className="micro muted">检测字段：{fields}</span>
      </div>
      <InlineSwitch
        ariaLabel={`${rule.name} 启用`}
        checked={effectiveEnabled}
        disabled={!policy.enabled || !familyEnabled}
        onChange={(checked) => onToggle(rule, checked)}
      />
    </div>
  );
}

export function VulnFamilyPanel({
  family,
  policy,
  onToggleFamily,
  onResetFamily,
  onToggleRule,
}: {
  family: VulnFamilyGroup;
  policy: VulnWafPolicy;
  onToggleFamily: (familyID: string, enabled: boolean) => void;
  onResetFamily: (familyID: string) => void;
  onToggleRule: (rule: RuleDisplayVuln, enabled: boolean) => void;
}) {
  const familyEnabled = policy.family_overrides[family.id] !== false;
  const hasFamilyChange = policy.family_overrides[family.id] !== undefined
    || family.rules.some((rule) => (
      Object.prototype.hasOwnProperty.call(policy.rule_overrides, rule.id)
    ));
  return (
    <div
      className="vuln-family-panel"
      role="tabpanel"
      id={`vuln-family-panel-${family.id}`}
      aria-labelledby={`vuln-family-tab-${family.id}`}
    >
      <div className="section-heading">
        <div>
          <strong>{family.name}</strong>
          <div className="micro muted">
            子类开关控制该类型下的全部规则；未单独调整的规则默认启用。
          </div>
        </div>
        <button
          type="button"
          className="button small"
          disabled={!hasFamilyChange}
          onClick={() => onResetFamily(family.id)}
        >
          恢复此子类默认
        </button>
      </div>

      <div className="form-switch-cell">
        <Toggle
          label={`启用子类：${family.name}`}
          description={policy.enabled
            ? `${family.rules.length} 条规则 · 当前生效 ${family.rules.filter((rule) => ruleEffectiveEnabled(policy, rule)).length} 条`
            : '漏洞防护规则总开关已关闭，配置会保留但不生效'}
          checked={familyEnabled}
          disabled={!policy.enabled}
          onChange={(checked) => onToggleFamily(family.id, checked)}
        />
      </div>

      <details className="vuln-rule-details">
        <summary>
          漏洞规则（{family.rules.length} 条，默认启用；点击展开）
        </summary>
        <div
          className="vuln-rule-list"
          role="group"
          aria-label={`${family.name} 漏洞规则`}
        >
          {family.rules.map((rule) => (
            <VulnRuleRow
              key={rule.id}
              rule={rule}
              policy={policy}
              familyEnabled={familyEnabled}
              onToggle={onToggleRule}
            />
          ))}
        </div>
      </details>
    </div>
  );
}
