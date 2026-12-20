import type { GlobalCustomRule } from '../../api/types';
import { ruleMatcherLabel, ruleModeLabel } from '../../lib/policyDisplay';
import {
  confidenceLabel,
  confidenceTone,
  ruleFamilyLabel,
  vulnFieldLabel,
} from '../../lib/ruleLabels';
import { Tag } from '../ui';

export function CustomRuleSummary({
  rule,
  defaultPrefix = '默认',
}: {
  rule: GlobalCustomRule;
  defaultPrefix?: string;
}) {
  return (
    <>
      <div className="actions" style={{ flexWrap: 'wrap' }}>
        <code className="mono micro">{rule.id}</code>
        <Tag tone="neutral">子类：{ruleFamilyLabel(rule.family)}</Tag>
        <Tag tone={confidenceTone(rule.confidence)}>
          置信度：{confidenceLabel(rule.confidence)}
        </Tag>
        <Tag tone="neutral">{ruleMatcherLabel(rule.matcher)}</Tag>
        <Tag tone="neutral">状态码：{rule.status}</Tag>
        <Tag tone={rule.default_enabled ? 'ok' : 'neutral'}>
          {defaultPrefix}{rule.default_enabled ? '开启' : '关闭'}
        </Tag>
        <Tag tone={rule.default_mode === 'block' ? 'danger' : 'warn'}>
          {defaultPrefix}：{ruleModeLabel(rule.default_mode)}
        </Tag>
      </div>
      <div className="micro muted">
        检测字段：{rule.fields.map(vulnFieldLabel).join('、')}
      </div>
    </>
  );
}
