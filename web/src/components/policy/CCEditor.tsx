import type { CCPolicy, CCRule } from '../../api/types';
import {
  MAX_CC_RULES,
  MAX_CC_STATUS,
  MAX_CC_THRESHOLD,
  MAX_CC_WINDOW_SECONDS,
  MIN_CC_STATUS,
  MIN_CC_THRESHOLD,
  MIN_CC_WINDOW_SECONDS,
  type RuleSectionValidation,
} from '../../lib/policy';
import { ccActionLabel, ccKeyLabel } from '../../lib/policyDisplay';
import { Field, fieldClass } from '../ui';
import {
  DateTimeField,
  InlineSwitch,
  RuleCollectionSection,
} from './primitives';
import {
  updateRuleAt,
  updateRulePathType,
  updateRulePathValue,
  useRuleCollection,
} from './ruleEditing';
import { RulePathFields } from './RulePathFields';

export function CCEditor({
  policy,
  onChange,
  validation,
}: {
  policy: CCPolicy;
  onChange: (mutate: (next: CCPolicy) => void) => void;
  validation: RuleSectionValidation;
}) {
  const collection = useRuleCollection<CCRule, CCPolicy>({
    onChange,
    maxRules: MAX_CC_RULES,
    idPrefix: 'cc',
    createRule: (id) => ({
          id,
          path: { type: 'any' },
          key: 'ip',
          threshold: 100,
          window_seconds: 60,
          action: 'block',
          status: 429,
          expires_at: null,
          enabled: true,
    }),
  });

  return (
    <RuleCollectionSection
      ariaLabel="CC 限速"
      title="CC 限速"
      addLabel="添加 CC 规则"
      toggleLabel="启用 CC 限速"
      policy={policy}
      validation={validation}
      maxRules={MAX_CC_RULES}
      emptyText="当前没有 CC 限速规则。点击“添加 CC 规则”创建。"
      idPrefix="cc"
      itemTitle={(index) => `CC 规则 ${index + 1}`}
      removeLabel={(index) => `删除 CC 规则 ${index + 1}`}
      onToggle={collection.setEnabled}
      onAdd={collection.addRule}
      onRemove={collection.removeRule}
      onExpiryChange={collection.setExpiry}
      renderFields={(rule, index, errors, setExpiry) => (
        <>
                <div className="form-grid three">
                  <RulePathFields
                    index={index}
                    idPrefix="cc"
                    labelPrefix="CC 规则"
                    path={rule.path}
                    error={errors.path}
                    exactPlaceholder="/api/login"
                    onTypeChange={(type) => onChange((next) => {
                      updateRulePathType(next.rules, index, type);
                    })}
                    onValueChange={(value) => onChange((next) => {
                      updateRulePathValue(next.rules, index, value);
                    })}
                  />
                  <Field label={`CC 规则 ${index + 1} 计数方式`} htmlFor={`cc-key-${index}`}>
                    <select
                      id={`cc-key-${index}`}
                      className="select"
                      value={rule.key}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.key = event.target.value as CCRule['key'];
                        });
                      })}
                    >
                      <option value="ip">{ccKeyLabel('ip')}</option>
                      <option value="ip+path">{ccKeyLabel('ip+path')}</option>
                    </select>
                  </Field>
                  <Field
                    label={`CC 规则 ${index + 1} 阈值（次）`}
                    htmlFor={`cc-threshold-${index}`}
                    required
                    error={errors.threshold}
                  >
                    <input
                      id={`cc-threshold-${index}`}
                      className={fieldClass('input', errors.threshold)}
                      type="number"
                      min={MIN_CC_THRESHOLD}
                      max={MAX_CC_THRESHOLD}
                      value={rule.threshold}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.threshold = Number(event.target.value);
                        });
                      })}
                    />
                  </Field>
                  <Field
                    label={`CC 规则 ${index + 1} 统计窗口（秒）`}
                    htmlFor={`cc-window-${index}`}
                    required
                    error={errors.window_seconds}
                  >
                    <input
                      id={`cc-window-${index}`}
                      className={fieldClass('input', errors.window_seconds)}
                      type="number"
                      min={MIN_CC_WINDOW_SECONDS}
                      max={MAX_CC_WINDOW_SECONDS}
                      value={rule.window_seconds}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.window_seconds = Number(event.target.value);
                        });
                      })}
                    />
                  </Field>
                  <Field label={`CC 规则 ${index + 1} 动作`} htmlFor={`cc-action-${index}`}>
                    <select
                      id={`cc-action-${index}`}
                      className="select"
                      value={rule.action}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.action = event.target.value as CCRule['action'];
                        });
                      })}
                    >
                      <option value="block">{ccActionLabel('block')}</option>
                      <option value="observe">{ccActionLabel('observe')}</option>
                    </select>
                  </Field>
                  <Field
                    label={`CC 规则 ${index + 1} 状态码`}
                    htmlFor={`cc-status-${index}`}
                    required
                    error={errors.status}
                  >
                    <input
                      id={`cc-status-${index}`}
                      className={fieldClass('input', errors.status)}
                      type="number"
                      min={MIN_CC_STATUS}
                      max={MAX_CC_STATUS}
                      value={rule.status}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.status = Number(event.target.value);
                        });
                      })}
                    />
                  </Field>
                  <DateTimeField
                    id={`cc-expires-${index}`}
                    label={`CC 规则 ${index + 1} 到期时间`}
                    value={rule.expires_at}
                    error={errors.expires_at}
                    onChange={setExpiry}
                  />
                </div>
                <div className="form-switch-cell">
                  <InlineSwitch
                    ariaLabel={`CC 规则 ${index + 1} 启用`}
                    label="启用此规则"
                    checked={rule.enabled}
                    onChange={(checked) => onChange((next) => {
                      updateRuleAt(next.rules, index, (target) => {
                        target.enabled = checked;
                      });
                    })}
                  />
                </div>
        </>
      )}
    />
  );
}
