import type { AllowlistPolicy, AllowlistRule } from '../../api/types';
import {
  BYPASS_BITS,
  MAX_ALLOWLIST_RULES,
  type RuleSectionValidation,
} from '../../lib/policy';
import { Field, fieldClass } from '../ui';
import {
  CheckboxGroup,
  DateTimeField,
  InlineSwitch,
  MethodsChecklist,
  RuleCollectionSection,
} from './primitives';
import {
  updateRuleAt,
  updateRulePathType,
  updateRulePathValue,
  useRuleCollection,
} from './ruleEditing';
import { RulePathFields } from './RulePathFields';

const BYPASS_OPTIONS = [
  { key: 'geo', bit: BYPASS_BITS.geo, label: '跳过地区限制' },
  { key: 'cc', bit: BYPASS_BITS.cc, label: '跳过 CC 限速' },
  { key: 'http', bit: BYPASS_BITS.http, label: '跳过 HTTP 限制' },
  { key: 'common', bit: BYPASS_BITS.common, label: '跳过通用漏洞防护' },
  { key: 'vuln', bit: BYPASS_BITS.vuln, label: '跳过漏洞防护规则' },
  { key: 'ban', bit: BYPASS_BITS.ban, label: '跳过自动封禁' },
] as const;

export function AllowlistEditor({
  policy,
  onChange,
  validation,
}: {
  policy: AllowlistPolicy;
  onChange: (mutate: (next: AllowlistPolicy) => void) => void;
  validation: RuleSectionValidation;
}) {
  const collection = useRuleCollection<AllowlistRule, AllowlistPolicy>({
    onChange,
    maxRules: MAX_ALLOWLIST_RULES,
    idPrefix: 'allowlist',
    createRule: (id) => ({
          id,
          cidr: '',
          path: { type: 'any' },
          methods: [],
          expires_at: null,
          bypass_mask: 0,
          enabled: true,
    }),
  });

  return (
    <RuleCollectionSection
      ariaLabel="白名单"
      title="白名单"
      addLabel="添加白名单规则"
      toggleLabel="启用白名单"
      policy={policy}
      validation={validation}
      maxRules={MAX_ALLOWLIST_RULES}
      emptyText="当前没有白名单规则。点击“添加白名单规则”创建。"
      idPrefix="allowlist"
      itemTitle={(index) => `规则 ${index + 1}`}
      removeLabel={(index) => `删除白名单规则 ${index + 1}`}
      onToggle={collection.setEnabled}
      onAdd={collection.addRule}
      onRemove={collection.removeRule}
      onExpiryChange={collection.setExpiry}
      renderFields={(rule, index, errors, setExpiry) => (
        <>
                <div className="form-grid three">
                  <Field
                    label={`白名单规则 ${index + 1} IP 或 CIDR`}
                    htmlFor={`allowlist-cidr-${index}`}
                    required
                    error={errors.cidr}
                    hint="例如 192.0.2.0/24 或 2001:db8::/32"
                  >
                    <input
                      id={`allowlist-cidr-${index}`}
                      className={fieldClass('input mono', errors.cidr)}
                      value={rule.cidr}
                      autoComplete="off"
                      placeholder="192.0.2.0/24"
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.cidr = event.target.value;
                        });
                      })}
                    />
                  </Field>
                  <RulePathFields
                    index={index}
                    idPrefix="allowlist"
                    labelPrefix="白名单规则"
                    path={rule.path}
                    error={errors.path}
                    exactPlaceholder="/health"
                    onTypeChange={(type) => onChange((next) => {
                      updateRulePathType(next.rules, index, type);
                    })}
                    onValueChange={(value) => onChange((next) => {
                      updateRulePathValue(next.rules, index, value);
                    })}
                  />
                  <MethodsChecklist
                    label={`白名单规则 ${index + 1} 请求方法`}
                    ariaPrefix={`白名单规则 ${index + 1} 方法`}
                    value={rule.methods}
                    hint="不选择表示适用于全部方法"
                    error={errors.methods}
                    onChange={(methods) => onChange((next) => {
                      updateRuleAt(next.rules, index, (target) => {
                        target.methods = methods;
                      });
                    })}
                  />
                  <DateTimeField
                    id={`allowlist-expires-${index}`}
                    label={`白名单规则 ${index + 1} 到期时间`}
                    value={rule.expires_at}
                    error={errors.expires_at}
                    onChange={setExpiry}
                  />
                </div>
                <div className="form-grid">
                  <Field
                    label={`白名单规则 ${index + 1} 跳过检查`}
                    hint="命中白名单后，勾选的检测模块会被跳过"
                    error={errors.bypass_mask}
                  >
                    <CheckboxGroup
                      options={BYPASS_OPTIONS.map((option) => ({
                        key: option.key,
                        label: option.label,
                        ariaLabel: `白名单规则 ${index + 1} ${option.label}`,
                        checked: (rule.bypass_mask & option.bit) !== 0,
                        onChange: (checked) => onChange((next) => {
                          updateRuleAt(next.rules, index, (target) => {
                            target.bypass_mask = checked
                              ? target.bypass_mask | option.bit
                              : target.bypass_mask & ~option.bit;
                          });
                        }),
                      }))}
                    />
                  </Field>
                  <div className="form-switch-cell">
                    <InlineSwitch
                      ariaLabel={`白名单规则 ${index + 1} 启用`}
                      label="启用此规则"
                      checked={rule.enabled}
                      onChange={(checked) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.enabled = checked;
                        });
                      })}
                    />
                  </div>
                </div>
        </>
      )}
    />
  );
}
