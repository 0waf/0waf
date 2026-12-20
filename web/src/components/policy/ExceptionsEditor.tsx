import type {
  ExceptionRule,
  ExceptionTarget,
  ExceptionsPolicy,
  RuleCatalog,
} from '../../api/types';
import {
  MAX_EXCEPTION_RULES,
  type RuleSectionValidation,
} from '../../lib/policy';
import { Field, InlineNote } from '../ui';
import { ExceptionTargetPicker } from './ExceptionTargetPicker';
import {
  DateTimeField,
  InlineSwitch,
  MethodsChecklist,
  RuleCollectionSection,
  TextListInput,
} from './primitives';
import {
  updateRuleAt,
  updateRulePathType,
  updateRulePathValue,
  useRuleCollection,
} from './ruleEditing';
import { RulePathFields } from './RulePathFields';

export function ExceptionsEditor({
  policy,
  onChange,
  validation,
  catalog,
  catalogLoading,
  catalogError,
}: {
  policy: ExceptionsPolicy;
  onChange: (mutate: (next: ExceptionsPolicy) => void) => void;
  validation: RuleSectionValidation;
  catalog?: RuleCatalog;
  catalogLoading: boolean;
  catalogError: unknown;
}) {
  const collection = useRuleCollection<ExceptionRule, ExceptionsPolicy>({
    onChange,
    maxRules: MAX_EXCEPTION_RULES,
    idPrefix: 'exception',
    createRule: (id) => ({
          id,
          target: { kind: 'rule_id', value: '' },
          path: { type: 'any' },
          methods: [],
          cidrs: [],
          expires_at: null,
          enabled: true,
    }),
  });

  return (
    <RuleCollectionSection
      ariaLabel="例外规则"
      title="例外规则"
      addLabel="添加例外规则"
      toggleLabel="启用例外规则"
      policy={policy}
      validation={validation}
      maxRules={MAX_EXCEPTION_RULES}
      emptyText="当前没有例外规则。点击“添加例外规则”创建。"
      idPrefix="exception"
      itemTitle={(index) => `例外规则 ${index + 1}`}
      removeLabel={(index) => `删除例外规则 ${index + 1}`}
      onToggle={collection.setEnabled}
      onAdd={collection.addRule}
      onRemove={collection.removeRule}
      onExpiryChange={collection.setExpiry}
      beforeValidation={(
        <>
          {catalogLoading && !catalog && (
            <InlineNote tone="info">
              正在加载规则目录；加载前可继续手动填写规则标识。
            </InlineNote>
          )}
          {Boolean(catalogError) && !catalog && (
            <InlineNote tone="warn">
              <span>规则列表暂未同步，可手动填写或保留现有规则标识。</span>
            </InlineNote>
          )}
        </>
      )}
      renderFields={(rule, index, errors, setExpiry) => (
        <>
                <div className="form-grid three">
                  <Field label={`例外规则 ${index + 1} 目标类型`} htmlFor={`exception-kind-${index}`}>
                    <select
                      id={`exception-kind-${index}`}
                      className="select"
                      value={rule.target.kind}
                      onChange={(event) => onChange((next) => {
                        updateRuleAt(next.rules, index, (target) => {
                          target.target = {
                            kind: event.target.value as ExceptionTarget['kind'],
                            value: '',
                          };
                        });
                      })}
                    >
                      <option value="rule_id">指定规则</option>
                      <option value="family">规则类型</option>
                    </select>
                  </Field>
                  <ExceptionTargetPicker
                    index={index}
                    target={rule.target}
                    catalog={catalog}
                    error={errors.target}
                    onChange={(nextTarget) => onChange((next) => {
                      updateRuleAt(next.rules, index, (target) => {
                        target.target = nextTarget;
                      });
                    })}
                  />
                  <RulePathFields
                    index={index}
                    idPrefix="exception"
                    labelPrefix="例外规则"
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
                    label={`例外规则 ${index + 1} 请求方法`}
                    ariaPrefix={`例外规则 ${index + 1} 方法`}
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
                    id={`exception-expires-${index}`}
                    label={`例外规则 ${index + 1} 到期时间`}
                    value={rule.expires_at}
                    error={errors.expires_at}
                    onChange={setExpiry}
                  />
                </div>
                <div className="form-grid">
                  <TextListInput
                    id={`exception-cidrs-${index}`}
                    label={`例外规则 ${index + 1} CIDR 列表`}
                    value={rule.cidrs}
                    hint="逗号或换行分隔；留空表示不限制来源"
                    error={errors.cidrs}
                    placeholder={'10.0.0.0/8\n2001:db8::/32'}
                    onChange={(cidrs) => onChange((next) => {
                      updateRuleAt(next.rules, index, (target) => {
                        target.cidrs = cidrs;
                      });
                    })}
                  />
                  <div className="form-switch-cell">
                    <InlineSwitch
                      ariaLabel={`例外规则 ${index + 1} 启用`}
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
