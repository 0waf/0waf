import type { PolicyDocument, RuleCatalog } from '../../api/types';
import { MODE_OPTIONS, FAIL_MODE_OPTIONS } from '../../lib/policyDisplay';
import {
  BLOCK_LEVEL_OPTIONS,
  blockLevelDescription,
  blockLevelLabel,
} from '../../lib/policyDisplay';
import { Field, Toggle } from '../ui';
import { CommonFamilySwitches } from './CommonFamilySwitches';
import { VulnRulesEditor } from './VulnRulesEditor';

export function PolicyBasicsEditor({
  document,
  onChange,
  catalog,
  catalogLoading,
  catalogError,
  onRetryCatalog,
}: {
  document: PolicyDocument;
  onChange: (mutate: (next: PolicyDocument) => void) => void;
  catalog?: RuleCatalog;
  catalogLoading: boolean;
  catalogError: unknown;
  onRetryCatalog: () => void;
}) {
  const updateCommonOverrides = (
    mutate: (next: Record<string, boolean>) => void,
  ) => {
    onChange((next) => mutate(next.waf.common.family_overrides));
  };

  return (
    <>
      <div className="form-section-title">基础防护</div>

      <section className="stack gap-10" role="region" aria-label="模式设置">
        <div className="form-section-title">模式</div>
        <div className="form-grid">
          <Field label="模式" htmlFor="policy-mode">
            <select
              id="policy-mode"
              className="select"
              value={document.mode}
              onChange={(event) => onChange((next) => {
                next.mode = event.target.value as PolicyDocument['mode'];
              })}
            >
              {MODE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </Field>
          <Field label="故障模式" htmlFor="policy-fail-mode">
            <select
              id="policy-fail-mode"
              className="select"
              value={document.fail_mode}
              onChange={(event) => onChange((next) => {
                next.fail_mode = event.target.value as PolicyDocument['fail_mode'];
              })}
            >
              {FAIL_MODE_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </Field>
        </div>
      </section>

      <section className="stack gap-10" role="region" aria-label="通用漏洞防护设置">
        <div className="form-section-title">通用漏洞防护</div>
        <div className="form-grid">
          <div className="form-switch-cell">
            <Toggle
              label="启用通用漏洞防护"
              description={`档位：${blockLevelLabel(document.waf.common.block_level)}`}
              checked={document.waf.common.enabled}
              onChange={(checked) => onChange((next) => {
                next.waf.common.enabled = checked;
              })}
            />
          </div>
          <Field
            label="通用漏洞防护档位"
            htmlFor="policy-block-level"
            hint={blockLevelDescription(document.waf.common.block_level)}
          >
            <select
              id="policy-block-level"
              className="select"
              value={document.waf.common.block_level}
              onChange={(event) => onChange((next) => {
                next.waf.common.block_level = event.target.value as PolicyDocument['waf']['common']['block_level'];
              })}
            >
              {BLOCK_LEVEL_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}（{option.description}）
                </option>
              ))}
            </select>
          </Field>
        </div>
        <CommonFamilySwitches
          overrides={document.waf.common.family_overrides}
          disabled={!document.waf.common.enabled}
          catalog={catalog}
          loading={catalogLoading}
          error={catalogError}
          onRetry={onRetryCatalog}
          onChange={updateCommonOverrides}
        />
      </section>

      <section className="stack gap-10" role="region" aria-label="漏洞规则设置">
        <div className="section-heading">
          <div>
            <div className="form-section-title">漏洞规则</div>
            <span className="micro muted">
              按漏洞子类管理漏洞防护规则；左侧选择子类，右侧配置子类开关并展开单条规则。
            </span>
          </div>
        </div>
        <div className="form-switch-cell">
          <Toggle
            label="启用漏洞防护规则"
            description={`已停用 ${Object.values(document.waf.vuln.family_overrides).filter((enabled) => !enabled).length} 个子类 · 已调整 ${Object.keys(document.waf.vuln.rule_overrides).length} 条规则`}
            checked={document.waf.vuln.enabled}
            onChange={(checked) => onChange((next) => {
              next.waf.vuln.enabled = checked;
            })}
          />
        </div>
        <VulnRulesEditor
          policy={document.waf.vuln}
          catalog={catalog}
          loading={catalogLoading}
          error={catalogError}
          onRetry={onRetryCatalog}
          onChange={(mutate) => onChange((next) => mutate(next.waf.vuln))}
        />
      </section>
    </>
  );
}
