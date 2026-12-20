import { Play, Save } from 'lucide-react';
import type {
  CustomRuleTestResult,
  GlobalCustomRule,
  RuleConfidence,
  RuleFamily,
  RuleMatcher,
  RuleMode,
} from '../../api/types';
import {
  RULE_FAMILY_OPTIONS,
  vulnFieldLabel,
} from '../../lib/ruleLabels';
import { Field, InlineNote, Toggle } from '../ui';
import { CheckboxGroup, RuleCard } from './primitives';

const FIELDS = [
  'method',
  'target',
  'path',
  'query',
  'query_pair',
  'header_name',
  'header_value',
  'cookie_name',
  'cookie_value',
  'user_agent',
  'referer',
  'content_type',
  'body',
  'form_pair',
];

const MATCHERS: Array<{ value: RuleMatcher; label: string }> = [
  { value: 'regex', label: '正则表达式' },
  { value: 'literal', label: '字面量' },
  { value: 'literal_insensitive', label: '字面量（忽略大小写）' },
];

export interface CustomRuleDraft {
  isNew: boolean;
  rule: GlobalCustomRule;
  patternsText: string;
  keysText: string;
  requiresText: string;
}

export function newCustomRuleDraft(): CustomRuleDraft {
  return {
    isNew: true,
    rule: {
      id: '',
      name: '',
      family: 'sqli',
      confidence: 'medium',
      matcher: 'regex',
      patterns: [''],
      requires: null,
      keys: [],
      fields: ['path', 'query', 'body'],
      status: 403,
      default_enabled: true,
      default_mode: 'observe',
    },
    patternsText: '',
    keysText: '',
    requiresText: '',
  };
}

export function customRuleDraftFromRule(rule: GlobalCustomRule): CustomRuleDraft {
  return {
    isNew: false,
    rule: {
      ...rule,
      fields: [...rule.fields],
      patterns: [...rule.patterns],
      keys: [...rule.keys],
    },
    patternsText: rule.patterns.join('\n'),
    keysText: rule.keys.join('\n'),
    requiresText: rule.requires ?? '',
  };
}

export function customRuleFromDraft(draft: CustomRuleDraft): GlobalCustomRule {
  const patterns = draft.patternsText
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '');
  const keys = draft.keysText
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '');
  const requires = draft.requiresText.trim() === '' ? null : draft.requiresText;
  return {
    ...draft.rule,
    patterns: patterns.length > 0 ? patterns : [''],
    requires,
    keys,
  };
}

export function CustomRuleEditor({
  draft,
  familyNames,
  saving,
  testing,
  testRequest,
  testResult,
  onChange,
  onTestRequestChange,
  onTest,
  onCancel,
  onSave,
}: {
  draft: CustomRuleDraft;
  familyNames: Map<string, string>;
  saving: boolean;
  testing: boolean;
  testRequest: string;
  testResult: CustomRuleTestResult | null;
  onChange: (draft: CustomRuleDraft) => void;
  onTestRequestChange: (value: string) => void;
  onTest: (rule: GlobalCustomRule) => void;
  onCancel: () => void;
  onSave: (rule: GlobalCustomRule) => void;
}) {
  const { rule, isNew } = draft;
  const updateRule = (patch: Partial<GlobalCustomRule>) => {
    onChange({ ...draft, rule: { ...rule, ...patch } });
  };

  return (
    <RuleCard
      title={isNew ? '新建自定义规则' : `编辑规则：${rule.id}`}
      action={(
        <div className="actions">
          <button
            type="button"
            className="button small"
            onClick={() => onTest(customRuleFromDraft(draft))}
            disabled={saving || testing || testRequest.trim() === ''}
          >
            <Play size={13} /> {testing ? '测试中…' : '测试规则'}
          </button>
          <button
            type="button"
            className="button small"
            onClick={onCancel}
            disabled={saving || testing}
          >
            取消
          </button>
          <button
            type="button"
            className="button small"
            onClick={() => onSave(customRuleFromDraft(draft))}
            disabled={saving || testing}
          >
            <Save size={13} /> {saving ? '保存中…' : '保存规则'}
          </button>
        </div>
      )}
    >
      <div className="form-grid">
        <Field label="规则 ID" htmlFor="custom-rule-id" hint={isNew ? '留空则自动生成' : undefined}>
          <input
            id="custom-rule-id"
            className="input mono"
            value={rule.id}
            disabled={!isNew}
            onChange={(event) => updateRule({ id: event.target.value })}
          />
        </Field>
        <Field label="显示名称" htmlFor="custom-rule-name">
          <input
            id="custom-rule-name"
            className="input"
            value={rule.name ?? ''}
            onChange={(event) => updateRule({ name: event.target.value })}
          />
        </Field>
        <Field label="漏洞子类" htmlFor="custom-rule-family">
          <select
            id="custom-rule-family"
            className="select"
            value={rule.family}
            onChange={(event) => updateRule({
              family: event.target.value as RuleFamily,
            })}
          >
            {RULE_FAMILY_OPTIONS.map((family) => (
              <option key={family.value} value={family.value}>
                {familyNames.get(family.value) || family.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="置信度" htmlFor="custom-rule-confidence">
          <select
            id="custom-rule-confidence"
            className="select"
            value={rule.confidence}
            onChange={(event) => updateRule({
              confidence: event.target.value as RuleConfidence,
            })}
          >
            <option value="high">高</option>
            <option value="medium">中</option>
            <option value="low">低</option>
          </select>
        </Field>
        <Field label="匹配方式" htmlFor="custom-rule-matcher">
          <select
            id="custom-rule-matcher"
            className="select"
            value={rule.matcher}
            onChange={(event) => updateRule({
              matcher: event.target.value as RuleMatcher,
            })}
          >
            {MATCHERS.map((matcher) => (
              <option key={matcher.value} value={matcher.value}>
                {matcher.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="状态码" htmlFor="custom-rule-status">
          <input
            id="custom-rule-status"
            className="input"
            type="number"
            min={100}
            max={599}
            value={rule.status}
            onChange={(event) => updateRule({
              status: Number(event.target.value),
            })}
          />
        </Field>
        <Field label="默认模式" htmlFor="custom-rule-default-mode">
          <select
            id="custom-rule-default-mode"
            className="select"
            value={rule.default_mode}
            onChange={(event) => updateRule({
              default_mode: event.target.value as RuleMode,
            })}
          >
            <option value="observe">仅观察</option>
            <option value="block">阻断</option>
          </select>
        </Field>
        <div className="form-switch-cell">
          <Toggle
            label="默认开启"
            description="站点引用且未覆盖时生效"
            checked={rule.default_enabled}
            onChange={(checked) => updateRule({ default_enabled: checked })}
          />
        </div>
      </div>
      <Field label="匹配模式（每行一个，AND 语义）" htmlFor="custom-rule-patterns" required>
        <textarea
          id="custom-rule-patterns"
          className="textarea mono"
          rows={4}
          spellCheck={false}
          value={draft.patternsText}
          onChange={(event) => onChange({
            ...draft,
            patternsText: event.target.value,
          })}
        />
      </Field>
      <div className="form-grid">
        <Field label="前置条件 requires（可选，正则）" htmlFor="custom-rule-requires">
          <input
            id="custom-rule-requires"
            className="input mono"
            value={draft.requiresText}
            onChange={(event) => onChange({
              ...draft,
              requiresText: event.target.value,
            })}
          />
        </Field>
        <Field label="参数名锚定 keys（每行一个，正则）" htmlFor="custom-rule-keys">
          <textarea
            id="custom-rule-keys"
            className="textarea mono"
            rows={2}
            spellCheck={false}
            value={draft.keysText}
            onChange={(event) => onChange({
              ...draft,
              keysText: event.target.value,
            })}
          />
        </Field>
      </div>
      <Field label="检测字段" required>
        <CheckboxGroup
          options={FIELDS.map((field) => ({
            key: field,
            label: vulnFieldLabel(field),
            ariaLabel: `检测字段 ${vulnFieldLabel(field)}`,
            checked: rule.fields.includes(field),
            onChange: (checked) => updateRule({
              fields: checked
                ? [...rule.fields, field]
                : rule.fields.filter((item) => item !== field),
            }),
          }))}
        />
      </Field>
      <Field
        label="测试请求包（原始 HTTP/1.x）"
        htmlFor="custom-rule-test-request"
        hint="调用真实 waf-eval 在线验证当前规则是否命中；测试请求不会保存。"
      >
        <textarea
          id="custom-rule-test-request"
          className="textarea mono"
          rows={4}
          spellCheck={false}
          placeholder={'GET /?q=test HTTP/1.1\nHost: example.com\n\n'}
          value={testRequest}
          onChange={(event) => onTestRequestChange(event.target.value)}
        />
      </Field>
      {testResult && (
        <InlineNote tone={testResult.matched ? 'ok' : 'warn'}>
          <div className="stack gap-4">
            <strong>{testResult.matched ? '规则命中测试请求' : '规则未命中测试请求'}</strong>
            <div className="micro">
              rule_id={testResult.rule_id || '—'} · action={testResult.decision.action || '—'} ·
              status={testResult.decision.status} · field={testResult.decision.field || '—'} ·
              offset={testResult.decision.offset}
            </div>
            {testResult.decision.decode_path.length > 0 && (
              <div className="micro">
                decode_path: {testResult.decision.decode_path.join(' → ')}
              </div>
            )}
          </div>
        </InlineNote>
      )}
    </RuleCard>
  );
}
