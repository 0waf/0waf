import { useState, type ReactNode } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { Field, Tag, Toggle, fieldClass } from '../ui';
import {
  fromDateTimeLocalValue,
  HTTP_METHODS,
  splitListInput,
  toDateTimeLocalValue,
  type RuleSectionValidation,
} from '../../lib/policy';
import { ruleExpired } from '../../lib/policyDisplay';

export interface CheckboxOption {
  key: string;
  label: string;
  ariaLabel: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

export function CheckboxGroup({ options }: { options: CheckboxOption[] }) {
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 12px' }}>
      {options.map((option) => (
        <label
          key={option.key}
          className="micro"
          style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}
        >
          <input
            type="checkbox"
            aria-label={option.ariaLabel}
            checked={option.checked}
            onChange={(event) => option.onChange(event.target.checked)}
          />
          {option.label}
        </label>
      ))}
    </div>
  );
}

export function InlineSwitch({
  checked,
  onChange,
  ariaLabel,
  label = '启用',
  disabled = false,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel: string;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <Toggle
      checked={checked}
      onChange={onChange}
      label={label}
      ariaLabel={ariaLabel}
      disabled={disabled}
    />
  );
}

export function RuleCard({
  title,
  children,
  action,
  invalid = false,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
  invalid?: boolean;
}) {
  return (
    <div
      style={{
        display: 'grid',
        gap: 10,
        padding: 12,
        border: `1px solid ${invalid ? 'var(--danger)' : 'var(--line)'}`,
        borderRadius: 6,
        background: 'var(--surface-3)',
      }}
    >
      <div className="section-heading">
        <strong>{title}</strong>
        {action && <div className="actions">{action}</div>}
      </div>
      {children}
    </div>
  );
}

export function RuleCardShell({
  title,
  expired,
  invalid,
  removeLabel,
  onRemove,
  idError,
  children,
}: {
  title: string;
  expired: boolean;
  invalid: boolean;
  removeLabel: string;
  onRemove: () => void;
  idError?: string;
  children: ReactNode;
}) {
  return (
    <RuleCard
      title={title}
      invalid={invalid}
      action={(
        <>
          {expired && <Tag tone="danger">已过期</Tag>}
          <button
            type="button"
            className="button small"
            onClick={onRemove}
            aria-label={removeLabel}
          >
            <Trash2 size={13} /> 删除
          </button>
        </>
      )}
    >
      {idError && <span className="error-text" role="alert">{idError}</span>}
      {children}
    </RuleCard>
  );
}

export function RuleSection({
  ariaLabel,
  title,
  addLabel,
  addDisabled = false,
  onAdd,
  children,
}: {
  ariaLabel: string;
  title: string;
  addLabel: string;
  addDisabled?: boolean;
  onAdd: () => void;
  children: ReactNode;
}) {
  return (
    <section className="stack gap-10" role="region" aria-label={ariaLabel}>
      <div className="section-heading">
        <div className="form-section-title">{title}</div>
        <button
          type="button"
          className="button small"
          onClick={onAdd}
          disabled={addDisabled}
        >
          <Plus size={13} /> {addLabel}
        </button>
      </div>
      {children}
    </section>
  );
}

export function RuleCollectionSection<T extends {
  id: string;
  expires_at: string | null;
  expired?: boolean;
}>({
  ariaLabel,
  title,
  addLabel,
  toggleLabel,
  policy,
  validation,
  maxRules,
  emptyText,
  idPrefix,
  itemTitle,
  removeLabel,
  onToggle,
  onAdd,
  onRemove,
  onExpiryChange,
  beforeValidation,
  renderFields,
}: {
  ariaLabel: string;
  title: string;
  addLabel: string;
  toggleLabel: string;
  policy: { enabled: boolean; rules: T[] };
  validation: RuleSectionValidation;
  maxRules: number;
  emptyText: string;
  idPrefix: string;
  itemTitle: (index: number) => string;
  removeLabel: (index: number) => string;
  onToggle: (checked: boolean) => void;
  onAdd: () => void;
  onRemove: (index: number) => void;
  onExpiryChange: (index: number, expiresAt: string | null) => void;
  beforeValidation?: ReactNode;
  renderFields: (
    rule: T,
    index: number,
    errors: Record<string, string>,
    setExpiry: (expiresAt: string | null) => void,
  ) => ReactNode;
}) {
  return (
    <RuleSection
      ariaLabel={ariaLabel}
      title={title}
      addLabel={addLabel}
      addDisabled={policy.rules.length >= maxRules}
      onAdd={onAdd}
    >
      <div className="form-grid three">
        <div className="form-switch-cell">
          <Toggle
            label={toggleLabel}
            description={`${policy.rules.length} 条规则`}
            checked={policy.enabled}
            onChange={onToggle}
          />
        </div>
      </div>
      {beforeValidation}
      <ValidationErrors errors={validation.generalErrors} />
      {policy.rules.length === 0 ? (
        <div className="empty-inline">{emptyText}</div>
      ) : (
        <div className="literal-rule-editor">
          {policy.rules.map((rule, index) => {
            const errors = validation.rowErrors[index] ?? {};
            return (
              <RuleCardShell
                key={rule.id || `${idPrefix}-${index}`}
                title={itemTitle(index)}
                invalid={Object.keys(errors).length > 0}
                expired={ruleExpired(rule.expires_at, rule.expired)}
                removeLabel={removeLabel(index)}
                onRemove={() => onRemove(index)}
                idError={errors.id}
              >
                {renderFields(
                  rule,
                  index,
                  errors,
                  (expiresAt) => onExpiryChange(index, expiresAt),
                )}
              </RuleCardShell>
            );
          })}
        </div>
      )}
    </RuleSection>
  );
}

export function ValidationErrors({ errors }: { errors: string[] }) {
  return (
    <>
      {errors.map((error) => (
        <span key={error} className="error-text" role="alert">{error}</span>
      ))}
    </>
  );
}

export function MethodsChecklist({
  label,
  ariaPrefix,
  value,
  onChange,
  hint,
  error,
}: {
  label: string;
  ariaPrefix: string;
  value: string[];
  onChange: (methods: string[]) => void;
  hint?: string;
  error?: string;
}) {
  const toggleMethod = (method: string, checked: boolean) => {
    const next = new Set(value);
    if (checked) next.add(method);
    else next.delete(method);
    const ordered = HTTP_METHODS.filter((item) => next.has(item));
    const extras = Array.from(next).filter(
      (item) => !(HTTP_METHODS as readonly string[]).includes(item),
    );
    onChange([...ordered, ...extras]);
  };
  const extras = value.filter(
    (item) => !(HTTP_METHODS as readonly string[]).includes(item),
  );
  return (
    <Field label={label} hint={hint} error={error}>
      <CheckboxGroup
        options={[
          ...HTTP_METHODS.map((method) => ({
            key: method,
            label: method,
            ariaLabel: `${ariaPrefix} ${method}`,
            checked: value.includes(method),
            onChange: (checked: boolean) => toggleMethod(method, checked),
          })),
          ...extras.map((method) => ({
            key: method,
            label: method,
            ariaLabel: `${ariaPrefix} ${method}`,
            checked: true,
            onChange: () => toggleMethod(method, false),
          })),
        ]}
      />
    </Field>
  );
}

export function TextListInput({
  id,
  label,
  value,
  onChange,
  hint,
  error,
  placeholder,
}: {
  id: string;
  label: string;
  value: string[];
  onChange: (items: string[]) => void;
  hint?: string;
  error?: string;
  placeholder?: string;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const text = draft ?? value.join('\n');

  return (
    <Field label={label} htmlFor={id} hint={hint} error={error}>
      <textarea
        id={id}
        className={fieldClass('textarea', error)}
        rows={2}
        spellCheck={false}
        placeholder={placeholder}
        value={text}
        onChange={(event) => {
          const nextText = event.target.value;
          setDraft(nextText);
          onChange(splitListInput(nextText));
        }}
        onBlur={() => setDraft(null)}
      />
    </Field>
  );
}

export function DateTimeField({
  id,
  label,
  value,
  onChange,
  error,
}: {
  id: string;
  label: string;
  value: string | null;
  onChange: (next: string | null) => void;
  error?: string;
}) {
  return (
    <Field label={label} htmlFor={id} hint="留空表示不过期" error={error}>
      <input
        id={id}
        className={fieldClass('input', error)}
        type="datetime-local"
        value={toDateTimeLocalValue(value)}
        onChange={(event) => onChange(fromDateTimeLocalValue(event.target.value))}
      />
    </Field>
  );
}
