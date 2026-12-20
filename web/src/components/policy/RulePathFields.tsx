import type { AllowlistPathType } from '../../api/types';
import { pathTypeLabel } from '../../lib/policyDisplay';
import { Field, fieldClass } from '../ui';
import type { EditablePolicyPath } from './ruleEditing';

export function RulePathFields({
  index,
  idPrefix,
  labelPrefix,
  path,
  error,
  exactPlaceholder,
  prefixPlaceholder = '/api',
  onTypeChange,
  onValueChange,
}: {
  index: number;
  idPrefix: string;
  labelPrefix: string;
  path: EditablePolicyPath;
  error?: string;
  exactPlaceholder: string;
  prefixPlaceholder?: string;
  onTypeChange: (type: AllowlistPathType) => void;
  onValueChange: (value: string) => void;
}) {
  return (
    <>
      <Field label={`${labelPrefix} ${index + 1} 路径类型`} htmlFor={`${idPrefix}-path-type-${index}`}>
        <select
          id={`${idPrefix}-path-type-${index}`}
          className="select"
          value={path.type}
          onChange={(event) => onTypeChange(event.target.value as AllowlistPathType)}
        >
          <option value="any">{pathTypeLabel('any')}</option>
          <option value="exact">{pathTypeLabel('exact')}</option>
          <option value="prefix">{pathTypeLabel('prefix')}</option>
        </select>
      </Field>
      {path.type !== 'any' && (
        <Field
          label={`${labelPrefix} ${index + 1} 路径`}
          htmlFor={`${idPrefix}-path-${index}`}
          required
          error={error}
        >
          <input
            id={`${idPrefix}-path-${index}`}
            className={fieldClass('input mono', error)}
            value={path.value ?? ''}
            autoComplete="off"
            placeholder={path.type === 'exact' ? exactPlaceholder : prefixPlaceholder}
            onChange={(event) => onValueChange(event.target.value)}
          />
        </Field>
      )}
    </>
  );
}
