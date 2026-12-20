import type { ReactNode } from 'react';
import { Filter } from 'lucide-react';
import {
  TIME_RANGE_PRESET_OPTIONS,
  fromDateTimeLocalInput,
  toDateTimeLocalInput,
  type TimeRangePreset,
} from '../lib/timeRange';

export function FilterField({
  label,
  htmlFor,
  className = '',
  children,
}: {
  label: string;
  htmlFor: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={`filter-field ${className}`.trim()}>
      <label className="filter-label" htmlFor={htmlFor}>{label}</label>
      {children}
    </div>
  );
}

export function FilterSelect({
  id,
  label,
  value,
  emptyLabel,
  options,
  missingLabel,
  onChange,
  className,
  disabled,
}: {
  id: string;
  label: string;
  value: string;
  emptyLabel: string;
  options: readonly { value: string; label: string }[];
  missingLabel?: string;
  onChange: (value: string) => void;
  className?: string;
  disabled?: boolean;
}) {
  return (
    <FilterField label={label} htmlFor={id} className={className}>
      <select
        id={id}
        className="select filter-control"
        value={value}
        disabled={disabled}
        onChange={(event) => onChange(event.target.value)}
      >
        <option value="">{emptyLabel}</option>
        {options.map((option) => (
          <option key={option.value} value={option.value}>{option.label}</option>
        ))}
        {missingLabel && <option value={value}>{missingLabel}</option>}
      </select>
    </FilterField>
  );
}

export function PageSizeField({
  id,
  value,
  options,
  defaultLimit,
  onChange,
}: {
  id: string;
  value: string;
  options: readonly number[];
  defaultLimit: number;
  onChange: (value: string) => void;
}) {
  const optionValues = options.map(String);
  const selectValue = value || String(defaultLimit);
  const customValue = value !== '' && !optionValues.includes(value);
  return (
    <FilterField label="每页" htmlFor={id} className="filter-field-compact">
      <select
        id={id}
        className="select filter-control"
        value={selectValue}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((limit) => (
          <option key={limit} value={String(limit)}>{limit} 条</option>
        ))}
        {customValue && (
          <option value={value}>当前值（{value}）</option>
        )}
      </select>
    </FilterField>
  );
}

export function FilterFormActions({ onClear }: { onClear: () => void }) {
  return (
    <div className="filter-actions">
      <button type="submit" className="button primary">
        <Filter size={15} /> 应用筛选
      </button>
      <button type="button" className="button" onClick={onClear}>
        清空筛选
      </button>
    </div>
  );
}

export function TimeRangeFields({
  idPrefix,
  preset,
  from,
  to,
  onPresetChange,
  onFromChange,
  onToChange,
}: {
  idPrefix: string;
  preset: TimeRangePreset;
  from: string;
  to: string;
  onPresetChange: (preset: TimeRangePreset) => void;
  onFromChange: (value: string) => void;
  onToChange: (value: string) => void;
}) {
  return (
    <>
      <FilterField
        label="时间"
        htmlFor={`${idPrefix}-time`}
        className="filter-field-time"
      >
        <select
          id={`${idPrefix}-time`}
          className="select filter-control"
          value={preset}
          onChange={(event) => onPresetChange(event.target.value as TimeRangePreset)}
        >
          {TIME_RANGE_PRESET_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </FilterField>

      {preset === 'custom' && (
        <>
          <FilterField
            label="开始时间"
            htmlFor={`${idPrefix}-from`}
            className="filter-field-date"
          >
            <input
              id={`${idPrefix}-from`}
              className="input filter-control"
              type="datetime-local"
              step="1"
              value={toDateTimeLocalInput(from)}
              onChange={(event) => {
                const next = fromDateTimeLocalInput(event.target.value);
                if (next !== null) onFromChange(next);
              }}
            />
          </FilterField>
          <FilterField
            label="结束时间"
            htmlFor={`${idPrefix}-to`}
            className="filter-field-date"
          >
            <input
              id={`${idPrefix}-to`}
              className="input filter-control"
              type="datetime-local"
              step="1"
              value={toDateTimeLocalInput(to)}
              onChange={(event) => {
                const next = fromDateTimeLocalInput(event.target.value);
                if (next !== null) onToChange(next);
              }}
            />
          </FilterField>
        </>
      )}
    </>
  );
}
