import { useEffect, useState } from 'react';
import type { ExceptionTarget, RuleCatalog } from '../../api/types';
import { Field, fieldClass } from '../ui';

export function ExceptionTargetPicker({
  index,
  target,
  onChange,
  catalog,
  error,
}: {
  index: number;
  target: ExceptionTarget;
  onChange: (target: ExceptionTarget) => void;
  catalog?: RuleCatalog;
  error?: string;
}) {
  const [search, setSearch] = useState('');

  useEffect(() => {
    setSearch('');
  }, [target.kind]);

  if (!catalog) {
    return (
      <Field
        label={target.kind === 'rule_id'
          ? `例外规则 ${index + 1} 目标规则`
          : `例外规则 ${index + 1} 规则类型`}
        htmlFor={`exception-target-${index}`}
        required
        error={error}
        hint={target.kind === 'rule_id'
          ? '规则目录不可用时可手动填写规则标识'
          : '规则目录不可用时可手动填写规则类型标识'}
      >
        <input
          id={`exception-target-${index}`}
          className={fieldClass('input mono', error)}
          value={target.value}
          autoComplete="off"
          onChange={(event) => onChange({ ...target, value: event.target.value })}
        />
      </Field>
    );
  }

  if (target.kind === 'rule_id') {
    const ruleOptions = [
      ...catalog.common.map((rule) => ({
        id: rule.id,
        label: `${rule.name}（${rule.family_name}）`,
        group: '通用漏洞防护',
        searchText: `${rule.name} ${rule.id} ${rule.family_name}`.toLowerCase(),
      })),
      ...catalog.vuln.map((rule) => ({
        id: rule.id,
        label: `${rule.name}（${rule.family_name}）`,
        group: '漏洞防护规则',
        searchText: `${rule.name} ${rule.id} ${rule.family_name}`.toLowerCase(),
      })),
    ];
    const query = search.trim().toLowerCase();
    const filtered = query === ''
      ? ruleOptions
      : ruleOptions.filter((option) => option.searchText.includes(query));
    const currentOption = ruleOptions.find((option) => option.id === target.value);
    const filteredIds = new Set(filtered.map((option) => option.id));
    const optionsWithCurrent = target.value !== '' && !filteredIds.has(target.value)
      ? [{
        id: target.value,
        label: currentOption?.label ?? `当前规则（${target.value}）`,
        group: currentOption?.group ?? '当前选择',
        searchText: '',
      }, ...filtered]
      : filtered;
    const commonOptions = optionsWithCurrent.filter((option) => option.group !== '漏洞防护规则');
    const vulnOptions = optionsWithCurrent.filter((option) => option.group === '漏洞防护规则');

    return (
      <div style={{ display: 'grid', gap: 8 }}>
        <Field label={`例外规则 ${index + 1} 搜索规则`} htmlFor={`exception-search-${index}`}>
          <input
            id={`exception-search-${index}`}
            className="input"
            value={search}
            placeholder="输入规则名称或标识搜索"
            autoComplete="off"
            onChange={(event) => setSearch(event.target.value)}
          />
        </Field>
        <Field
          label={`例外规则 ${index + 1} 目标规则`}
          htmlFor={`exception-target-${index}`}
          required
          error={error}
        >
          <select
            id={`exception-target-${index}`}
            className={fieldClass('select', error)}
            value={target.value}
            onChange={(event) => onChange({ ...target, value: event.target.value })}
          >
            <option value="">请选择规则</option>
            {commonOptions.length > 0 && (
              <optgroup label="通用漏洞防护">
                {commonOptions.map((option) => (
                  <option key={option.id} value={option.id}>{option.label}</option>
                ))}
              </optgroup>
            )}
            {vulnOptions.length > 0 && (
              <optgroup label="漏洞防护规则">
                {vulnOptions.map((option) => (
                  <option key={option.id} value={option.id}>{option.label}</option>
                ))}
              </optgroup>
            )}
            {optionsWithCurrent.length === 0 && (
              <option value="" disabled>没有匹配的规则</option>
            )}
          </select>
        </Field>
      </div>
    );
  }

  const familyMap = new Map<string, string>();
  for (const family of catalog.families) familyMap.set(family.id, family.name);
  for (const rule of [...catalog.common, ...catalog.vuln]) {
    if (!familyMap.has(rule.family)) {
      familyMap.set(rule.family, rule.family_name || rule.family);
    }
  }
  if (target.value && !familyMap.has(target.value)) {
    familyMap.set(target.value, `当前类型（${target.value}）`);
  }
  const familyOptions = Array.from(familyMap, ([id, name]) => ({ id, name }))
    .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));

  return (
    <Field
      label={`例外规则 ${index + 1} 规则类型`}
      htmlFor={`exception-family-${index}`}
      required
      error={error}
    >
      <select
        id={`exception-family-${index}`}
        className={fieldClass('select', error)}
        value={target.value}
        onChange={(event) => onChange({ ...target, value: event.target.value })}
      >
        <option value="">请选择规则类型</option>
        {familyOptions.map((family) => (
          <option key={family.id} value={family.id}>{family.name}</option>
        ))}
      </select>
    </Field>
  );
}
