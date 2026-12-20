import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { GeoPolicy } from '../../api/types';
import {
  countryDisplayName,
  countryOptionLabel,
  geoModeLabel,
  geoUnknownLabel,
  ISO_COUNTRY_CODES,
} from '../../lib/policyDisplay';
import { Field, Toggle } from '../ui';

export function GeoEditor({
  policy,
  onChange,
}: {
  policy: GeoPolicy;
  onChange: (mutate: (next: GeoPolicy) => void) => void;
}) {
  const [search, setSearch] = useState('');

  const allCodes = useMemo(() => {
    const codes = new Set<string>(ISO_COUNTRY_CODES);
    for (const code of policy.countries) codes.add(code);
    return Array.from(codes);
  }, [policy.countries]);

  const query = search.trim().toLowerCase();
  const options = allCodes
    .map((code) => {
      const name = countryDisplayName(code);
      return {
        code,
        label: countryOptionLabel(code),
        searchText: `${code} ${name}`.toLowerCase(),
      };
    })
    .filter((option) => query === '' || option.searchText.includes(query));

  const visibleCodes = new Set(options.map((option) => option.code));
  const selectedVisible = policy.countries.filter((code) => visibleCodes.has(code));

  const updateSelection = (selectedCodes: string[]) => {
    onChange((next) => {
      const kept = next.countries.filter((code) => !visibleCodes.has(code));
      const merged = [...kept];
      for (const code of selectedCodes) {
        if (!merged.includes(code)) merged.push(code);
      }
      next.countries = merged;
    });
  };

  const removeCountry = (code: string) => {
    onChange((next) => {
      next.countries = next.countries.filter((item) => item !== code);
    });
  };

  return (
    <section className="stack gap-10" role="region" aria-label="地域策略">
      <div className="form-section-title">地域策略（GeoIP）</div>
      <div className="form-grid three">
        <div className="form-switch-cell">
          <Toggle
            label="启用地域策略"
            description={`已选 ${policy.countries.length} 个国家或地区`}
            checked={policy.enabled}
            onChange={(checked) => onChange((next) => {
              next.enabled = checked;
            })}
          />
        </div>
        <Field label="地域模式" htmlFor="policy-geo-mode">
          <select
            id="policy-geo-mode"
            className="select"
            value={policy.mode}
            onChange={(event) => onChange((next) => {
              next.mode = event.target.value as GeoPolicy['mode'];
            })}
          >
            <option value="block">{geoModeLabel('block')}</option>
            <option value="observe">{geoModeLabel('observe')}</option>
          </select>
        </Field>
        <Field label="未知国家处理" htmlFor="policy-geo-unknown">
          <select
            id="policy-geo-unknown"
            className="select"
            value={policy.unknown}
            onChange={(event) => onChange((next) => {
              next.unknown = event.target.value as GeoPolicy['unknown'];
            })}
          >
            <option value="allow">{geoUnknownLabel('allow')}</option>
            <option value="block">{geoUnknownLabel('block')}</option>
          </select>
        </Field>
      </div>

      <Field label="已选国家或地区">
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {policy.countries.length === 0 ? (
            <span className="micro muted">尚未选择国家或地区。</span>
          ) : (
            policy.countries.map((code) => (
              <span
                key={code}
                className="tag tag-info"
                style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
              >
                {countryOptionLabel(code)}
                <button
                  type="button"
                  aria-label={`移除 ${countryOptionLabel(code)}`}
                  onClick={() => removeCountry(code)}
                  style={{
                    border: 0,
                    padding: 0,
                    background: 'transparent',
                    color: 'inherit',
                    cursor: 'pointer',
                    lineHeight: 1,
                  }}
                >
                  ×
                </button>
              </span>
            ))
          )}
        </div>
      </Field>

      <Field
        label="搜索国家或地区"
        htmlFor="geo-country-search"
        hint="支持中文名称或两位地区代码；共包含全部 ISO-3166 国家和地区"
      >
        <div className="search-field">
          <Search size={14} aria-hidden="true" />
          <input
            id="geo-country-search"
            value={search}
            placeholder="例如：中国、US"
            autoComplete="off"
            onChange={(event) => setSearch(event.target.value)}
          />
        </div>
      </Field>

      <Field
        label="国家和地区选项"
        htmlFor="geo-country-select"
        hint={`显示 ${options.length} / ${allCodes.length} 个国家和地区；按住 Ctrl 或 Command 可多选`}
      >
        <select
          id="geo-country-select"
          className="select geo-countries"
          multiple
          size={8}
          value={selectedVisible}
          onChange={(event) => updateSelection(
            Array.from(event.target.selectedOptions, (option) => option.value),
          )}
        >
          {options.map((option) => (
            <option key={option.code} value={option.code}>{option.label}</option>
          ))}
        </select>
      </Field>
      {options.length === 0 && (
        <span className="micro muted">没有匹配的国家或地区。</span>
      )}
    </section>
  );
}
