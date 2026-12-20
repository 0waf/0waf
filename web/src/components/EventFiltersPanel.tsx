import type { FormEvent } from 'react';
import {
  EVENT_ACTION_OPTIONS,
  EVENT_LIMIT_DEFAULT,
  EVENT_LIMIT_OPTIONS,
  EVENT_STAGE_OPTIONS,
  EVENT_TYPE_OPTIONS,
  eventActionLabel,
  eventTypeLabel,
  type EventFilterValues,
} from '../lib/events';
import type { TimeRangePreset } from '../lib/timeRange';
import { InlineNote } from './ui';
import {
  FilterField,
  FilterSelect,
  FilterFormActions,
  PageSizeField,
  TimeRangeFields,
} from './FilterControls';

export interface EventFilterMissingOptions {
  site: boolean;
  action: boolean;
  eventType: boolean;
  stage: boolean;
  family: boolean;
}

export function EventFiltersPanel({
  draft,
  timePreset,
  sites,
  sitesLoading,
  sitesError,
  familyOptions,
  missing,
  appliedFilterCount,
  advancedAppliedCount,
  onUpdate,
  onTimePresetChange,
  onApply,
  onClear,
  onReloadSites,
}: {
  draft: EventFilterValues;
  timePreset: TimeRangePreset;
  sites: Array<{ id: string; name: string }>;
  sitesLoading: boolean;
  sitesError: unknown;
  familyOptions: Array<{ value: string; label: string }>;
  missing: EventFilterMissingOptions;
  appliedFilterCount: number;
  advancedAppliedCount: number;
  onUpdate: (key: keyof EventFilterValues, value: string) => void;
  onTimePresetChange: (preset: TimeRangePreset) => void;
  onApply: (event: FormEvent<HTMLFormElement>) => void;
  onClear: () => void;
  onReloadSites: () => void;
}) {
  return (
    <form
      className="panel filter-panel"
      onSubmit={onApply}
      noValidate
      aria-label="攻击日志筛选"
    >
      <div className="filter-row">
        <FilterSelect
          id="event-site"
          label="站点"
          className="filter-field-site"
          value={draft.site_id}
          emptyLabel="全部站点"
          options={sites.map((site) => ({ value: site.id, label: site.name }))}
          missingLabel={missing.site ? '未知站点（当前筛选）' : undefined}
          disabled={sitesLoading && sites.length === 0}
          onChange={(value) => onUpdate('site_id', value)}
        />

        <TimeRangeFields
          idPrefix="event"
          preset={timePreset}
          from={draft.from}
          to={draft.to}
          onPresetChange={onTimePresetChange}
          onFromChange={(value) => onUpdate('from', value)}
          onToChange={(value) => onUpdate('to', value)}
        />

        <FilterSelect
          id="event-action"
          label="动作"
          className="filter-field-action"
          value={draft.action}
          emptyLabel="全部"
          options={EVENT_ACTION_OPTIONS}
          missingLabel={missing.action ? `${eventActionLabel(draft.action)}（当前筛选）` : undefined}
          onChange={(value) => onUpdate('action', value)}
        />

        <FilterField label="客户端 IP" htmlFor="event-client-ip" className="filter-field-ip">
          <input
            id="event-client-ip"
            className="input filter-control"
            value={draft.client_ip}
            autoComplete="off"
            placeholder="例如 203.0.113.9"
            onChange={(event) => onUpdate('client_ip', event.target.value)}
          />
        </FilterField>

        <PageSizeField
          id="event-limit"
          value={draft.limit}
          options={EVENT_LIMIT_OPTIONS}
          defaultLimit={EVENT_LIMIT_DEFAULT}
          onChange={(value) => onUpdate('limit', value)}
        />

        <FilterFormActions onClear={onClear} />
      </div>

      {sitesError ? (
        <InlineNote tone="warn">
          <span>
            站点列表暂时无法加载，不影响按当前条件查询。
            {' '}
            <button
              type="button"
              className="button small"
              onClick={onReloadSites}
            >
              重试
            </button>
          </span>
        </InlineNote>
      ) : null}

      <div className="filter-foot">
        <details className="filter-more">
          <summary>
            更多筛选
            {advancedAppliedCount > 0 ? `（已应用 ${advancedAppliedCount} 项）` : ''}
          </summary>
          <div className="filter-row filter-more-row">
            <FilterSelect
              id="event-event-type"
              label="事件类型"
              value={draft.event_type}
              emptyLabel="全部类型"
              options={EVENT_TYPE_OPTIONS}
              missingLabel={missing.eventType ? `${eventTypeLabel(draft.event_type)}（当前筛选）` : undefined}
              onChange={(value) => onUpdate('event_type', value)}
            />
            <FilterSelect
              id="event-stage"
              label="阶段"
              value={draft.stage}
              emptyLabel="全部阶段"
              options={EVENT_STAGE_OPTIONS}
              missingLabel={missing.stage ? '其他阶段（当前筛选）' : undefined}
              onChange={(value) => onUpdate('stage', value)}
            />
            <FilterSelect
              id="event-family"
              label="家族"
              value={draft.family}
              emptyLabel="全部家族"
              options={familyOptions}
              missingLabel={missing.family ? '其他家族（当前筛选）' : undefined}
              onChange={(value) => onUpdate('family', value)}
            />
            <FilterField label="规则 ID" htmlFor="event-rule-id" className="filter-field-wide">
              <input
                id="event-rule-id"
                className="input filter-control mono"
                value={draft.rule_id}
                autoComplete="off"
                placeholder="例如 sqli.union"
                onChange={(event) => onUpdate('rule_id', event.target.value)}
              />
            </FilterField>
            <FilterField label="请求 ID" htmlFor="event-request-id">
              <input
                id="event-request-id"
                className="input filter-control mono"
                value={draft.request_id}
                autoComplete="off"
                placeholder="输入请求 ID"
                onChange={(event) => onUpdate('request_id', event.target.value)}
              />
            </FilterField>
            <FilterField label="事件 ID" htmlFor="event-event-id">
              <input
                id="event-event-id"
                className="input filter-control mono"
                value={draft.event_id}
                autoComplete="off"
                placeholder="输入事件 ID"
                onChange={(event) => onUpdate('event_id', event.target.value)}
              />
            </FilterField>
          </div>
        </details>
        <span className="toolbar-meta filter-count">
          已应用 {appliedFilterCount} 个筛选条件
        </span>
      </div>
    </form>
  );
}
