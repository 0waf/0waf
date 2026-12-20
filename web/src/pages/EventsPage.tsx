import { RefreshCw } from 'lucide-react';
import { useApiClient } from '../api/context';
import type { EventExportFormat } from '../api/types';
import { useAsyncData } from '../hooks/useAsyncData';
import { useCursorHistory } from '../hooks/useCursorHistory';
import { useListExport } from '../hooks/useListExport';
import { useListFilterQuery } from '../hooks/useListFilterQuery';
import {
  EMPTY_EVENT_FILTERS,
  EVENT_ACTION_OPTIONS,
  EVENT_EXPORT_DEFAULT_LIMIT,
  EVENT_EXPORT_LIMIT_MAX,
  EVENT_EXPORT_LIMIT_MIN,
  EVENT_STAGE_OPTIONS,
  EVENT_TYPE_OPTIONS,
  buildEventExportQuery,
  buildEventExportSiteQuery,
  buildEventFamilyOptions,
  buildEventSearchParams,
  buildRuleCatalogIndex,
  countEventFilters,
  eventQueryFromSearchParams,
  readEventFilters,
  withoutSiteId,
  type EventFilterValues,
} from '../lib/events';
import { describeProblem } from '../lib/problemPresentation';
import {
  EmptyState,
  LoadingBlock,
  Panel,
} from '../components/ui';
import { EventProblemNote } from '../components/EventDetails';
import type { ExportFailureNoteCopy } from '../components/ExportFailureNote';
import { ListExportPanel } from '../components/ListExportPanel';
import { CursorPaginationBar } from '../components/CursorPaginationBar';
import { EventFiltersPanel } from '../components/EventFiltersPanel';
import { EventTable } from '../components/EventTable';

const EVENT_EXPORT_FAILURE_COPY: ExportFailureNoteCopy = {
  browser: {
    title: '无法触发浏览器下载',
    message: '当前浏览器不支持文件下载，请更换浏览器后重试。',
    icon: true,
  },
  problem: (error) => {
    const { tone, heading, hint } = describeProblem(error, {
      fallbackHeading: '导出失败',
      fallbackHint: '请稍后重试。',
      overrides: {
        0: { heading: '无法连接控制面', hint: '请检查控制面状态后重试。' },
        400: {
          heading: '导出条件无效',
          hint: '请检查筛选条件和导出条数后重试。',
          tone: 'warn',
        },
        401: { heading: '会话已失效', hint: '请重新登录后再导出。' },
        503: {
          heading: '事件导出暂时不可用',
          hint: '事件库暂时不可用，请稍后重试。',
          tone: 'warn',
        },
      },
    });
    return { kind: 'alert', tone, title: heading, message: hint, icon: true };
  },
};

export function EventsPage() {
  const client = useApiClient();
  const cursor = useCursorHistory();
  const filters = useListFilterQuery<EventFilterValues>({
    readFilters: readEventFilters,
    buildSearchParams: buildEventSearchParams,
    emptyFilters: EMPTY_EVENT_FILTERS,
  });
  const {
    searchParams,
    appliedKey,
    appliedFilters,
    currentFilterKey,
    draft,
    timePreset,
    updateDraft,
    changeTimePreset,
    applyFilters,
    clearFilters,
  } = filters;
  const {
    currentCursor,
    cursorHistory,
    goNext,
    goPrevious,
    returnToLatest,
  } = cursor;

  const query = eventQueryFromSearchParams(searchParams);
  const siteId = query.site_id ?? '';
  const appliedFilterCount = countEventFilters(appliedFilters);
  const advancedAppliedCount = [
    appliedFilters.rule_id,
    appliedFilters.event_type,
    appliedFilters.event_id,
    appliedFilters.stage,
    appliedFilters.family,
    appliedFilters.request_id,
  ].filter((value) => value.trim() !== '').length;

  const sitesQuery = useAsyncData('events-sites', () => client.listSites());
  const rulesQuery = useAsyncData('events-rules', () => client.getRuleCatalog());
  const eventsQuery = useAsyncData(`events:${appliedKey}`, () => {
    if (siteId) return client.listSiteEvents(siteId, withoutSiteId(query));
    return client.listEvents(query);
  });

  const exportAction = useListExport<EventExportFormat>({
    limitBounds: {
      min: EVENT_EXPORT_LIMIT_MIN,
      max: EVENT_EXPORT_LIMIT_MAX,
      defaultLimit: EVENT_EXPORT_DEFAULT_LIMIT,
    },
    fallbackContentType: (format) => (format === 'csv'
      ? 'text/csv; charset=utf-8'
      : 'application/x-ndjson; charset=utf-8'),
    requestExport: (format, limit) => {
      const appliedSiteId = appliedFilters.site_id.trim();
      return appliedSiteId
        ? client.exportSiteEvents(
            appliedSiteId,
            format,
            buildEventExportSiteQuery(appliedFilters, limit),
          )
        : client.exportEvents(
            format,
            buildEventExportQuery(appliedFilters, limit),
          );
    },
    filterKey: currentFilterKey,
  });
  const {
    exportLimit,
    updateExportLimit,
    exportLimitError,
    exportBusy,
    exportFailure,
    exportResult,
    runExport,
  } = exportAction;

  const sites = sitesQuery.data ?? [];
  const catalogIndex = buildRuleCatalogIndex(rulesQuery.data);
  const familyOptions = buildEventFamilyOptions(catalogIndex);
  const events = eventsQuery.data?.events ?? [];
  const missingSiteOption = draft.site_id !== ''
    && !sites.some((site) => site.id === draft.site_id);
  const missingActionOption = draft.action !== ''
    && !EVENT_ACTION_OPTIONS.some((option) => option.value === draft.action);
  const missingEventType = draft.event_type !== ''
    && !EVENT_TYPE_OPTIONS.some((option) => option.value === draft.event_type);
  const missingStage = draft.stage !== ''
    && !EVENT_STAGE_OPTIONS.some((option) => option.value === draft.stage);
  const missingFamily = draft.family !== ''
    && !familyOptions.some((option) => option.value === draft.family);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1 className="page-title">攻击日志</h1>
          <p className="page-subtitle">查看请求详情、命中规则与处置结果。</p>
        </div>
        <div className="actions">
          <button
            type="button"
            className="button"
            onClick={() => {
              sitesQuery.reload();
              rulesQuery.reload();
              eventsQuery.reload();
            }}
            disabled={eventsQuery.loading}
          >
            <RefreshCw size={15} /> 刷新
          </button>
        </div>
      </div>

      <div className="stack gap-14">
        <EventFiltersPanel
          draft={draft}
          timePreset={timePreset}
          sites={sites}
          sitesLoading={sitesQuery.loading}
          sitesError={sitesQuery.error}
          familyOptions={familyOptions}
          missing={{
            site: missingSiteOption,
            action: missingActionOption,
            eventType: missingEventType,
            stage: missingStage,
            family: missingFamily,
          }}
          appliedFilterCount={appliedFilterCount}
          advancedAppliedCount={advancedAppliedCount}
          onUpdate={updateDraft}
          onTimePresetChange={changeTimePreset}
          onApply={applyFilters}
          onClear={clearFilters}
          onReloadSites={sitesQuery.reload}
        />

        <ListExportPanel
          title="导出攻击日志"
          inputId="event-export-limit"
          limitHint={`${EVENT_EXPORT_LIMIT_MIN}–${EVENT_EXPORT_LIMIT_MAX}，留空默认 ${EVENT_EXPORT_DEFAULT_LIMIT} 条；按当前筛选条件导出`}
          monoInput
          note="按当前筛选条件导出"
          formats={[
            { value: 'csv', label: 'CSV' },
            { value: 'jsonl', label: 'JSONL' },
          ]}
          exportLimit={exportLimit}
          onLimitChange={updateExportLimit}
          exportLimitError={exportLimitError}
          exportBusy={exportBusy}
          onExport={(format) => void runExport(format)}
          exportResult={exportResult}
          exportFailure={exportFailure}
          failureCopy={EVENT_EXPORT_FAILURE_COPY}
        />

        <Panel
          title="攻击记录"
          action={(
            <span className="toolbar-meta">
              {eventsQuery.data ? `${events.length} 条记录` : ''}
            </span>
          )}
        >
          {eventsQuery.loading && <LoadingBlock rows={7} label="正在加载攻击日志" />}
          {Boolean(eventsQuery.error) && (
            <div className="panel-body">
              <EventProblemNote
                error={eventsQuery.error}
                context="list"
                onReload={eventsQuery.reload}
              />
            </div>
          )}
          {eventsQuery.data && events.length === 0 && (
            appliedFilterCount > 0 ? (
              <EmptyState
                title="没有符合条件的记录"
                description="请调整筛选条件，或清空筛选查看最新记录。"
                action={(
                  <button type="button" className="button" onClick={clearFilters}>
                    清空筛选
                  </button>
                )}
              />
            ) : (
              <EmptyState
                title="还没有攻击记录"
                description="当有请求命中规则或触发防护策略时，记录会显示在这里。"
              />
            )
          )}
          {eventsQuery.data && events.length > 0 && (
            <>
              <EventTable
                events={events}
                detailSearch={appliedKey}
                sites={sites}
                catalogIndex={catalogIndex}
              />
              {(eventsQuery.data.has_more || currentCursor || cursorHistory.length > 0) && (
                <CursorPaginationBar
                  ariaLabel="攻击日志分页"
                  hasMore={eventsQuery.data.has_more}
                  nextCursor={eventsQuery.data.next_cursor}
                  currentCursor={currentCursor}
                  historyLength={cursorHistory.length}
                  onPrevious={goPrevious}
                  onNext={() => goNext(eventsQuery.data)}
                  onReturnToLatest={returnToLatest}
                  moreLabel="还有更多记录"
                  lastLabel="已到最后一页"
                />
              )}
            </>
          )}
        </Panel>
      </div>
    </div>
  );
}
