import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  RefreshCw,
  ScrollText,
} from 'lucide-react';
import { useApiClient } from '../api/context';
import type { AuditExportFormat, AuditLogEntry } from '../api/types';
import { useAsyncData } from '../hooks/useAsyncData';
import { useCursorHistory } from '../hooks/useCursorHistory';
import { useListExport } from '../hooks/useListExport';
import { useListFilterQuery } from '../hooks/useListFilterQuery';
import {
  AUDIT_EXPORT_DEFAULT_LIMIT,
  AUDIT_EXPORT_LIMIT_MAX,
  AUDIT_EXPORT_LIMIT_MIN,
  AUDIT_LIMIT_DEFAULT,
  AUDIT_LIMIT_OPTIONS,
  EMPTY_AUDIT_FILTERS,
  auditQueryFromSearchParams,
  buildAuditExportQuery,
  buildAuditSearchParams,
  countAuditFilters,
  readAuditFilters,
  type AuditFilterValues,
} from '../lib/auditQuery';
import {
  AUDIT_ACTION_OPTIONS,
  AUDIT_RESOURCE_TYPE_OPTIONS,
  auditActionLabel,
  auditDetailEntries,
  auditDetailSummary,
  auditErrorLabel,
  auditResourceTypeLabel,
  auditResultLabel,
  auditResultTone,
  formatAuditDetail,
} from '../lib/auditPresentation';
import { formatDateTime } from '../lib/format';
import {
  AdvancedDetails,
  EmptyState,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
} from '../components/ui';
import type { ExportFailureNoteCopy } from '../components/ExportFailureNote';
import { ListExportPanel } from '../components/ListExportPanel';
import { CursorPaginationBar } from '../components/CursorPaginationBar';
import {
  FilterField,
  FilterSelect,
  FilterFormActions,
  PageSizeField,
  TimeRangeFields,
} from '../components/FilterControls';
import { ResourceProblem } from '../components/ResourceProblem';
import { usePageSubtitle } from '../components/PageChrome';

function AuditValue({ value }: { value?: string }) {
  if (value === undefined || value === '') return <span className="muted">—</span>;
  return <span className="mono">{value}</span>;
}

const AUDIT_EXPORT_FAILURE_COPY: ExportFailureNoteCopy = {
  browser: {
    title: '无法触发浏览器下载',
    message: (failure) => (
      failure.kind === 'browser'
        ? failure.reason
        : failure.error instanceof Error
          ? failure.error.message
          : '无法触发浏览器下载。'
    ),
    detail: '当前列表状态保持不变。',
  },
  problem: (error) => ({
    kind: 'content',
    content: (
      <div className="stack gap-10">
        <ResourceProblem error={error} />
        <InlineNote tone="info">当前列表状态保持不变。</InlineNote>
      </div>
    ),
  }),
};

function AuditRow({
  entry,
  selected,
  onSelect,
}: {
  entry: AuditLogEntry;
  selected: boolean;
  onSelect: (id: number) => void;
}) {
  const actionLabel = auditActionLabel(entry.action);
  const resourceLabel = auditResourceTypeLabel(entry.resource_type);
  const resourceName = auditDetailSummary(entry.detail);
  const resultLabel = auditResultLabel(entry.result);
  return (
    <tr className={selected ? 'is-selected' : undefined}>
      <td>
        <time className="micro event-time" dateTime={entry.ts}>
          {formatDateTime(entry.ts)}
        </time>
      </td>
      <td>
        <span>{actionLabel}</span>
      </td>
      <td><AuditValue value={entry.actor} /></td>
      <td>
        <span>{resourceLabel}</span>
        {resourceName && <div className="event-sub">{resourceName}</div>}
      </td>
      <td>
        <Tag tone={auditResultTone(entry.result)}>{resultLabel}</Tag>
        {entry.result === 'failure' && entry.error_code && (
          <div className="event-sub">{auditErrorLabel(entry.error_code)}</div>
        )}
      </td>
      <td><AuditValue value={entry.client_ip} /></td>
      <td className="row-action">
        <button
          type="button"
          className="button small"
          onClick={() => onSelect(entry.id)}
          aria-label={`查看${actionLabel}详情`}
        >
          详情
        </button>
      </td>
    </tr>
  );
}

function AuditDetailPanel({
  entry,
  onClose,
}: {
  entry: AuditLogEntry;
  onClose: () => void;
}) {
  const detailEntries = auditDetailEntries(entry.detail);
  const actionLabel = auditActionLabel(entry.action);
  const resourceLabel = auditResourceTypeLabel(entry.resource_type);
  const resultLabel = auditResultLabel(entry.result);

  useEffect(() => {
    if (typeof window === 'undefined') return undefined;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [onClose]);

  return (
    <>
      <div
        className="drawer-backdrop audit-detail-backdrop"
        aria-hidden="true"
        onClick={onClose}
      />
      <aside
        className="audit-detail-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="审计记录详情"
      >
        <Panel
          title="审计记录详情"
          subtitle={`${actionLabel} · ${formatDateTime(entry.ts)}`}
          action={(
            <button type="button" className="button small" onClick={onClose}>
              关闭详情
            </button>
          )}
        >
      <div className="panel-body stack gap-14">
        <dl className="kv">
          <KvRow label="时间">
            <time dateTime={entry.ts}>{formatDateTime(entry.ts)}</time>
          </KvRow>
          <KvRow label="操作">{actionLabel}</KvRow>
          <KvRow label="操作人"><AuditValue value={entry.actor} /></KvRow>
          <KvRow label="资源类型">{resourceLabel}</KvRow>
          <KvRow label="结果">
            <Tag tone={auditResultTone(entry.result)}>{resultLabel}</Tag>
          </KvRow>
          {entry.error_code && (
            <KvRow label="错误说明">{auditErrorLabel(entry.error_code)}</KvRow>
          )}
          <KvRow label="客户端 IP"><AuditValue value={entry.client_ip} /></KvRow>
          {detailEntries.map((item) => (
            <KvRow key={item.key} label={item.label}>{item.value}</KvRow>
          ))}
        </dl>

        <AdvancedDetails summary="原始审计记录">
          <div className="stack gap-10">
            <dl className="kv">
              <KvRow label="记录编号"><span className="mono">{entry.id}</span></KvRow>
              <KvRow label="请求编号"><AuditValue value={entry.request_id} /></KvRow>
              <KvRow label="资源标识"><AuditValue value={entry.resource_id} /></KvRow>
              <KvRow label="错误编码"><AuditValue value={entry.error_code} /></KvRow>
              <KvRow label="客户端标识"><AuditValue value={entry.user_agent} /></KvRow>
              <KvRow label="变更前摘要"><AuditValue value={entry.before_hash} /></KvRow>
              <KvRow label="变更后摘要"><AuditValue value={entry.after_hash} /></KvRow>
              <KvRow label="原始时间"><span className="mono">{entry.ts}</span></KvRow>
              <KvRow label="操作编码"><span className="mono">{entry.action}</span></KvRow>
              <KvRow label="资源类型编码"><span className="mono">{entry.resource_type}</span></KvRow>
              <KvRow label="结果编码"><span className="mono">{entry.result}</span></KvRow>
            </dl>
            <pre className="audit-detail-json" data-testid="audit-detail-json">
              {formatAuditDetail(entry.detail)}
            </pre>
          </div>
        </AdvancedDetails>
          </div>
        </Panel>
      </aside>
    </>
  );
}

export function AuditPage() {
  const client = useApiClient();
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const cursor = useCursorHistory({
    onCursorChange: () => setSelectedId(null),
  });
  const filters = useListFilterQuery<AuditFilterValues>({
    readFilters: readAuditFilters,
    buildSearchParams: buildAuditSearchParams,
    emptyFilters: EMPTY_AUDIT_FILTERS,
    onReset: () => {
      setSelectedId(null);
    },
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

  const query = auditQueryFromSearchParams(searchParams);
  const appliedFilterCount = countAuditFilters(appliedFilters);

  const auditQuery = useAsyncData(`audit:${appliedKey}`, () => client.listAuditLogs(query));
  const entries = auditQuery.data?.audit_logs ?? [];
  const selectedEntry = selectedId !== null
    ? entries.find((entry) => entry.id === selectedId) ?? null
    : null;
  const missingAction = draft.action !== ''
    && !AUDIT_ACTION_OPTIONS.some((option) => option.value === draft.action);
  const missingResourceType = draft.resource_type !== ''
    && !AUDIT_RESOURCE_TYPE_OPTIONS.some((option) => option.value === draft.resource_type);
  const total = auditQuery.data?.total ?? entries.length;
  usePageSubtitle('查看管理员登录、配置变更和配置生效记录。');

  const exportAction = useListExport<AuditExportFormat>({
    limitBounds: {
      min: AUDIT_EXPORT_LIMIT_MIN,
      max: AUDIT_EXPORT_LIMIT_MAX,
      defaultLimit: AUDIT_EXPORT_DEFAULT_LIMIT,
    },
    fallbackContentType: (format) => (format === 'csv'
      ? 'text/csv; charset=utf-8'
      : 'application/x-ndjson'),
    requestExport: (format, limit) => client.exportAuditLogs(
      format,
      buildAuditExportQuery(appliedFilters, limit),
    ),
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

  return (
    <div className="page">
      <h1 className="sr-only">审计日志</h1>

      <div className="stack gap-14">
        <form
          className="panel filter-panel"
          onSubmit={applyFilters}
          noValidate
          aria-label="审计日志筛选"
        >
          <div className="filter-row">
            <FilterSelect
              id="audit-action"
              label="操作"
              className="filter-field-action"
              value={draft.action}
              emptyLabel="全部操作"
              options={AUDIT_ACTION_OPTIONS}
              missingLabel={missingAction ? `${auditActionLabel(draft.action)}（当前筛选）` : undefined}
              onChange={(value) => updateDraft('action', value)}
            />

            <FilterSelect
              id="audit-resource-type"
              label="资源类型"
              className="filter-field-resource"
              value={draft.resource_type}
              emptyLabel="全部资源"
              options={AUDIT_RESOURCE_TYPE_OPTIONS}
              missingLabel={missingResourceType ? `${auditResourceTypeLabel(draft.resource_type)}（当前筛选）` : undefined}
              onChange={(value) => updateDraft('resource_type', value)}
            />

            <FilterField label="操作人" htmlFor="audit-actor" className="filter-field-actor">
              <input
                id="audit-actor"
                className="input filter-control"
                value={draft.actor}
                autoComplete="off"
                placeholder="例如 admin"
                onChange={(event) => updateDraft('actor', event.target.value)}
              />
            </FilterField>

            <TimeRangeFields
              idPrefix="audit"
              preset={timePreset}
              from={draft.from}
              to={draft.to}
              onPresetChange={changeTimePreset}
              onFromChange={(value) => updateDraft('from', value)}
              onToChange={(value) => updateDraft('to', value)}
            />

            <PageSizeField
              id="audit-limit"
              value={draft.limit}
              options={AUDIT_LIMIT_OPTIONS}
              defaultLimit={AUDIT_LIMIT_DEFAULT}
              onChange={(value) => updateDraft('limit', value)}
            />

            <FilterFormActions onClear={clearFilters} />
          </div>

          <div className="filter-foot">
            <span className="toolbar-meta">
              已应用 {appliedFilterCount} 个筛选条件
              {currentCursor ? ' · 历史页' : ' · 最新页'}
            </span>
          </div>
        </form>

        <ListExportPanel
          title="导出审计日志"
          subtitle="按当前筛选条件导出记录。"
          inputId="audit-export-limit"
          limitHint="1–10000，留空默认 1000 条"
          note="按当前筛选导出，不含分页"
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
          resultSuffix="，已开始下载。"
          codeFilename
          exportFailure={exportFailure}
          failureCopy={AUDIT_EXPORT_FAILURE_COPY}
        />

        <Panel
          title="审计记录"
          subtitle="最新记录在前。"
          action={(
            <div className="panel-toolbar">
              <span className="toolbar-meta">
                {auditQuery.data ? `共 ${total} 条记录` : '正在加载'}
              </span>
              <Link className="button small" to="/system">
                <ScrollText size={13} /> 系统状态
              </Link>
              <button
                type="button"
                className="button small"
                onClick={() => auditQuery.reload()}
                disabled={auditQuery.loading}
              >
                <RefreshCw size={13} /> 刷新
              </button>
            </div>
          )}
        >
          {auditQuery.loading && <LoadingBlock rows={7} label="正在加载审计日志" />}
          {Boolean(auditQuery.error) && (
            <div className="panel-body">
              <ResourceProblem
                error={auditQuery.error}
                onReload={auditQuery.reload}
                reloadLabel="重试"
              />
            </div>
          )}
          {auditQuery.data && entries.length === 0 && (
            appliedFilterCount > 0 ? (
              <EmptyState
                title="没有匹配的审计记录"
                description="当前筛选条件下没有找到记录，请调整筛选条件或清空筛选。"
                action={(
                  <button type="button" className="button" onClick={clearFilters}>
                    清空筛选
                  </button>
                )}
              />
            ) : (
              <EmptyState
                title="还没有审计记录"
                description="管理员登录、配置变更和配置生效后，这里会自动记录。"
              />
            )
          )}
          {auditQuery.data && entries.length > 0 && (
            <>
              <div className="table-scroll" role="region" aria-label="审计记录表格" tabIndex={0}>
                <table className="data-table">
                  <caption className="sr-only">按时间倒序排列的审计记录</caption>
                  <thead>
                    <tr>
                      <th scope="col">时间</th>
                      <th scope="col">操作</th>
                      <th scope="col">操作人</th>
                      <th scope="col">对象</th>
                      <th scope="col">结果</th>
                      <th scope="col">客户端</th>
                      <th scope="col"><span className="sr-only">详情</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {entries.map((entry) => (
                      <AuditRow
                        key={entry.id}
                        entry={entry}
                        selected={entry.id === selectedId}
                        onSelect={setSelectedId}
                      />
                    ))}
                  </tbody>
                </table>
              </div>
              {(auditQuery.data.has_more || currentCursor || cursorHistory.length > 0) && (
                <CursorPaginationBar
                  ariaLabel="审计分页"
                  hasMore={auditQuery.data.has_more}
                  nextCursor={auditQuery.data.next_cursor}
                  currentCursor={currentCursor}
                  historyLength={cursorHistory.length}
                  onPrevious={goPrevious}
                  onNext={() => goNext(auditQuery.data)}
                  onReturnToLatest={returnToLatest}
                  moreLabel="还有更多审计记录"
                  lastLabel="已到最后一页"
                  statusSuffix={currentCursor ? ' · 历史页' : ' · 最新一页'}
                />
              )}
            </>
          )}
        </Panel>

        {selectedEntry && (
          <AuditDetailPanel entry={selectedEntry} onClose={() => setSelectedId(null)} />
        )}
      </div>
    </div>
  );
}
