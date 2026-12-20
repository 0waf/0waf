import { RotateCw } from 'lucide-react';
import type { WafEvent } from '../api/types';
import type { ProblemContext } from '../lib/problemPresentation';
import {
  eventActionLabel,
  eventActionTone,
  eventDisplayAction,
  eventConfidenceLabel,
  eventConfidenceTone,
  eventHitsDisplay,
  formatByteSize,
  formatFieldOffset,
  formatHttpVersion,
  formatRequestLine,
  formatRequestSummary,
  normalizedEventRequest,
  parseQueryParameters,
  type RuleCatalogIndex,
} from '../lib/events';
import { isObserveOnlyEvent } from '../lib/eventLabels';
import { InlineNote, KvRow, Panel, ProblemPanel, SectionHeading, Tag } from './ui';

export function EventActionTag({
  action,
  wouldBlock,
}: {
  action: string;
  wouldBlock?: boolean;
}) {
  const displayAction = eventDisplayAction(action, wouldBlock);
  return <Tag tone={eventActionTone(displayAction)}>{eventActionLabel(displayAction)}</Tag>;
}

export function EventConfidenceTag({ confidence }: { confidence?: string }) {
  if (!confidence) return <span className="muted">—</span>;
  return <Tag tone={eventConfidenceTone(confidence)}>{eventConfidenceLabel(confidence)}</Tag>;
}

export function EventStatusBadges({ event }: { event: WafEvent }) {
  return (
    <span className="event-action-tag">
      <EventActionTag action={event.action} wouldBlock={event.would_block} />
      {event.status ? <Tag tone="neutral">状态码 {event.status}</Tag> : null}
      {isObserveOnlyEvent(event.action, event.would_block) ? (
        <Tag tone="warn">仅观察</Tag>
      ) : null}
    </span>
  );
}

export function EventValue({
  value,
  mono = false,
  format,
}: {
  value?: string | number;
  mono?: boolean;
  format?: (value: number) => string;
}) {
  if (value === undefined || value === '') return <span className="muted">—</span>;
  const text = format && typeof value === 'number' ? format(value) : String(value);
  return mono ? <span className="mono">{text}</span> : <span>{text}</span>;
}

export function EventRequestSection({ event }: { event: WafEvent }) {
  const request = normalizedEventRequest(event);
  const requestLine = formatRequestLine(event);
  const requestSummary = formatRequestSummary(event, { includeScheme: true });
  const queryParams = parseQueryParameters(request.query);
  const httpVersion = formatHttpVersion(request.httpVersion);
  const protocol = [request.scheme, httpVersion].filter(Boolean).join(' · ');
  const bodyTruncated = request.bodyTruncated || request.truncated;
  const hasBodyExcerpt = Boolean(request.bodyExcerpt);
  const hasHeaders = request.headers.length > 0;

  return (
    <Panel title="请求详情">
      <div className="panel-body stack gap-14">
        <dl className="kv">
          <KvRow label="请求行">
            <span className="mono" title={requestLine}>{requestLine}</span>
          </KvRow>
          <KvRow label="请求地址">
            <span title={requestSummary}>{requestSummary}</span>
          </KvRow>
          <KvRow label="协议">
            <EventValue value={protocol} />
          </KvRow>
          <KvRow label="Host">
            <EventValue value={request.host} mono />
          </KvRow>
          <KvRow label="路径">
            <EventValue value={request.path} mono />
          </KvRow>
          <KvRow label="原始查询串">
            <EventValue value={request.query} mono />
          </KvRow>
          <KvRow label="客户端 IP">
            <EventValue value={request.clientIp} mono />
          </KvRow>
          <KvRow label="国家/地区">
            <EventValue value={request.country} />
          </KvRow>
          {request.userAgent !== undefined && (
            <KvRow label="User-Agent">
              <EventValue value={request.userAgent} mono />
            </KvRow>
          )}
          {request.referer !== undefined && (
            <KvRow label="Referer">
              <EventValue value={request.referer} mono />
            </KvRow>
          )}
          {request.contentType !== undefined && (
            <KvRow label="Content-Type">
              <EventValue value={request.contentType} mono />
            </KvRow>
          )}
          {request.contentLength !== undefined && (
            <KvRow label="Content-Length">
              <span>{formatByteSize(request.contentLength)}</span>
            </KvRow>
          )}
        </dl>

        <div className="stack gap-10">
          <SectionHeading>查询参数</SectionHeading>
          {queryParams.length > 0 ? (
            <div className="table-scroll" role="region" aria-label="查询参数表格" tabIndex={0}>
              <table className="data-table compact-table">
                <caption className="sr-only">解码后的查询参数</caption>
                <thead>
                  <tr>
                    <th scope="col">名称</th>
                    <th scope="col">值</th>
                  </tr>
                </thead>
                <tbody>
                  {queryParams.map((param, index) => (
                    <tr key={`${param.name}-${index}`}>
                      <td className="mono">{param.name || '—'}</td>
                      <td className="mono">{param.value || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="micro muted">无查询参数</div>
          )}
        </div>

        {hasHeaders && (
          <div className="stack gap-10">
            <SectionHeading>请求头</SectionHeading>
            <div className="table-scroll" role="region" aria-label="请求头表格" tabIndex={0}>
              <table className="data-table compact-table">
                <caption className="sr-only">已脱敏的请求头</caption>
                <thead>
                  <tr>
                    <th scope="col">名称</th>
                    <th scope="col">值</th>
                  </tr>
                </thead>
                <tbody>
                  {request.headers.map((header, index) => (
                    <tr key={`${header.name}-${index}`}>
                      <td>{header.name || '—'}</td>
                      <td className="mono">{header.value || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        <div className="stack gap-10">
          <SectionHeading>请求体摘要</SectionHeading>
          {request.bodyBytes !== undefined && (
            <div className="micro muted">观测大小：{formatByteSize(request.bodyBytes)}</div>
          )}
          {bodyTruncated && (
            <InlineNote tone="warn">
              <span>请求内容已截断，仅展示摘要部分。</span>
            </InlineNote>
          )}
          {hasBodyExcerpt ? (
            <pre className="audit-detail-json" aria-label="请求体摘要">
              <code>{request.bodyExcerpt}</code>
            </pre>
          ) : (
            <div className="micro muted">未捕获请求体内容</div>
          )}
        </div>

        <div className="micro muted">敏感请求头与凭据已自动隐藏或脱敏。</div>
      </div>
    </Panel>
  );
}

export function EventRuleHitsSection({
  event,
  catalogIndex,
}: {
  event: WafEvent;
  catalogIndex: RuleCatalogIndex;
}) {
  const hits = eventHitsDisplay(event, catalogIndex);
  const truncated = event.hits_truncated ?? 0;

  return (
    <Panel
      title="规则命中"
      action={(
        <span className="toolbar-meta">
          {hits.length > 0 ? `共 ${hits.length} 条` : '无命中'}
        </span>
      )}
    >
      <div className="panel-body stack gap-14">
        {truncated > 0 && (
          <InlineNote tone="warn">
            <span>另有 {truncated} 条命中未显示</span>
          </InlineNote>
        )}
        {hits.length === 0 ? (
          <div className="empty-inline">该事件没有规则命中记录。</div>
        ) : (
          hits.map((hit, index) => {
            const matched = hit.matchedText?.trim() ? hit.matchedText : undefined;
            return (
              <div
                className="stack gap-10"
                key={`${hit.ruleId ?? hit.ruleName ?? 'hit'}-${index}`}
                role="group"
                aria-label={`命中 ${index + 1}`}
              >
                <SectionHeading
                  action={hit.isPrimary ? <Tag tone="info">主要命中</Tag> : undefined}
                >
                  {`命中 ${index + 1}`}
                </SectionHeading>
                <dl className="kv">
                  <KvRow label="规则">{hit.ruleName ?? '—'}</KvRow>
                  <KvRow label="家族">{hit.familyName}</KvRow>
                  <KvRow label="置信度">
                    <EventConfidenceTag confidence={hit.confidence} />
                  </KvRow>
                  <KvRow label="命中字段">{hit.fieldLabel}</KvRow>
                  <KvRow label="偏移">{formatFieldOffset(hit.offset)}</KvRow>
                  <KvRow label="解码路径">{hit.decodePathLabel}</KvRow>
                </dl>
                <div className="stack gap-10">
                  <strong className="micro">命中内容</strong>
                  {matched ? (
                    <pre className="audit-detail-json" aria-label="命中内容">
                      <code>{matched}</code>
                    </pre>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </Panel>
  );
}

function eventProblemContext(context: 'list' | 'detail'): ProblemContext {
  return {
    fallbackHeading: '加载失败',
    fallbackHint: '请稍后重试。',
    overrides: {
      0: { heading: '无法连接控制面', hint: '请检查控制面状态后重试。' },
      400: context === 'detail'
        ? { heading: '事件编号无效', hint: '请返回攻击日志重新选择事件。' }
        : {
            heading: '筛选条件无效',
            hint: '请检查开始时间、结束时间等筛选条件后重试。',
          },
      401: { heading: '会话已失效', hint: '请重新登录后重试。' },
      404: context === 'detail'
        ? {
            heading: '事件不存在',
            hint: '该事件可能已被清理，请返回攻击日志查看最新记录。',
          }
        : { heading: '记录不存在', hint: '请返回攻击日志查看最新记录。' },
      503: {
        heading: '事件库暂时不可用',
        hint: '请稍后重试。',
        tone: 'warn',
      },
    },
  };
}

export function EventProblemNote({
  error,
  context,
  onReload,
}: {
  error: unknown;
  context: 'list' | 'detail';
  onReload?: () => void;
}) {
  return (
    <ProblemPanel
      error={error}
      context={eventProblemContext(context)}
      showDiagnostics={false}
      action={onReload ? (
        <button type="button" className="button small" onClick={onReload}>
          <RotateCw size={14} /> 重试
        </button>
      ) : undefined}
    />
  );
}
