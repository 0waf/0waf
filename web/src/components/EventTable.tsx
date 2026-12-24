import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import type { Site, WafEvent } from '../api/types';
import {
  formatRequestSummaryFromRequest,
  normalizedEventRequest,
  resolveEventPrimaryRule,
  resolveEventSiteName,
  truncateDisplayText,
  type RuleCatalogIndex,
} from '../lib/events';
import { isObserveOnlyEvent } from '../lib/eventLabels';
import { formatDateTime } from '../lib/format';
import { EventActionTag, EventConfidenceTag } from './EventDetails';
import { Tag } from './ui';

function EventRow({
  event,
  detailSearch,
  siteName,
  catalogIndex,
}: {
  event: WafEvent;
  detailSearch: string;
  siteName: string;
  catalogIndex: RuleCatalogIndex;
}) {
  const detailTo = `/events/${encodeURIComponent(event.event_id)}${
    detailSearch ? `?${detailSearch}` : ''
  }`;
  const request = normalizedEventRequest(event);
  const requestSummary = formatRequestSummaryFromRequest(request);
  const requestDisplay = truncateDisplayText(requestSummary, 72);
  const primaryRule = resolveEventPrimaryRule(event, catalogIndex);
  const confidence = event.confidence ?? event.hits?.[0]?.confidence;
  const showObserveOnly = isObserveOnlyEvent(event.action, event.would_block);

  return (
    <tr>
      <td>
        <time className="mono micro event-time" dateTime={event.ts} title={event.ts}>
          {formatDateTime(event.ts)}
        </time>
      </td>
      <td>{siteName}</td>
      <td>
        {requestSummary !== '—' ? (
          <span className="mono micro" title={requestSummary}>{requestDisplay}</span>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td>
        <EventActionTag action={event.action} wouldBlock={event.would_block} />
        <div className="event-sub">
          {event.status ? `状态码 ${event.status}` : '—'}
        </div>
        {showObserveOnly && (
          <div className="event-sub">
            <Tag tone="warn">仅观察</Tag>
          </div>
        )}
      </td>
      <td>
        {primaryRule.ruleName ? (
          <>
            <div>{primaryRule.ruleName}</div>
            {primaryRule.familyName !== '—' && (
              <div className="event-sub">{primaryRule.familyName}</div>
            )}
          </>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td>
        {request.clientIp || request.country ? (
          <>
            <span className="mono">{request.clientIp || '—'}</span>
            {request.country && <div className="event-sub">{request.country}</div>}
          </>
        ) : (
          <span className="muted">—</span>
        )}
      </td>
      <td>
        <EventConfidenceTag confidence={confidence} />
      </td>
      <td className="row-action">
        <Link
          className="button small"
          to={detailTo}
          target="_blank"
          rel="noopener noreferrer"
        >
          查看详情 <ArrowRight size={13} aria-hidden="true" />
        </Link>
      </td>
    </tr>
  );
}

export function EventTable({
  events,
  detailSearch,
  sites,
  catalogIndex,
}: {
  events: WafEvent[];
  detailSearch: string;
  sites: Site[];
  catalogIndex: RuleCatalogIndex;
}) {
  return (
    <div className="table-scroll" role="region" aria-label="事件列表表格" tabIndex={0}>
      <table className="data-table">
        <caption className="sr-only">按时间倒序排列的攻击日志</caption>
        <thead>
          <tr>
            <th scope="col">时间</th>
            <th scope="col">站点</th>
            <th scope="col">请求</th>
            <th scope="col">动作/状态</th>
            <th scope="col">命中规则</th>
            <th scope="col">客户端 IP</th>
            <th scope="col">置信度</th>
            <th scope="col"><span className="sr-only">操作</span></th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <EventRow
              key={event.event_id}
              event={event}
              detailSearch={detailSearch}
              siteName={resolveEventSiteName(event, sites)}
              catalogIndex={catalogIndex}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}
