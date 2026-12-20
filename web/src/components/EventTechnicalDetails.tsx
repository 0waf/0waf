import { Link } from 'react-router-dom';
import type { WafEvent } from '../api/types';
import { eventStageLabel, formatByteSize } from '../lib/events';
import { KvRow, Panel } from './ui';
import { EventValue } from './EventDetails';

export function EventTechnicalDetailsPanel({ event }: { event: WafEvent }) {
  const hasInspection = event.bytes_inspected !== undefined
    || event.body_mode !== undefined
    || event.body_window_bytes !== undefined
    || event.body_overlap_bytes !== undefined
    || event.stream_forward !== undefined
    || event.bytes_forwarded_before_block !== undefined
    || event.window_seconds !== undefined
    || event.window_hits !== undefined;
  const streamForward = event.stream_forward === undefined
    ? undefined
    : (event.stream_forward ? '已开启' : '未开启');

  return (
    <Panel>
      <details className="advanced-details">
        <summary>技术详情</summary>
        <div className="panel-body stack gap-14">
          <dl className="kv">
            <KvRow label="事件 ID (event_id)">
              <EventValue value={event.event_id} mono />
            </KvRow>
            <KvRow label="请求 ID (request_id)">
              <EventValue value={event.request_id} mono />
            </KvRow>
            <KvRow label="站点 ID (site_id)">
              <EventValue value={event.site_id} mono />
            </KvRow>
            <KvRow label="规则包 ID (pack_id)">
              <EventValue value={event.pack_id} mono />
            </KvRow>
            <KvRow label="配置版本 (policy_revision)">
              <EventValue
                value={event.policy_revision === undefined ? undefined : `v${event.policy_revision}`}
                mono
              />
            </KvRow>
            <KvRow label="数据版本 (schema_version)">
              <span className="mono">v{event.schema_version}</span>
            </KvRow>
            <KvRow label="例外 ID (exception_id)">
              <EventValue value={event.exception_id} mono />
            </KvRow>
            <KvRow label="事件类型 (event_type)">
              <EventValue value={event.event_type} mono />
            </KvRow>
            <KvRow label="检测阶段">
              <EventValue value={eventStageLabel(event.stage)} />
            </KvRow>
            <KvRow label="决策原因 (decision_reason)">
              <EventValue value={event.decision_reason} mono />
            </KvRow>
            {hasInspection && (
              <>
                <KvRow label="检查字节">
                  <EventValue value={event.bytes_inspected} mono />
                </KvRow>
                <KvRow label="请求体模式">
                  <EventValue value={event.body_mode} mono />
                </KvRow>
                <KvRow label="请求体窗口">
                  <EventValue value={event.body_window_bytes} format={formatByteSize} />
                </KvRow>
                <KvRow label="窗口重叠">
                  <EventValue value={event.body_overlap_bytes} format={formatByteSize} />
                </KvRow>
                <KvRow label="窗口秒数">
                  <EventValue value={event.window_seconds} mono />
                </KvRow>
                <KvRow label="窗口命中">
                  <EventValue value={event.window_hits} mono />
                </KvRow>
                <KvRow label="前向转发">
                  <EventValue value={streamForward} />
                </KvRow>
                <KvRow label="阻断前已转发">
                  <EventValue value={event.bytes_forwarded_before_block} format={formatByteSize} />
                </KvRow>
              </>
            )}
          </dl>
          <div className="actions">
            <Link
              className="button small primary"
              to={`/sites/${encodeURIComponent(event.site_id)}`}
            >
              查看站点配置
            </Link>
          </div>
        </div>
      </details>
    </Panel>
  );
}
