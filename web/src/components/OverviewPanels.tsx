import { Link } from 'react-router-dom';
import { ArrowRight, Database, Globe2, RefreshCw } from 'lucide-react';
import type {
  EventStats,
  HealthResponse,
  Site,
  SystemStatus,
} from '../api/types';
import type { AsyncData } from '../hooks/useAsyncData';
import {
  deployerDriftHint,
  deployerDriftLabel,
  deployerDriftTone,
} from '../lib/deployerDrift';
import { formatDateTime, formatNumber, formatUptime } from '../lib/format';
import { bucketLabel } from '../lib/overviewPresentation';
import type { StatusPresentation } from '../lib/systemPresentation';
import {
  AdvancedDetails,
  EmptyState,
  ErrorState,
  InlineNote,
  KvRow,
  LoadingBlock,
  ModeTag,
  Panel,
  SectionHeading,
  Tag,
} from './ui';
import { ResourceProblem } from './ResourceProblem';

function EventTrendTable({ stats }: { stats: EventStats }) {
  const nonEmpty = stats.buckets.filter((bucket) => bucket.total > 0);
  if (nonEmpty.length === 0) {
    return <div className="empty-inline">所选时间范围内没有事件记录。</div>;
  }
  return (
    <div className="table-scroll" role="region" aria-label="事件趋势表格" tabIndex={0}>
      <table className="data-table compact-table">
        <caption className="sr-only">事件趋势</caption>
        <thead>
          <tr>
            <th scope="col">时间</th>
            <th scope="col">事件总数</th>
            <th scope="col">已阻断</th>
            <th scope="col">仅观察</th>
            <th scope="col">已允许</th>
          </tr>
        </thead>
        <tbody>
          {nonEmpty.map((bucket) => (
            <tr key={bucket.start}>
              <td>{formatDateTime(bucket.start)}</td>
              <td>{formatNumber(bucket.total)}</td>
              <td>{formatNumber(bucket.blocked)}</td>
              <td>{formatNumber(bucket.observed)}</td>
              <td>{formatNumber(bucket.allowed)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function EventCountSummary({
  title,
  items,
}: {
  title: string;
  items: Array<{ key: string; label: string; count: number }>;
}) {
  return (
    <div className="stack gap-14">
      <SectionHeading>{title}</SectionHeading>
      {items.length === 0 ? (
        <div className="empty-inline">当前时间范围内没有记录。</div>
      ) : (
        <div className="summary-list panel-list">
          {items.map((item) => (
            <div className="summary-row" key={item.key || 'empty'}>
              <div className="summary-label">{item.label}</div>
              <div className="summary-value">{formatNumber(item.count)}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function RawDistribution({ items }: { items: Array<{ key: string; count: number }> }) {
  return (
    <code>
      {items.map((item) => `${item.key}=${item.count}`).join(' · ') || '—'}
    </code>
  );
}

export function SystemHealthPanel({
  health,
  system,
  service,
  storage,
  pack,
  events,
}: {
  health: AsyncData<HealthResponse>;
  system: AsyncData<SystemStatus>;
  service: StatusPresentation;
  storage: StatusPresentation;
  pack: StatusPresentation;
  events: StatusPresentation;
}) {
  return (
    <Panel
      title="系统健康"
      subtitle="服务、存储、规则数据与事件服务状态"
      action={<Tag tone={service.tone}>{service.label}</Tag>}
    >
      {health.loading && system.loading && (
        <LoadingBlock rows={5} label="正在加载系统状态" />
      )}
      {Boolean(health.error) && (
        <div className="panel-body">
          <ErrorState error={health.error} onRetry={health.reload} />
        </div>
      )}
      {Boolean(system.error) && !health.error && (
        <div className="panel-body">
          <ErrorState error={system.error} onRetry={system.reload} />
        </div>
      )}
      {(health.data || system.data) && (
        <div className="panel-body stack gap-14">
          <dl className="kv">
            <KvRow label="服务状态">
              <Tag tone={service.tone}>{service.label}</Tag>
            </KvRow>
            <KvRow label="运行时长">
              {system.data ? formatUptime(system.data.uptime_seconds) : '未知'}
            </KvRow>
            <KvRow label="版本">{system.data?.version || '未知'}</KvRow>
            <KvRow label="控制存储">
              {storage.label}
            </KvRow>
            <KvRow label="规则数据">
              {pack.label}
            </KvRow>
            <KvRow label="事件服务">
              {events.label}
            </KvRow>
            {(system.data?.time || health.data?.time) && (
              <KvRow label="状态时间">
                {formatDateTime(system.data?.time ?? health.data?.time ?? '')}
              </KvRow>
            )}
          </dl>
          <AdvancedDetails>
            <dl className="kv">
              {health.data && (
                <>
                  <KvRow label="服务名称"><span className="mono">{health.data.service}</span></KvRow>
                  <KvRow label="服务角色"><span className="mono">{health.data.role}</span></KvRow>
                  <KvRow label="健康原始状态"><span className="mono">{health.data.status}</span></KvRow>
                  <KvRow label="健康检查时间"><span className="mono">{health.data.time}</span></KvRow>
                </>
              )}
              {system.data && (
                <>
                  <KvRow label="总体原始状态"><span className="mono">{system.data.status}</span></KvRow>
                  <KvRow label="存储类型"><span className="mono">{system.data.storage.driver}</span></KvRow>
                  <KvRow label="存储原始状态"><span className="mono">{system.data.storage.status}</span></KvRow>
                  <KvRow label="日志模式"><span className="mono">{system.data.storage.journal_mode}</span></KvRow>
                  <KvRow label="规则格式版本"><span className="mono">v{system.data.pack.format_version}</span></KvRow>
                  <KvRow label="规则原始状态"><span className="mono">{system.data.pack.status}</span></KvRow>
                  {system.data.events && (
                    <>
                      <KvRow label="事件原始状态"><span className="mono">{system.data.events.status}</span></KvRow>
                      <KvRow label="事件服务说明"><span>{system.data.events.detail}</span></KvRow>
                    </>
                  )}
                </>
              )}
            </dl>
          </AdvancedDetails>
        </div>
      )}
    </Panel>
  );
}

export function SitesSummaryPanel({ sites }: { sites: AsyncData<Site[]> }) {
  return (
    <Panel
      title="防护站点"
      subtitle="当前已配置的站点"
      action={<Link className="button small ghost" to="/sites">管理站点 <ArrowRight size={14} /></Link>}
    >
      {sites.loading && <LoadingBlock rows={4} label="正在加载站点" />}
      {Boolean(sites.error) && (
        <div className="panel-body">
          <ErrorState error={sites.error} onRetry={sites.reload} />
        </div>
      )}
      {sites.data && sites.data.length === 0 && (
        <EmptyState
          title="还没有防护站点"
          description="先添加监听器，再创建防护站点；保存配置后立即生效。"
          action={<Link className="button primary" to="/sites">创建站点</Link>}
        />
      )}
      {sites.data && sites.data.length > 0 && (
        <div className="summary-list panel-list">
          {sites.data.slice(0, 6).map((site) => (
            <div className="summary-row" key={site.id}>
              <div className="summary-label">
                <span className="summary-icon"><Globe2 size={14} /></span>
                <div>
                  <strong>{site.name}</strong>
                </div>
              </div>
              <div className="summary-value">
                <ModeTag mode={site.mode} />
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}

export function EventStatsPanel({
  stats,
  familyItems,
  stageItems,
  topRuleItems,
}: {
  stats: AsyncData<EventStats>;
  familyItems: Array<{ key: string; label: string; count: number }>;
  stageItems: Array<{ key: string; label: string; count: number }>;
  topRuleItems: Array<{ key: string; label: string; count: number }>;
}) {
  return (
    <Panel
      title="攻击事件概览"
      subtitle="已记录的攻击与拦截情况"
      action={(
        <button
          type="button"
          className="button small"
          onClick={() => stats.reload()}
          disabled={stats.loading}
        >
          <RefreshCw size={14} /> 刷新
        </button>
      )}
    >
      {stats.loading && <LoadingBlock rows={5} label="正在加载事件概览" />}
      {Boolean(stats.error) && (
        <div className="panel-body">
          <ResourceProblem error={stats.error} onReload={stats.reload} reloadLabel="重试" />
        </div>
      )}
      {stats.data && (
        <div className="panel-body stack gap-14">
          <div className="toolbar-meta">
            统计时间：{formatDateTime(stats.data.from)} — {formatDateTime(stats.data.to)}
            {' '}· {bucketLabel(stats.data.bucket)}
          </div>
          <dl className="kv">
            <KvRow label="事件总数">
              <span>{formatNumber(stats.data.total_events)}</span>
            </KvRow>
            <KvRow label="已阻断">
              <span>{formatNumber(stats.data.blocked)}</span>
            </KvRow>
            <KvRow label="仅观察">
              <span>{formatNumber(stats.data.observed)}</span>
            </KvRow>
            <KvRow label="已允许">
              <span>{formatNumber(stats.data.allowed)}</span>
            </KvRow>
            <KvRow label="本应阻断">
              <span>{formatNumber(stats.data.would_block)}</span>
            </KvRow>
          </dl>
          <InlineNote tone="info">
            数据来自已记录的攻击事件，不是全部访问流量。
          </InlineNote>
          <div className="stack gap-14">
            <SectionHeading>事件趋势</SectionHeading>
            <EventTrendTable stats={stats.data} />
          </div>
          <div className="form-grid">
            <EventCountSummary title="攻击类型分布" items={familyItems} />
            <EventCountSummary title="检测阶段分布" items={stageItems} />
          </div>
          {topRuleItems.length > 0 && (
            <EventCountSummary title="高频命中规则" items={topRuleItems} />
          )}
          <AdvancedDetails>
            <div className="stack gap-10">
              <dl className="kv">
                <KvRow label="统计来源">
                  <span className="mono">{stats.data.metric_source || 'stored_waf_events'}</span>
                </KvRow>
                <KvRow label="统计口径">
                  <span>{stats.data.notice || '统计来自已存储事件，非全部访问流量。'}</span>
                </KvRow>
                <KvRow label="时间桶类型"><span className="mono">{stats.data.bucket}</span></KvRow>
                <KvRow label="完整流量指标">
                  <span>请在监控系统中查看 <code>/__waf/metrics</code>。</span>
                </KvRow>
              </dl>
              <dl className="kv">
                <KvRow label="原始类型分布">
                  <RawDistribution items={stats.data.by_family} />
                </KvRow>
                <KvRow label="原始阶段分布">
                  <RawDistribution items={stats.data.by_stage} />
                </KvRow>
                <KvRow label="原始规则命中">
                  <RawDistribution items={stats.data.top_rules} />
                </KvRow>
              </dl>
            </div>
          </AdvancedDetails>
        </div>
      )}
    </Panel>
  );
}

export function DeployerSummaryPanel({
  system,
  deployer,
}: {
  system: AsyncData<SystemStatus>;
  deployer: StatusPresentation;
}) {
  const drift = system.data?.deployer.drift;
  return (
    <Panel
      title="本地部署器"
      subtitle="配置生效与运行状态同步"
      action={<Database size={16} aria-hidden="true" />}
    >
      {system.loading && <LoadingBlock rows={4} label="正在加载部署器状态" />}
      {Boolean(system.error) && (
        <div className="panel-body">
          <ErrorState error={system.error} onRetry={system.reload} />
        </div>
      )}
      {system.data && (
        <div className="panel-body stack gap-14">
          <dl className="kv">
            <KvRow label="部署器状态">
              <Tag tone={deployer.tone}>{deployer.label}</Tag>
            </KvRow>
            <KvRow label="正在应用">
              <span>{system.data.deployer.applying ? '是' : '否'}</span>
            </KvRow>
            <KvRow label="同步状态">
              {drift ? (
                <div>
                  <Tag tone={deployerDriftTone(drift.state)}>
                    {deployerDriftLabel(drift.state)}
                  </Tag>
                  <div className="micro muted">
                    {deployerDriftHint(drift.state)}
                  </div>
                </div>
              ) : (
                <span>状态未知：服务未提供同步状态</span>
              )}
            </KvRow>
          </dl>
          <AdvancedDetails>
            <dl className="kv">
              <KvRow label="传输方式">
                <span className="mono">{system.data.deployer.transport || '—'}</span>
              </KvRow>
              <KvRow label="原始状态">
                <span className="mono">{system.data.deployer.status || '—'}</span>
              </KvRow>
              {system.data.deployer.detail && (
                <KvRow label="服务返回说明"><span>{system.data.deployer.detail}</span></KvRow>
              )}
              {drift && (
                <>
                  <KvRow label="同步状态原始值">
                    <span className="mono">{drift.state || '未上报'}</span>
                  </KvRow>
                  <KvRow label="同步详情">
                    <span>{drift.detail || '未返回'}</span>
                  </KvRow>
                </>
              )}
            </dl>
          </AdvancedDetails>
        </div>
      )}
    </Panel>
  );
}
