import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe2,
  Info,
  PackageCheck,
  RefreshCw,
  RotateCw,
  ShieldCheck,
} from 'lucide-react';
import type {
  EventStats,
  RuleCatalog,
  RuleFeedStatus,
  Site,
  SystemStatus,
  TrafficStats,
} from '../../api/types';
import { deployerDriftLabel } from '../../lib/deployerDrift';
import { formatDateTime, formatNumber } from '../../lib/format';
import {
  OVERVIEW_RANGE_OPTIONS,
  eventDelta,
  formatClockLabel,
  formatSharePercent,
  summarizeSites,
  type OverviewAttentionItem,
  type OverviewRange,
  type RuleFeedSummary,
} from '../../lib/overviewPresentation';
import { AdvancedDetails, InlineNote, KvRow, SectionHeading } from '../ui';
import { MiniSegmentedBar } from './OverviewCharts';

function KpiCard({
  icon,
  title,
  value,
  foot,
  to,
  children,
}: {
  icon: ReactNode;
  title: string;
  value: string;
  foot: ReactNode;
  to?: string;
  children?: ReactNode;
}) {
  const body = (
    <>
      <div className="metric-head">{icon}<span>{title}</span></div>
      <div className="metric-value">{value}</div>
      <div className="metric-foot">{foot}</div>
      {children}
    </>
  );
  return to ? (
    <Link className="metric overview-kpi" to={to}>
      {body}
    </Link>
  ) : (
    <div className="metric overview-kpi">{body}</div>
  );
}

export function OverviewHeader({
  range,
  onRangeChange,
  onRefresh,
  refreshing,
  updatedAt,
  summary,
}: {
  range: OverviewRange;
  onRangeChange: (range: OverviewRange) => void;
  onRefresh: () => void;
  refreshing: boolean;
  updatedAt: string | null;
  summary: string;
}) {
  return (
    <div className="page-head overview-head">
      <div>
        <p className="eyebrow">运行概览</p>
        <h1 className="page-title">总览</h1>
        <p className="page-subtitle">
          确认防护状态、真实请求与拦截趋势，以及需要处理的配置风险。
        </p>
        <p className="overview-summary">{summary}</p>
      </div>
      <div className="actions overview-actions">
        <div className="segmented-range" role="group" aria-label="统计时间范围">
          {OVERVIEW_RANGE_OPTIONS.map((option) => (
            <button
              key={option.value}
              type="button"
              className={`segmented-option ${range === option.value ? 'active' : ''}`}
              aria-pressed={range === option.value}
              onClick={() => onRangeChange(option.value)}
            >
              {option.shortLabel}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="button"
          onClick={onRefresh}
          disabled={refreshing}
        >
          <RefreshCw size={15} className={refreshing ? 'spin' : undefined} aria-hidden="true" />
          {refreshing ? '刷新中…' : '刷新'}
        </button>
        <Link className="button" to="/system">系统状态</Link>
        <Link className="button primary" to="/sites"><Globe2 size={15} /> 防护站点</Link>
        {updatedAt && (
          <span className="toolbar-meta overview-updated" title={formatDateTime(updatedAt)}>
            更新于 {formatClockLabel(updatedAt)}
          </span>
        )}
      </div>
    </div>
  );
}

function severityIcon(severity: OverviewAttentionItem['severity']) {
  if (severity === 'info') return <Info size={16} aria-hidden="true" />;
  return <AlertTriangle size={16} aria-hidden="true" />;
}

export function AttentionList({
  items,
  loading,
  incomplete,
  onRefresh,
}: {
  items: OverviewAttentionItem[];
  loading: boolean;
  incomplete: boolean;
  onRefresh: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  if (loading && items.length === 0 && !incomplete) return null;
  if (items.length === 0 && !incomplete) {
    return (
      <div className="overview-clear" role="status">
        <CheckCircle2 size={16} aria-hidden="true" />
        当前未发现需要处理的配置风险
      </div>
    );
  }
  const visible = expanded ? items : items.slice(0, 4);
  return (
    <section className="attention-section" aria-label="需要关注">
      <div className="attention-head">
        <SectionHeading>
          需要关注
          {items.length > 0 && <span className="attention-count">{items.length}</span>}
        </SectionHeading>
        {items.length > 4 && (
          <button
            type="button"
            className="button small ghost"
            onClick={() => setExpanded((value) => !value)}
            aria-expanded={expanded}
          >
            {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
            {expanded ? '收起' : `展开全部 ${items.length} 项`}
          </button>
        )}
      </div>
      {visible.length > 0 && (
        <ul className="attention-list">
          {visible.map((item) => (
            <li key={item.code} className={`attention-item attention-${item.severity}`}>
              <span className="attention-icon" aria-hidden="true">{severityIcon(item.severity)}</span>
              <div className="attention-copy">
                <strong>{item.title}</strong>
                {item.detail && <span>{item.detail}</span>}
              </div>
              {item.to && (
                <Link className="attention-link" to={item.to}>
                  查看详情 <ArrowRight size={13} aria-hidden="true" />
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
      {incomplete && (
        <InlineNote tone="warn">
          <span className="attention-partial">
            部分状态暂不可用，无法完成完整检查。
            <button type="button" className="button small" onClick={onRefresh}>
              <RotateCw size={13} /> 刷新重试
            </button>
          </span>
        </InlineNote>
      )}
    </section>
  );
}

export function OverviewKpis({
  serviceLabel,
  system,
  systemError,
  healthError,
  sites,
  sitesError,
  eventStats,
  eventStatsError,
  trafficStats,
  trafficStatsError,
  rulesError,
  ruleFeedError,
  ruleSummary,
}: {
  serviceLabel: string;
  system?: SystemStatus;
  systemError?: unknown;
  healthError?: unknown;
  sites?: Site[];
  sitesError?: unknown;
  eventStats?: EventStats;
  eventStatsError?: unknown;
  trafficStats?: TrafficStats;
  trafficStatsError?: unknown;
  rulesError?: unknown;
  ruleFeedError?: unknown;
  ruleSummary?: RuleFeedSummary;
}) {
  const sitesSummary = sites ? summarizeSites(sites) : undefined;
  const drift = system?.deployer?.drift?.state;
  const driftLabel = drift ? `配置${deployerDriftLabel(drift)}` : '配置同步待确认';
  const systemFoot = systemError || healthError
    ? '状态读取失败'
    : system
      ? `${driftLabel} · ${system.version ? `v${system.version}` : '版本未知'}`
      : '等待状态';

  const siteFoot = sitesError
    ? '读取失败'
    : !sites
      ? '等待站点状态'
      : sitesSummary && sitesSummary.total > 0
        ? `阻断防护 ${formatNumber(sitesSummary.enforce)} · 仅观察 ${formatNumber(sitesSummary.observe)}`
        : '尚未配置站点';
  const siteBar = sitesSummary && sitesSummary.total > 0 ? (
    <MiniSegmentedBar
      segments={[
        { key: 'enforce', label: '阻断防护', value: sitesSummary.enforce, color: 'var(--ok)' },
        { key: 'observe', label: '仅观察', value: sitesSummary.observe, color: 'var(--chart-observed)' },
        { key: 'other', label: '其他', value: sitesSummary.other, color: 'var(--chart-neutral)' },
      ]}
    />
  ) : null;

  const trafficSampledBuckets = trafficStats
    ? trafficStats.buckets.filter((bucket) => bucket.samples > 0).length
    : 0;
  const trafficBucketCount = trafficStats?.buckets.length ?? 0;
  const trafficDelta = trafficStats && trafficStats.previous.samples > 0
    ? eventDelta(trafficStats.total_requests, trafficStats.previous.total_requests)
    : null;
  let trafficFoot: ReactNode = '等待流量采样';
  if (trafficStatsError) {
    trafficFoot = '采样统计暂不可用';
  } else if (trafficStats) {
    if (trafficStats.samples === 0) {
      trafficFoot = trafficStats.sampler.status === 'degraded'
        ? '采样异常，暂无可统计数据'
        : '尚无可统计数据（等待采样）';
    } else {
      trafficFoot = (
        <>
          <span>{trafficDelta ? trafficDelta.text : '上期无采样'}</span>
          <span> · 采样覆盖 {formatNumber(trafficSampledBuckets)}/{formatNumber(trafficBucketCount)} 时段</span>
        </>
      );
    }
  }
  const trafficValue = trafficStats && trafficStats.samples > 0
    ? formatNumber(trafficStats.total_requests)
    : '—';
  const blockRateValue = trafficStats && trafficStats.total_requests > 0
    ? formatSharePercent(trafficStats.blocked, trafficStats.total_requests)
    : '—';
  const blockRateFoot = trafficStatsError
    ? '采样统计暂不可用'
    : trafficStats
      ? trafficStats.total_requests > 0
        ? `已阻断 ${formatNumber(trafficStats.blocked)} · 仅观察 ${formatNumber(trafficStats.observed)}`
        : trafficStats.samples > 0 ? '当前时间范围无请求' : '暂无采样数据'
      : '等待流量采样';

  const eventDeltaValue = eventStats
    ? eventDelta(eventStats.total_events, eventStats.previous?.total_events)
    : null;
  const eventFoot = eventStatsError
    ? '事件统计暂不可用'
    : eventStats
      ? (
        <>
          <span>{eventDeltaValue?.text ?? '上期数据不可用'}</span>
          <span> · 仅观察 {formatNumber(eventStats.observed)}</span>
        </>
      )
      : '等待事件统计';

  let ruleValue = '—';
  if (ruleSummary && ruleSummary.ruleCount !== null) {
    ruleValue = ruleSummary.ruleCount === 0 ? '未加载' : `${formatNumber(ruleSummary.ruleCount)} 条`;
  }
  let ruleFoot: ReactNode = '等待规则状态';
  if (ruleFeedError && rulesError) {
    ruleFoot = '规则状态暂不可用';
  } else if (ruleFeedError) {
    ruleFoot = '规则更新状态暂不可用';
  } else if (rulesError) {
    ruleFoot = '规则目录暂不可用';
  } else if (ruleSummary) {
    ruleFoot = `${ruleSummary.stateLabel} · ${ruleSummary.lastCheckLabel}`;
  }

  return (
    <div className="kpi-grid" role="group" aria-label="系统关键指标">
      <KpiCard
        icon={<ShieldCheck size={14} />}
        title="系统健康"
        value={serviceLabel}
        foot={systemFoot}
        to="/system"
      />
      <KpiCard
        icon={<Globe2 size={14} />}
        title="防护站点"
        value={sites ? formatNumber(sitesSummary?.total ?? 0) : '—'}
        foot={siteFoot}
        to="/sites"
      >
        {siteBar}
      </KpiCard>
      <KpiCard
        icon={<ActivityIcon />}
        title="请求总数"
        value={trafficValue}
        foot={trafficFoot}
      />
      <KpiCard
        icon={<ShieldCheck size={14} />}
        title="拦截率"
        value={blockRateValue}
        foot={blockRateFoot}
      />
      <KpiCard
        icon={<AlertTriangle size={14} />}
        title="攻击事件"
        value={eventStats ? formatNumber(eventStats.total_events) : '—'}
        foot={eventFoot}
        to={eventStats
          ? `/events?${new URLSearchParams({ from: eventStats.from, to: eventStats.to }).toString()}`
          : '/events'}
      />
      <KpiCard
        icon={<PackageCheck size={14} />}
        title="规则更新"
        value={ruleValue}
        foot={ruleFoot}
        to="/rule-feed"
      />
    </div>
  );
}

function ActivityIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M3 12h4l3 8 4-16 3 8h4" />
    </svg>
  );
}

function RawCounts({ items }: { items: Array<{ key: string; count: number }> }) {
  if (items.length === 0) return <span>—</span>;
  return (
    <code>
      {items.map((item) => `${item.key || '(empty)'}=${item.count}`).join(' · ')}
    </code>
  );
}

function RawSiteCounts({
  items,
}: {
  items: Array<{
    key: string;
    total: number;
    blocked: number;
    observed: number;
    allowed: number;
    would_block: number;
  }>;
}) {
  if (items.length === 0) return <span>—</span>;
  return (
    <code>
      {items
        .map((item) =>
          `${item.key}=${item.total}(blocked=${item.blocked},observed=${item.observed},allowed=${item.allowed},would_block=${item.would_block})`)
        .join(' · ')}
    </code>
  );
}

export function OverviewTechnicalDetails({
  system,
  eventStats,
  trafficStats,
  ruleFeed,
  rules,
}: {
  system?: SystemStatus;
  eventStats?: EventStats;
  trafficStats?: TrafficStats;
  ruleFeed?: RuleFeedStatus;
  rules?: RuleCatalog;
}) {
  return (
    <div className="overview-technical">
      <AdvancedDetails summary="技术详情与统计口径">
        <div className="stack gap-14">
          <div className="stack gap-8">
            <SectionHeading>系统与部署</SectionHeading>
            <dl className="kv">
              <KvRow label="服务">
                <span className="mono">
                  {system ? `${system.service}/${system.role} v${system.version}` : '—'}
                </span>
              </KvRow>
              <KvRow label="原始状态">
                <span className="mono">
                  {system ? `${system.status} · 运行 ${formatDateTime(system.time)}` : '—'}
                </span>
              </KvRow>
              <KvRow label="控制存储">
                <span className="mono">
                  {system ? `${system.storage?.driver || '—'} ${system.storage?.status || '—'} (${system.storage?.journal_mode || '—'})` : '—'}
                </span>
              </KvRow>
              <KvRow label="规则数据">
                <span className="mono">
                  {system ? `v${system.pack?.format_version ?? '—'} ${system.pack?.status || '—'}` : '—'}
                </span>
              </KvRow>
              <KvRow label="事件服务">
                <span className="mono">
                  {system ? `${system.events?.status || '—'}${system.events?.detail ? ` · ${system.events.detail}` : ''}` : '—'}
                </span>
              </KvRow>
              <KvRow label="部署器">
                <span className="mono">
                  {system
                    ? `${system.deployer?.transport || '—'} ${system.deployer?.status || '—'} · drift=${system.deployer?.drift?.state || '未上报'}${system.deployer?.drift?.detail ? ` (${system.deployer.drift.detail})` : ''}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="安全与审计">
                <span className="mono">
                  {system
                    ? `auth=${system.auth ? (system.auth.enabled ? 'enabled' : 'disabled') : 'unknown'} audit=${system.audit?.status || '—'} certificates=${system.certificates?.status || '—'}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="日志外发">
                <span className="mono">
                  {system
                    ? `${system.syslog?.status || '未知'} · enabled=${String(system.syslog?.enabled ?? false)} connected=${String(system.syslog?.connected ?? false)} dropped=${system.syslog?.dropped ?? 0}`
                    : '—'}
                </span>
              </KvRow>
            </dl>
          </div>

          <div className="stack gap-8">
            <SectionHeading>流量采样口径</SectionHeading>
            <dl className="kv">
              <KvRow label="指标来源">
                <span className="mono">{trafficStats ? `${trafficStats.metric_source} · ${trafficStats.bucket}` : '—'}</span>
              </KvRow>
              <KvRow label="统计口径">
                <span>{trafficStats?.notice || '尚未读取流量统计。'}</span>
              </KvRow>
              <KvRow label="采样状态">
                <span className="mono">
                  {trafficStats
                    ? `${trafficStats.sampler.status} · 间隔 ${trafficStats.sampler.interval_seconds}s · 保留 ${trafficStats.sampler.retention_seconds}s · failures=${trafficStats.sampler.consecutive_failures}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="采样时间">
                <span className="mono">
                  {trafficStats
                    ? `first=${trafficStats.sampler.first_success_at || '—'} last=${trafficStats.sampler.last_success_at || '—'} attempted=${trafficStats.sampler.last_sample_at || '—'}`
                    : '—'}
                </span>
              </KvRow>
              {trafficStats?.sampler.last_error && (
                <KvRow label="最近采样错误">
                  <code>{trafficStats.sampler.last_error}</code>
                </KvRow>
              )}
              {trafficStats && (
                <>
                  <KvRow label="当前窗口">
                    <span className="mono">
                      {trafficStats.from} — {trafficStats.to} · requests={trafficStats.total_requests} blocked={trafficStats.blocked} observed={trafficStats.observed} allowed={trafficStats.allowed} samples={trafficStats.samples}
                    </span>
                  </KvRow>
                  <KvRow label="上一窗口">
                    <span className="mono">
                      {trafficStats.previous.from} — {trafficStats.previous.to} · requests={trafficStats.previous.total_requests} blocked={trafficStats.previous.blocked} samples={trafficStats.previous.samples}
                    </span>
                  </KvRow>
                </>
              )}
            </dl>
          </div>

          <div className="stack gap-8">
            <SectionHeading>事件统计口径</SectionHeading>
            <dl className="kv">
              <KvRow label="统计来源">
                <span className="mono">{eventStats?.metric_source || 'stored_waf_events'}</span>
              </KvRow>
              <KvRow label="统计口径">
                <span>{eventStats?.notice || '统计来自已存储事件，非全部访问流量。'}</span>
              </KvRow>
              <KvRow label="当前窗口">
                <span className="mono">
                  {eventStats
                    ? `${eventStats.from} — ${eventStats.to} · bucket=${eventStats.bucket} would_block=${eventStats.would_block}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="上一窗口">
                <span className="mono">
                  {eventStats?.previous
                    ? `${eventStats.previous.from} — ${eventStats.previous.to} · total=${eventStats.previous.total_events} blocked=${eventStats.previous.blocked} observed=${eventStats.previous.observed} allowed=${eventStats.previous.allowed}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="原始类型分布"><RawCounts items={eventStats?.by_family ?? []} /></KvRow>
              <KvRow label="原始阶段分布"><RawCounts items={eventStats?.by_stage ?? []} /></KvRow>
              <KvRow label="原始规则命中"><RawCounts items={eventStats?.top_rules ?? []} /></KvRow>
              <KvRow label="原始站点分布"><RawSiteCounts items={eventStats?.by_site ?? []} /></KvRow>
            </dl>
          </div>

          <div className="stack gap-8">
            <SectionHeading>规则更新</SectionHeading>
            <dl className="kv">
              <KvRow label="规则目录">
                <span className="mono">
                  {rules
                    ? `vuln=${rules.vuln?.length ?? 0} common=${rules.common?.length ?? 0} families=${rules.families?.length ?? 0}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="规则源状态">
                <span className="mono">
                  {ruleFeed
                    ? `source=${ruleFeed.source || '—'} channel=${ruleFeed.channel || '—'} sequence=${ruleFeed.active_sequence}/${ruleFeed.current_sequence} configured=${String(ruleFeed.configured)} public_key=${String(ruleFeed.public_key_configured)}`
                    : '—'}
                </span>
              </KvRow>
              <KvRow label="检查与版本">
                <span className="mono">
                  {ruleFeed
                    ? `last_check=${ruleFeed.last_check_at || '—'} last_status=${ruleFeed.last_status || '—'} ruleset=${ruleFeed.current_ruleset_version || '—'} history=${ruleFeed.history?.length ?? 0}`
                    : '—'}
                </span>
              </KvRow>
              {ruleFeed?.last_error && (
                <KvRow label="最近规则错误"><code>{ruleFeed.last_error}</code></KvRow>
              )}
            </dl>
          </div>
        </div>
      </AdvancedDetails>
    </div>
  );
}
