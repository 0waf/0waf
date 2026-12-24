import { Link } from 'react-router-dom';
import { ArrowRight, RefreshCw } from 'lucide-react';
import type {
  ActiveBanList,
  Certificate,
  EventStats,
  RuleCatalog,
  Site,
  SystemStatus,
  TrafficStats,
} from '../../api/types';
import type { AsyncData } from '../../hooks/useAsyncData';
import { formatNumber, formatShortDateTime } from '../../lib/format';
import {
  EVENT_CHART_SERIES,
  TRAFFIC_CHART_SERIES,
  buildEventChartRows,
  buildEventFamilyItems,
  buildEventStageItems,
  buildEventsOverviewUrl,
  buildSiteAttackRows,
  buildTopRuleItems,
  buildTrafficChartRows,
  formatCertificateDeadline,
  summarizeBans,
  summarizeCertificates,
  summarizeSites,
  type OverviewWindow,
  type RuleFeedSummary,
} from '../../lib/overviewPresentation';
import {
  EmptyState,
  InlineNote,
  LoadingBlock,
  ModeTag,
  Panel,
  SectionHeading,
  Tag,
} from '../ui';
import { ResourceProblem } from '../ResourceProblem';
import {
  DonutChart,
  HorizontalBarList,
  MiniSegmentedBar,
  SegmentedBar,
  StackedBarChart,
} from './OverviewCharts';

function PanelLoading({ label }: { label: string }) {
  return (
    <div className="panel-body">
      <LoadingBlock rows={5} label={label} />
    </div>
  );
}
function PanelError({
  error,
  onReload,
}: {
  error: unknown;
  onReload: () => void;
}) {
  return (
    <div className="panel-body">
      <ResourceProblem error={error} onReload={onReload} reloadLabel="重试" />
    </div>
  );
}

function TrafficStatusLine({ traffic }: { traffic: TrafficStats }) {
  const state = traffic.sampler.status === 'ok'
    ? '采样正常'
    : traffic.sampler.status === 'degraded'
      ? '采样异常'
      : '等待首次采样';
  return (
    <div className="chart-meta">
      <span>采样状态：{state}</span>
      {traffic.sampler.last_success_at && (
        <span>最近成功：{formatShortDateTime(traffic.sampler.last_success_at)}</span>
      )}
      <span>约每 {traffic.sampler.interval_seconds} 秒采样</span>
    </div>
  );
}

export function TrafficTrendPanel({
  traffic,
  rangeWindow,
}: {
  traffic: AsyncData<TrafficStats>;
  rangeWindow: OverviewWindow;
}) {
  const data = traffic.data;
  const actionUrl = buildEventsOverviewUrl({
    from: data?.from ?? rangeWindow.from,
    to: data?.to ?? rangeWindow.to,
  });
  return (
    <Panel
      title="请求与拦截趋势"
      subtitle={`${rangeWindow.label}真实请求 • 按最终处置动作堆叠`}
      action={<Link className="button small ghost" to={actionUrl}>查看攻击日志 <ArrowRight size={13} /></Link>}
      className="chart-panel"
    >
      {traffic.loading && !data && <PanelLoading label="正在加载请求流量趋势" />}
      {Boolean(traffic.error) && !data && (
        <PanelError error={traffic.error} onReload={traffic.reload} />
      )}
      {data && (
        <div className="panel-body stack gap-10">
          <TrafficStatusLine traffic={data} />
          {data.sampler.status === 'degraded' && (
            <InlineNote tone="warn">
              最近一次流量采样失败，图表可能缺失部分时段；已记录的采样数据仍然展示。
            </InlineNote>
          )}
          {data.samples === 0 ? (
            <div className="chart-empty">
              {data.sampler.status === 'degraded'
                ? '流量采样暂不可用，请稍后重试。'
                : '流量采样正在初始化，首次采样完成后显示真实请求趋势。'}
            </div>
          ) : (
            <StackedBarChart
              rows={buildTrafficChartRows(data)}
              series={TRAFFIC_CHART_SERIES}
              ariaLabel={`${rangeWindow.label}请求与拦截趋势：总请求 ${formatNumber(data.total_requests)}，已阻断 ${formatNumber(data.blocked)}，仅观察 ${formatNumber(data.observed)}，已放行 ${formatNumber(data.allowed)}`}
              tableCaption="请求流量数据表"
              emptyMessage="所选时间范围内没有请求记录"
              showSamples
              footnote={(
                <>
                  数据来自本机数据面真实请求计数（按分钟聚合，空白柱表示该时段无采样，不代表 0 请求）。
                  采样计数在容器/NGINX 重启后会归零；趋势统计范围按 UTC 对齐。
                </>
              )}
            />
          )}
        </div>
      )}
    </Panel>
  );
}

export function TrafficCompositionPanel({
  traffic,
  rangeWindow,
}: {
  traffic: AsyncData<TrafficStats>;
  rangeWindow: OverviewWindow;
}) {
  const data = traffic.data;
  return (
    <Panel
      title="请求处置构成"
      subtitle="真实请求的最终动作占比"
      className="chart-panel"
    >
      {traffic.loading && !data && <PanelLoading label="正在加载请求处置构成" />}
      {Boolean(traffic.error) && !data && (
        <PanelError error={traffic.error} onReload={traffic.reload} />
      )}
      {data && (
        <div className="panel-body stack gap-10">
          {data.samples === 0 || data.total_requests === 0 ? (
            <div className="chart-empty">
              {data.samples === 0 ? '暂无流量采样数据' : '所选时间范围内没有请求记录'}
            </div>
          ) : (
            <DonutChart
              total={data.total_requests}
              centerLabel="请求"
              ariaLabel={`真实请求处置构成：总请求 ${formatNumber(data.total_requests)}，已阻断 ${formatNumber(data.blocked)}，仅观察 ${formatNumber(data.observed)}，已放行 ${formatNumber(data.allowed)}`}
              segments={[
                {
                  key: 'blocked',
                  label: '已阻断',
                  value: data.blocked,
                  color: 'var(--chart-blocked)',
                  to: buildEventsOverviewUrl({ from: data.from, to: data.to, action: 'block' }),
                },
                {
                  key: 'observed',
                  label: '仅观察',
                  value: data.observed,
                  color: 'var(--chart-observed)',
                  to: buildEventsOverviewUrl({ from: data.from, to: data.to, action: 'observe' }),
                },
                {
                  key: 'allowed',
                  label: '已放行',
                  value: data.allowed,
                  color: 'var(--chart-allowed)',
                  to: buildEventsOverviewUrl({ from: data.from, to: data.to, action: 'allow' }),
                },
              ]}
            />
          )}
          <div className="chart-note">
            已阻断 = 实际拦截请求；仅观察 = 命中但未强制阻断；已放行 = 正常放行请求。
            {rangeWindow.bucket === 'day' ? ' 按 UTC 日聚合。' : ' 按 UTC 小时聚合。'}
          </div>
        </div>
      )}
    </Panel>
  );
}

export function EventTrendPanel({
  stats,
  rangeWindow,
}: {
  stats: AsyncData<EventStats>;
  rangeWindow: OverviewWindow;
}) {
  const data = stats.data;
  const actionUrl = buildEventsOverviewUrl({
    from: data?.from ?? rangeWindow.from,
    to: data?.to ?? rangeWindow.to,
  });
  return (
    <Panel
      title="攻击事件趋势"
      subtitle={`${rangeWindow.label}已记录 WAF 事件 • 非全部访问流量`}
      action={(
        <div className="actions">
          <Link className="button small ghost" to={actionUrl}>查看事件 <ArrowRight size={13} /></Link>
          <button
            type="button"
            className="button small"
            onClick={() => stats.reload()}
            disabled={stats.loading}
          >
            <RefreshCw size={14} /> 刷新
          </button>
        </div>
      )}
      className="chart-panel"
    >
      {stats.loading && !data && <PanelLoading label="正在加载攻击事件趋势" />}
      {Boolean(stats.error) && !data && (
        <PanelError error={stats.error} onReload={stats.reload} />
      )}
      {data && (
        <div className="panel-body stack gap-10">
          <InlineNote tone="info">
            数据来自已记录的攻击事件，不是全部访问流量；仅观察表示命中但未实际阻断。
          </InlineNote>
          {data.total_events === 0 ? (
            <div className="chart-empty">所选时间范围内没有已记录的 WAF 事件。</div>
          ) : (
            <StackedBarChart
              rows={buildEventChartRows(data)}
              series={EVENT_CHART_SERIES}
              ariaLabel={`${rangeWindow.label}攻击事件趋势：共 ${formatNumber(data.total_events)} 起事件，已阻断 ${formatNumber(data.blocked)}，仅观察 ${formatNumber(data.observed)}，已允许 ${formatNumber(data.allowed)}`}
              tableCaption="攻击事件趋势数据表"
              emptyMessage="所选时间范围内没有已记录的 WAF 事件"
              footnote="按 UTC 时间桶统计；纵轴为事件数。悬停或查看数据表可读取每桶明细。"
            />
          )}
        </div>
      )}
    </Panel>
  );
}

export function StagePanel({ stats }: { stats: AsyncData<EventStats> }) {
  const data = stats.data;
  return (
    <Panel title="检测阶段分布" subtitle="攻击事件在检测链路中的处理阶段" className="chart-panel">
      {stats.loading && !data && <PanelLoading label="正在加载检测阶段分布" />}
      {Boolean(stats.error) && !data && (
        <PanelError error={stats.error} onReload={stats.reload} />
      )}
      {data && (() => {
        const items = buildEventStageItems(data).map((item) => ({
          key: item.key,
          label: item.label,
          count: item.count,
          share: item.share,
          to: item.key !== '__other__' && item.key
            ? buildEventsOverviewUrl({ from: data.from, to: data.to, stage: item.key })
            : undefined,
        }));
        return (
          <div className="panel-body">
            <HorizontalBarList
              items={items}
              total={data.total_events}
              widthMode="share"
              emptyMessage="所选时间范围内没有检测阶段统计"
              ariaLabel="检测阶段分布"
            />
          </div>
        );
      })()}
    </Panel>
  );
}

export function FamilyPanel({
  stats,
  rules,
  rulesError,
  onRetryRules,
}: {
  stats: AsyncData<EventStats>;
  rules?: RuleCatalog;
  rulesError?: unknown;
  onRetryRules?: () => void;
}) {
  const data = stats.data;
  return (
    <Panel title="攻击类型分布" subtitle="按已记录事件数量排序，点击查看对应日志" className="chart-panel">
      {stats.loading && !data && <PanelLoading label="正在加载攻击类型分布" />}
      {Boolean(stats.error) && !data && (
        <PanelError error={stats.error} onReload={stats.reload} />
      )}
      {data && (
        <div className="panel-body stack gap-8">
          {Boolean(rulesError) && (
            <InlineNote tone="warn">
              <span className="inline-with-action">
                规则名称暂不可用，继续显示事件统计。
                {onRetryRules && (
                  <button type="button" className="button small" onClick={onRetryRules}>
                    重试
                  </button>
                )}
              </span>
            </InlineNote>
          )}
          <HorizontalBarList
            items={buildEventFamilyItems(data, rules).map((item) => ({
              key: item.key,
              label: item.label,
              count: item.count,
              share: item.share,
              to: item.key !== '__other__' && item.key
                ? buildEventsOverviewUrl({ from: data.from, to: data.to, family: item.key })
                : undefined,
            }))}
            total={data.total_events}
            widthMode="share"
            emptyMessage="所选时间范围内没有攻击类型统计"
            ariaLabel="攻击类型分布"
          />
        </div>
      )}
    </Panel>
  );
}

export function TopRulesPanel({
  stats,
  rules,
  rulesError,
  onRetryRules,
}: {
  stats: AsyncData<EventStats>;
  rules?: RuleCatalog;
  rulesError?: unknown;
  onRetryRules?: () => void;
}) {
  const data = stats.data;
  return (
    <Panel title="高频命中规则" subtitle="仅统计带规则 ID 的命中事件，点击查看日志" className="chart-panel">
      {stats.loading && !data && <PanelLoading label="正在加载高频命中规则" />}
      {Boolean(stats.error) && !data && (
        <PanelError error={stats.error} onReload={stats.reload} />
      )}
      {data && (
        <div className="panel-body stack gap-8">
          {Boolean(rulesError) && (
            <InlineNote tone="warn">
              <span className="inline-with-action">
                规则名称暂不可用，原始规则 ID 见技术详情。
                {onRetryRules && (
                  <button type="button" className="button small" onClick={onRetryRules}>
                    重试
                  </button>
                )}
              </span>
            </InlineNote>
          )}
          <HorizontalBarList
            items={buildTopRuleItems(data, rules).map((item) => ({
              key: item.key,
              label: item.label,
              count: item.count,
              to: buildEventsOverviewUrl({ from: data.from, to: data.to, rule_id: item.key }),
            }))}
            total={data.total_events}
            widthMode="relative"
            emptyMessage="所选时间范围内没有命中规则的事件"
            ariaLabel="高频命中规则"
          />
        </div>
      )}
    </Panel>
  );
}

export function SiteProtectionPanel({
  sites,
  eventStats,
  rulesError,
}: {
  sites: AsyncData<Site[]>;
  eventStats: AsyncData<EventStats>;
  rulesError?: unknown;
}) {
  const siteData = sites.data;
  const statsData = eventStats.data;
  const summary = siteData ? summarizeSites(siteData) : undefined;
  const attackRows = statsData && siteData
    ? buildSiteAttackRows(statsData.by_site, siteData, 6)
    : [];
  return (
    <Panel
      title="站点防护态势"
      subtitle="站点模式与受攻击最多的站点"
      action={<Link className="button small ghost" to="/sites">管理站点 <ArrowRight size={13} /></Link>}
      className="chart-panel"
    >
      {sites.loading && !siteData && <PanelLoading label="正在加载站点防护态势" />}
      {Boolean(sites.error) && !siteData && (
        <PanelError error={sites.error} onReload={sites.reload} />
      )}
      {siteData && summary && (
        <div className="panel-body stack gap-12">
          {summary.total === 0 ? (
            <EmptyState
              title="还没有防护站点"
              description="创建监听器和防护站点后，这里会展示防护模式与站点事件分布。"
              action={<Link className="button primary small" to="/sites/new">创建站点</Link>}
            />
          ) : (
            <>
              <div className="stack gap-8">
                <SegmentedBar
                  ariaLabel={`站点模式：阻断防护 ${summary.enforce} 个，仅观察 ${summary.observe} 个${summary.other > 0 ? `，其他 ${summary.other} 个` : ''}`}
                  segments={[
                    { key: 'enforce', label: '阻断防护', value: summary.enforce, color: 'var(--ok)' },
                    { key: 'observe', label: '仅观察', value: summary.observe, color: 'var(--chart-observed)' },
                    { key: 'other', label: '其他', value: summary.other, color: 'var(--chart-neutral)' },
                  ]}
                />
                <div className="segment-legend">
                  <span><i style={{ background: 'var(--ok)' }} />阻断防护 {formatNumber(summary.enforce)}</span>
                  <span><i style={{ background: 'var(--chart-observed)' }} />仅观察 {formatNumber(summary.observe)}</span>
                  {summary.other > 0 && (
                    <span><i style={{ background: 'var(--chart-neutral)' }} />其他 {formatNumber(summary.other)}</span>
                  )}
                </div>
              </div>

              <div className="stack gap-8">
                <SectionHeading>受攻击最多的站点</SectionHeading>
                {eventStats.loading && !statsData && <LoadingBlock rows={4} label="正在加载站点事件分布" />}
                {Boolean(eventStats.error) && !statsData && (
                  <ResourceProblem error={eventStats.error} onReload={eventStats.reload} reloadLabel="重试" />
                )}
                {statsData && attackRows.length === 0 && (
                  <div className="empty-inline">所选时间范围内没有站点攻击事件</div>
                )}
                {statsData && !statsData.by_site && (
                  <div className="empty-inline">站点分布数据暂不可用</div>
                )}
                {statsData && attackRows.length > 0 && (
                  <div className="site-attack-list">
                    {attackRows.map((row) => {
                      const knownSite = row.mode !== 'unknown';
                      return (
                        <div className="site-attack-row" key={row.siteId}>
                          <div className="site-attack-head">
                            <span className="site-attack-name">
                              {knownSite ? (
                                <Link to={`/sites/${encodeURIComponent(row.siteId)}`}>{row.name}</Link>
                              ) : row.name}
                            </span>
                            <ModeTag mode={row.mode} />
                            <span className="site-attack-count">{formatNumber(row.total)} 起</span>
                          </div>
                          <Link
                            className="site-attack-bar"
                            to={buildEventsOverviewUrl({
                              from: statsData.from,
                              to: statsData.to,
                              site_id: row.siteId,
                            })}
                            aria-label={`${row.name}：${formatNumber(row.total)} 起攻击事件，已阻断 ${formatNumber(row.blocked)}，仅观察 ${formatNumber(row.observed)}，已允许 ${formatNumber(row.allowed)}。查看该站点攻击日志`}
                          >
                            <MiniSegmentedBar
                              segments={[
                                { key: 'blocked', label: '已阻断', value: row.blocked, color: 'var(--chart-blocked)' },
                                { key: 'observed', label: '仅观察', value: row.observed, color: 'var(--chart-observed)' },
                                { key: 'allowed', label: '已允许', value: row.allowed, color: 'var(--chart-allowed)' },
                              ]}
                            />
                          </Link>
                        </div>
                      );
                    })}
                  </div>
                )}
                {Boolean(rulesError) && (
                  <div className="micro muted">规则名称暂不可用，不影响站点事件统计。</div>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </Panel>
  );
}

export function ResourcePanel({
  certificates,
  bans,
  system,
  ruleSummary,
  ruleFeedError,
}: {
  certificates: AsyncData<Certificate[]>;
  bans: AsyncData<ActiveBanList>;
  system?: SystemStatus;
  ruleSummary?: RuleFeedSummary;
  ruleFeedError?: unknown;
}) {
  const certData = certificates.data;
  const certSummary = certData ? summarizeCertificates(certData) : undefined;
  const banSummary = bans.data ? summarizeBans(bans.data) : undefined;
  return (
    <Panel title="证书与资源" subtitle="证书到期、活跃封禁、规则同步与日志外发" className="chart-panel resource-panel">
      <div className="panel-body stack gap-16">
        <section className="resource-section" aria-label="证书到期">
          <div className="resource-head">
            <SectionHeading>证书到期</SectionHeading>
            <Link className="link-small" to="/certificates">管理证书</Link>
          </div>
          {certificates.loading && !certData && <LoadingBlock rows={3} label="正在加载证书到期状态" />}
          {Boolean(certificates.error) && !certData && (
            <ResourceProblem error={certificates.error} onReload={certificates.reload} reloadLabel="重试" />
          )}
          {certSummary && certSummary.total === 0 && (
            <div className="empty-inline">尚未导入证书</div>
          )}
          {certSummary && certSummary.total > 0 && (
            <div className="stack gap-8">
              <SegmentedBar
                ariaLabel={`证书：有效 ${certSummary.valid}，30 天内到期 ${certSummary.expiring}，已过期 ${certSummary.expired}，未生效 ${certSummary.notYetValid}`}
                segments={[
                  { key: 'valid', label: '有效', value: certSummary.valid, color: 'var(--ok)' },
                  { key: 'expiring', label: '30 天内到期', value: certSummary.expiring, color: 'var(--chart-observed)' },
                  { key: 'expired', label: '已过期', value: certSummary.expired, color: 'var(--chart-blocked)' },
                  { key: 'notYet', label: '未生效', value: certSummary.notYetValid, color: 'var(--chart-neutral)' },
                ]}
              />
              <div className="segment-legend">
                <span><i style={{ background: 'var(--ok)' }} />有效 {formatNumber(certSummary.valid)}</span>
                <span><i style={{ background: 'var(--chart-observed)' }} />30 天内到期 {formatNumber(certSummary.expiring)}</span>
                <span><i style={{ background: 'var(--chart-blocked)' }} />已过期 {formatNumber(certSummary.expired)}</span>
                {certSummary.notYetValid > 0 && (
                  <span><i style={{ background: 'var(--chart-neutral)' }} />未生效 {formatNumber(certSummary.notYetValid)}</span>
                )}
              </div>
              {certSummary.nearest.length > 0 && (
                <ul className="deadline-list">
                  {certSummary.nearest.map((item) => (
                    <li key={item.id}>
                      <span>{item.name}</span>
                      <Tag tone={item.state === 'expired' ? 'danger' : 'warn'}>
                        {formatCertificateDeadline(item)}
                      </Tag>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </section>

        <section className="resource-section" aria-label="活跃封禁">
          <div className="resource-head">
            <SectionHeading>活跃封禁</SectionHeading>
            <Link className="link-small" to="/bans">管理封禁</Link>
          </div>
          {bans.loading && !bans.data && <LoadingBlock rows={2} label="正在加载封禁状态" />}
          {Boolean(bans.error) && !bans.data && (
            <ResourceProblem error={bans.error} onReload={bans.reload} reloadLabel="重试" />
          )}
          {banSummary && (
            <div className="resource-line">
              {banSummary.total > 0 ? (
                <>
                  <strong>{formatNumber(banSummary.total)}</strong> 个活跃封禁
                  <span className="muted">（自动 {formatNumber(banSummary.auto)} · 手动 {formatNumber(banSummary.manual)}）</span>
                </>
              ) : '当前无活跃封禁'}
            </div>
          )}
        </section>

        <section className="resource-section" aria-label="规则同步">
          <div className="resource-head">
            <SectionHeading>规则同步</SectionHeading>
            <Link className="link-small" to="/rule-feed">管理规则</Link>
          </div>
          {Boolean(ruleFeedError) && (
            <div className="empty-inline">规则更新状态暂不可用</div>
          )}
          {!ruleFeedError && ruleSummary && (
            <div className="resource-line">
              <Tag tone={ruleSummary.stateTone}>{ruleSummary.stateLabel}</Tag>
              <span>
                {ruleSummary.ruleCount !== null ? `${formatNumber(ruleSummary.ruleCount)} 条` : '规则条数未知'}
                {' '}· {ruleSummary.sourceLabel}
                {ruleSummary.sequence > 0 ? ` · 序列 ${formatNumber(ruleSummary.sequence)}` : ''}
              </span>
              <div className="micro muted">
                最近检查：{ruleSummary.lastCheckLabel}
              </div>
            </div>
          )}
        </section>

        <section className="resource-section" aria-label="日志外发">
          <div className="resource-head">
            <SectionHeading>日志外发</SectionHeading>
            <Link className="link-small" to="/syslog">日志外发设置</Link>
          </div>
          <div className="resource-line">
            {!system ? '等待系统状态' : !system.syslog?.enabled ? '未启用' : (
              <>
                <Tag tone={system.syslog.status === 'ok' ? 'ok' : 'warn'}>
                  {system.syslog.status === 'ok' ? '正常' : '异常'}
                </Tag>
                {system.syslog.dropped > 0 && (
                  <span className="muted">已丢弃 {formatNumber(system.syslog.dropped)} 条</span>
                )}
              </>
            )}
          </div>
        </section>
      </div>
    </Panel>
  );
}
