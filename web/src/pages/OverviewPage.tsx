import { Link } from 'react-router-dom';
import {
  Activity,
  Globe2,
  Rocket,
  Server,
  ShieldCheck,
  Timer,
} from 'lucide-react';
import { useApiClient } from '../api/context';
import type { EventStatsCount } from '../api/types';
import { EmptyRulesBanner } from '../components/EmptyRulesBanner';
import {
  DeployerSummaryPanel,
  EventStatsPanel,
  SitesSummaryPanel,
  SystemHealthPanel,
} from '../components/OverviewPanels';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  deployerDriftLabel,
} from '../lib/deployerDrift';
import { eventFamilyLabel, eventStageLabel } from '../lib/events';
import { buildRuleCatalogIndex } from '../lib/eventLabels';
import { MetricCard } from '../components/ui';
import { formatNumber, formatUptime } from '../lib/format';
import {
  eventServiceFoot,
  eventServiceState,
  healthMetricFoot,
  overviewServiceState,
  statsMetricFoot,
  syncCardHint,
} from '../lib/overviewPresentation';
import {
  deployerState,
  packState,
  serviceState,
} from '../lib/systemPresentation';

export function OverviewPage() {
  const client = useApiClient();
  const health = useAsyncData('overview-health', () => client.getHealth());
  const system = useAsyncData('overview-system', () => client.getSystemStatus());
  const sites = useAsyncData('overview-sites', () => client.listSites());
  const stats = useAsyncData('overview-event-stats', () => client.getEventStats());
  const ruleCatalog = useAsyncData(
    'overview-rule-catalog',
    () => client.getRuleCatalog().catch(() => undefined),
  );

  const service = overviewServiceState(health, system);
  const driftState = system.data?.deployer?.drift?.state;
  const driftLabel = deployerDriftLabel(driftState);
  const eventService = eventServiceState(system.data?.events?.status);
  const storage = serviceState(system.data?.storage?.status);
  const pack = packState(system.data?.pack?.status);
  const deployer = deployerState(system.data?.deployer?.status);

  const catalog = ruleCatalog.data;
  const catalogFamilies = catalog?.families ?? [];
  const catalogNames = buildRuleCatalogIndex(catalog).rules;
  const familyItems = (stats.data?.by_family ?? []).map((item: EventStatsCount) => ({
    key: item.key,
    label: eventFamilyLabel(
      item.key,
      catalogFamilies.find((family) => family.id === item.key)?.name,
    ),
    count: item.count,
  }));
  const stageItems = (stats.data?.by_stage ?? []).map((item: EventStatsCount) => ({
    key: item.key,
    label: eventStageLabel(item.key),
    count: item.count,
  }));
  const topRuleItems = (stats.data?.top_rules ?? [])
    .map((item: EventStatsCount) => ({
      key: item.key,
      label: catalogNames.get(item.key)?.name ?? '',
      count: item.count,
    }))
    .filter((item) => item.label);

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">运行概览</p>
          <h1 className="page-title">总览</h1>
          <p className="page-subtitle">
            查看服务运行状态、防护站点、攻击事件和运行同步情况。
          </p>
        </div>
        <div className="actions">
          <Link className="button" to="/system"><Server size={15} /> 系统状态</Link>
          <Link className="button primary" to="/sites"><Globe2 size={15} /> 防护站点</Link>
        </div>
      </div>

      {catalog && catalog.vuln.length === 0 && <EmptyRulesBanner />}

      <div className="status-strip" role="group" aria-label="系统关键状态">
        <MetricCard
          icon={<ShieldCheck size={14} />}
          title="系统健康"
          value={service.label}
          foot={healthMetricFoot(health)}
        />
        <MetricCard
          icon={<Globe2 size={14} />}
          title="防护站点"
          value={sites.data ? formatNumber(sites.data.length) : '—'}
          foot={sites.error ? '读取失败' : '已配置站点'}
        />
        <MetricCard
          icon={<Activity size={14} />}
          title="攻击事件"
          value={stats.data ? formatNumber(stats.data.total_events) : '—'}
          foot={statsMetricFoot(stats)}
        />
        <MetricCard
          icon={<Timer size={14} />}
          title="运行时长"
          value={system.data ? formatUptime(system.data.uptime_seconds) : '—'}
          foot={system.data ? `版本 ${system.data.version || '未知'}` : '等待系统状态'}
          small
        />
        <MetricCard
          icon={<Rocket size={14} />}
          title="运行同步"
          value={driftLabel}
          foot={syncCardHint(driftState)}
          small
        />
        <MetricCard
          icon={<Server size={14} />}
          title="事件服务"
          value={eventService.presentation.label}
          foot={eventServiceFoot(eventService.ok, eventService.known)}
          small
        />
      </div>

      <div className="layout-main">
        <div className="stack">
          <SystemHealthPanel
            health={health}
            system={system}
            service={service}
            storage={storage}
            pack={pack}
            events={eventService.presentation}
          />
          <SitesSummaryPanel sites={sites} />
        </div>

        <div className="stack">
          <EventStatsPanel
            stats={stats}
            familyItems={familyItems}
            stageItems={stageItems}
            topRuleItems={topRuleItems}
          />
          <DeployerSummaryPanel system={system} deployer={deployer} />
        </div>
      </div>
    </div>
  );
}
