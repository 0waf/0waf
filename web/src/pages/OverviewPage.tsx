import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useApiClient } from '../api/context';
import { EmptyRulesBanner } from '../components/EmptyRulesBanner';
import {
  AttentionList,
  OverviewHeader,
  OverviewKpis,
  OverviewTechnicalDetails,
} from '../components/overview/OverviewChrome';
import {
  EventTrendPanel,
  FamilyPanel,
  ResourcePanel,
  SiteProtectionPanel,
  StagePanel,
  TopRulesPanel,
  TrafficCompositionPanel,
  TrafficTrendPanel,
} from '../components/overview/OverviewPanels';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  buildAttentionItems,
  overviewRangeWindow,
  overviewServiceState,
  overviewSummaryText,
  parseOverviewRange,
  summarizeRuleFeed,
  summarizeSites,
  type OverviewRange,
} from '../lib/overviewPresentation';

export function OverviewPage() {
  const client = useApiClient();
  const [searchParams, setSearchParams] = useSearchParams();
  const range = parseOverviewRange(searchParams.get('range'));
  const [refreshTick, setRefreshTick] = useState(0);
  const [updatedAt, setUpdatedAt] = useState<string | null>(null);
  const rangeWindow = useMemo(
    () => overviewRangeWindow(range, new Date()),
    [range, refreshTick],
  );

  const health = useAsyncData('overview-health', () => client.getHealth());
  const system = useAsyncData('overview-system', () => client.getSystemStatus());
  const sites = useAsyncData('overview-sites', () => client.listSites());
  const stats = useAsyncData(
    `overview-event-stats:${refreshTick}:${rangeWindow.from}:${rangeWindow.to}:${rangeWindow.bucket}`,
    () => client.getEventStats(rangeWindow),
  );
  const traffic = useAsyncData(
    `overview-traffic-stats:${refreshTick}:${rangeWindow.from}:${rangeWindow.to}:${rangeWindow.bucket}`,
    () => client.getTrafficStats(rangeWindow),
  );
  const rules = useAsyncData('overview-rules', () => client.getRuleCatalog());
  const certificates = useAsyncData('overview-certificates', () => client.listCertificates());
  const bans = useAsyncData('overview-active-bans', () => client.listActiveBans({ limit: 1 }));
  const ruleFeed = useAsyncData('overview-rule-feed', () => client.getRuleFeed());

  const loadingFlags = [
    health.loading,
    system.loading,
    sites.loading,
    stats.loading,
    traffic.loading,
    rules.loading,
    certificates.loading,
    bans.loading,
    ruleFeed.loading,
  ];
  const anyLoading = loadingFlags.some(Boolean);
  const hasErrors = Boolean(
    health.error
    || system.error
    || sites.error
    || stats.error
    || traffic.error
    || rules.error
    || certificates.error
    || bans.error
    || ruleFeed.error,
  );

  const service = overviewServiceState(health, system);
  const sitesSummary = sites.data ? summarizeSites(sites.data) : undefined;
  const summary = overviewSummaryText({
    anyLoading,
    hasErrors,
    serviceLabel: service.label,
    driftState: system.data?.deployer?.drift?.state,
    sitesSummary,
  });
  const ruleSummary = summarizeRuleFeed(rules.data, ruleFeed.data);
  const attentionItems = buildAttentionItems({
    health: health.data,
    healthError: health.error,
    system: system.data,
    systemError: system.error,
    sites: sites.data,
    sitesError: sites.error,
    eventStats: stats.data,
    eventStatsError: stats.error,
    trafficStats: traffic.data,
    trafficStatsError: traffic.error,
    certificates: certificates.data,
    certificatesError: certificates.error,
    bans: bans.data,
    bansError: bans.error,
    rules: rules.data,
    rulesError: rules.error,
    ruleFeed: ruleFeed.data,
    ruleFeedError: ruleFeed.error,
  });

  useEffect(() => {
    if (!anyLoading) {
      setUpdatedAt(new Date().toISOString());
    }
  }, [anyLoading]);

  const refreshAll = () => {
    setRefreshTick((value) => value + 1);
    health.reload();
    system.reload();
    sites.reload();
    rules.reload();
    certificates.reload();
    bans.reload();
    ruleFeed.reload();
  };

  const changeRange = (next: OverviewRange) => {
    const nextParams = new URLSearchParams(searchParams);
    if (next === '24h') nextParams.delete('range');
    else nextParams.set('range', next);
    setSearchParams(nextParams, { replace: true });
  };

  const emptyRules = Boolean(rules.data && rules.data.vuln.length === 0);

  return (
    <div className="page overview-page">
      <OverviewHeader
        range={range}
        onRangeChange={changeRange}
        onRefresh={refreshAll}
        refreshing={anyLoading}
        updatedAt={updatedAt}
        summary={summary}
      />

      {emptyRules && <EmptyRulesBanner />}

      <AttentionList
        items={attentionItems}
        loading={anyLoading}
        incomplete={hasErrors}
        onRefresh={refreshAll}
      />

      <OverviewKpis
        serviceLabel={service.label}
        system={system.data}
        systemError={system.error}
        healthError={health.error}
        sites={sites.data}
        sitesError={sites.error}
        eventStats={stats.data}
        eventStatsError={stats.error}
        trafficStats={traffic.data}
        trafficStatsError={traffic.error}
        rulesError={rules.error}
        ruleFeedError={ruleFeed.error}
        ruleSummary={ruleSummary}
      />

      <div className="overview-grid overview-grid-primary">
        <TrafficTrendPanel traffic={traffic} rangeWindow={rangeWindow} />
        <div className="stack gap-18">
          <TrafficCompositionPanel traffic={traffic} rangeWindow={rangeWindow} />
          <StagePanel stats={stats} />
        </div>
      </div>

      <div className="overview-grid overview-grid-primary">
        <EventTrendPanel stats={stats} rangeWindow={rangeWindow} />
        <div className="stack gap-18">
          <FamilyPanel
            stats={stats}
            rules={rules.data}
            rulesError={rules.error}
            onRetryRules={rules.reload}
          />
          <TopRulesPanel
            stats={stats}
            rules={rules.data}
            rulesError={rules.error}
            onRetryRules={rules.reload}
          />
        </div>
      </div>

      <div className="overview-grid overview-grid-sites">
        <SiteProtectionPanel
          sites={sites}
          eventStats={stats}
          rulesError={rules.error}
        />
        <ResourcePanel
          certificates={certificates}
          bans={bans}
          system={system.data}
          ruleSummary={ruleSummary}
          ruleFeedError={ruleFeed.error}
        />
      </div>

      <OverviewTechnicalDetails
        system={system.data}
        eventStats={stats.data}
        trafficStats={traffic.data}
        ruleFeed={ruleFeed.data}
        rules={rules.data}
      />
    </div>
  );
}
