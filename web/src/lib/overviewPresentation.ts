import type {
  ActiveBanList,
  Certificate,
  EventStats,
  EventStatsCount,
  HealthResponse,
  RuleCatalog,
  RuleFeedStatus,
  Site,
  SystemStatus,
  TrafficStats,
} from '../api/types';
import { buildRuleCatalogIndex, eventFamilyLabel, eventStageLabel } from './eventLabels';
import { formatClockTime, formatDateTime, formatNumber, formatShortDateTime } from './format';
import { eventsState, serviceState, type StatusPresentation } from './systemPresentation';
import { timeRangePresetBounds } from './timeRange';

interface AsyncResource<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
}

export type OverviewRange = '24h' | '7d' | '30d';

export const OVERVIEW_RANGE_OPTIONS: ReadonlyArray<{
  value: OverviewRange;
  label: string;
  shortLabel: string;
}> = [
  { value: '24h', label: '近 24 小时', shortLabel: '24 小时' },
  { value: '7d', label: '近 7 天', shortLabel: '7 天' },
  { value: '30d', label: '近 30 天', shortLabel: '30 天' },
];

export interface OverviewWindow {
  from: string;
  to: string;
  bucket: 'hour' | 'day';
  label: string;
}

export function parseOverviewRange(value: string | null): OverviewRange {
  if (value === '7d' || value === '30d') return value;
  return '24h';
}

export function overviewRangeWindow(
  range: OverviewRange,
  now: Date = new Date(),
): OverviewWindow {
  const bounds = timeRangePresetBounds(range, now);
  if (!bounds) {
    throw new Error(`unsupported overview range: ${range}`);
  }
  const option = OVERVIEW_RANGE_OPTIONS.find((item) => item.value === range);
  return {
    from: bounds.from,
    to: bounds.to,
    bucket: range === '24h' ? 'hour' : 'day',
    label: option?.label ?? '近 24 小时',
  };
}

export function overviewServiceState(
  health: AsyncResource<HealthResponse>,
  system: AsyncResource<SystemStatus>,
): StatusPresentation {
  if (health.loading || system.loading) {
    return { label: '检查中', tone: 'warn' };
  }
  const healthState = serviceState(health.data?.status);
  const systemState = serviceState(system.data?.status);
  const serviceOk = healthState.tone === 'ok'
    && (!system.data || systemState.tone === 'ok');
  if (health.error || system.error || !serviceOk) {
    return { label: '异常', tone: 'danger' };
  }
  return healthState;
}

export function healthMetricFoot(health: AsyncResource<HealthResponse>): string {
  if (health.loading) return '正在检查服务';
  if (health.error) return '服务不可达';
  return '服务运行情况';
}

export function statsMetricFoot(stats: AsyncResource<EventStats>): string {
  if (stats.data) {
    return `近 24 小时 · 已阻断 ${formatNumber(stats.data.blocked)}`;
  }
  return stats.error ? '汇总暂不可用' : '正在统计';
}

export function eventServiceFoot(
  eventServiceOk: boolean,
  eventServiceKnown: boolean,
): string {
  if (eventServiceOk) return '攻击日志可查询';
  return eventServiceKnown ? '攻击日志暂不可用' : '等待服务状态';
}

export function syncCardHint(state: string | undefined): string {
  if (state === 'in_sync') return '生效配置与运行一致';
  if (state === 'propagating') return '正在应用配置';
  if (state === 'drifted') return '需要检查';
  return '状态待确认';
}

export function bucketLabel(bucket: string): string {
  if (bucket === 'day') return '按天统计';
  if (bucket === 'hour') return '按小时统计';
  return '按时间统计';
}

export function eventServiceState(status: string | undefined): {
  presentation: StatusPresentation;
  ok: boolean;
  known: boolean;
} {
  const presentation = eventsState(status);
  return {
    presentation,
    ok: presentation.tone === 'ok',
    known: Boolean(status),
  };
}

export function overviewSummaryText(input: {
  anyLoading: boolean;
  hasErrors: boolean;
  serviceLabel: string;
  driftState?: string;
  sitesSummary?: SitesSummary;
}): string {
  if (input.anyLoading) return '正在检查服务与采样状态…';
  if (input.hasErrors) return '部分状态暂不可用，请查看下方提示并重试';
  const parts: string[] = [
    input.serviceLabel === '正常' ? '服务正常' : `服务${input.serviceLabel}`,
  ];
  if (input.driftState === 'in_sync') parts.push('配置已同步');
  else if (input.driftState === 'drifted') parts.push('配置存在差异');
  else if (input.driftState === 'propagating') parts.push('配置同步中');
  else parts.push('配置同步待确认');
  if (!input.sitesSummary || input.sitesSummary.total === 0) {
    parts.push('尚未配置防护站点');
  } else {
    parts.push(
      `${formatNumber(input.sitesSummary.enforce)} 个站点阻断防护，`
      + `${formatNumber(input.sitesSummary.observe)} 个仅观察`,
    );
  }
  return parts.join(' · ');
}

export interface ChartSeries {
  key: 'blocked' | 'observed' | 'allowed';
  label: string;
  color: string;
}

export const TRAFFIC_CHART_SERIES: ReadonlyArray<ChartSeries> = [
  { key: 'blocked', label: '已阻断', color: 'var(--chart-blocked)' },
  { key: 'observed', label: '仅观察', color: 'var(--chart-observed)' },
  { key: 'allowed', label: '已放行', color: 'var(--chart-allowed)' },
];

export const EVENT_CHART_SERIES: ReadonlyArray<ChartSeries> = [
  { key: 'blocked', label: '已阻断', color: 'var(--chart-blocked)' },
  { key: 'observed', label: '仅观察', color: 'var(--chart-observed)' },
  { key: 'allowed', label: '已允许', color: 'var(--chart-allowed)' },
];

export interface ChartBucketRow {
  key: string;
  start: string;
  end: string;
  axisLabel: string;
  fullLabel: string;
  total: number;
  blocked: number;
  observed: number;
  allowed: number;
  /** Number of successful traffic samples; null for event rows. */
  samples: number | null;
  hasData: boolean;
  linkTo: string;
}

export interface EventChartInputRow {
  key: string;
  label: string;
  count: number;
}

export interface ContributionItem {
  key: string;
  label: string;
  count: number;
  share: number;
}

export interface TopRuleItem {
  key: string;
  label: string;
  count: number;
  share: number;
}

export interface SitesSummary {
  total: number;
  enforce: number;
  observe: number;
  other: number;
}

export interface SiteAttackRow {
  siteId: string;
  name: string;
  mode: string;
  total: number;
  blocked: number;
  observed: number;
  allowed: number;
}

export interface BanSummary {
  manual: number;
  auto: number;
  total: number;
}

export interface CertificateDeadline {
  id: string;
  name: string;
  notAfter: string;
  daysLeft: number;
  state: 'expired' | 'expiring' | 'valid' | 'not_yet_valid';
}

export interface CertificateSummary {
  total: number;
  valid: number;
  expiring: number;
  expired: number;
  notYetValid: number;
  expiredItems: CertificateDeadline[];
  expiringItems: CertificateDeadline[];
  nearest: CertificateDeadline[];
}

export interface RuleFeedSummary {
  ruleCount: number | null;
  sourceLabel: string;
  stateLabel: string;
  stateTone: 'ok' | 'warn' | 'danger' | 'neutral';
  lastCheckLabel: string;
  lastCheckAt: string;
  sequence: number;
  rulesetVersion: string;
  configured: boolean;
  publicKeyConfigured: boolean;
}

export type OverviewSeverity = 'danger' | 'warn' | 'info';

export interface OverviewAttentionItem {
  code: string;
  severity: OverviewSeverity;
  title: string;
  detail?: string;
  to?: string;
}

export interface AttentionInput {
  health?: HealthResponse;
  healthError?: unknown;
  system?: SystemStatus;
  systemError?: unknown;
  sites?: Site[];
  sitesError?: unknown;
  eventStats?: EventStats;
  eventStatsError?: unknown;
  trafficStats?: TrafficStats;
  trafficStatsError?: unknown;
  certificates?: Certificate[];
  certificatesError?: unknown;
  bans?: ActiveBanList;
  bansError?: unknown;
  rules?: RuleCatalog;
  rulesError?: unknown;
  ruleFeed?: RuleFeedStatus;
  ruleFeedError?: unknown;
  now?: Date;
}

export interface DeltaPresentation {
  text: string;
  direction: 'up' | 'down' | 'flat' | 'none';
  ariaLabel: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;
const CERT_WARN_DAYS = 30;

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

export function formatNumberCompact(value: number): string {
  if (!Number.isFinite(value)) return '—';
  if (Math.abs(value) < 10_000) return formatNumber(Math.round(value));
  return new Intl.NumberFormat('zh-CN', {
    notation: 'compact',
    maximumFractionDigits: 1,
  }).format(value);
}

export function formatSharePercent(part: number, total: number): string {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0 || part < 0) {
    return '—';
  }
  const pct = (part / total) * 100;
  if (part > 0 && pct < 0.1) return '<0.1%';
  return `${new Intl.NumberFormat('zh-CN', {
    maximumFractionDigits: 1,
  }).format(pct)}%`;
}

export function shareRatio(part: number, total: number): number {
  if (!Number.isFinite(part) || !Number.isFinite(total) || total <= 0 || part <= 0) {
    return 0;
  }
  return Math.min(1, part / total);
}

export function eventDelta(
  current: number,
  previous: number | undefined,
): DeltaPresentation {
  if (previous === undefined || !Number.isFinite(previous)) {
    return {
      text: '上期数据不可用',
      direction: 'none',
      ariaLabel: '上期数据不可用',
    };
  }
  if (previous === 0 && current === 0) {
    return { text: '与上期持平', direction: 'flat', ariaLabel: '与上期持平' };
  }
  if (previous === 0) {
    return {
      text: '上期 0',
      direction: 'up',
      ariaLabel: '上期为 0，无法计算百分比变化',
    };
  }
  const pct = ((current - previous) / previous) * 100;
  if (Math.abs(pct) < 0.05) {
    return { text: '与上期持平', direction: 'flat', ariaLabel: '与上期持平' };
  }
  const formatted = new Intl.NumberFormat('zh-CN', {
    maximumFractionDigits: 1,
    signDisplay: 'exceptZero',
  }).format(pct);
  return {
    text: `较上期 ${formatted}%`,
    direction: pct > 0 ? 'up' : 'down',
    ariaLabel: `较上期${pct > 0 ? '增加' : '减少'}${Math.abs(Number(formatted))}%`,
  };
}

export function niceChartScale(
  maxValue: number,
  targetTicks = 4,
): { max: number; ticks: number[] } {
  if (!Number.isFinite(maxValue) || maxValue <= 0) {
    return { max: 0, ticks: [] };
  }
  const rawStep = maxValue / Math.max(1, targetTicks - 1);
  const exponent = Math.floor(Math.log10(rawStep));
  const magnitude = 10 ** exponent;
  const fraction = rawStep / magnitude;
  const niceFraction = fraction <= 1 ? 1 : fraction <= 2 ? 2 : fraction <= 5 ? 5 : 10;
  const step = Math.max(1, niceFraction * magnitude);
  const max = Math.ceil(maxValue / step) * step;
  const ticks: number[] = [];
  const count = Math.round(max / step);
  for (let i = 0; i <= count; i += 1) {
    ticks.push(Number((i * step).toPrecision(12)));
  }
  return { max, ticks };
}

export function axisLabelIndices(count: number, maxLabels = 6): number[] {
  if (count <= 0) return [];
  if (count <= maxLabels) return Array.from({ length: count }, (_, index) => index);
  const indices = new Set<number>();
  for (let i = 0; i < maxLabels; i += 1) {
    indices.add(Math.round((i * (count - 1)) / (maxLabels - 1)));
  }
  return Array.from(indices).sort((a, b) => a - b);
}

export function bucketAxisLabel(startIso: string, bucket: 'hour' | 'day'): string {
  const date = new Date(startIso);
  if (Number.isNaN(date.getTime())) return startIso;
  if (bucket === 'day') {
    return `${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())}`;
  }
  const parts = new Intl.DateTimeFormat('zh-CN', {
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(date);
  const value = (type: Intl.DateTimeFormatPartTypes): string =>
    parts.find((part) => part.type === type)?.value ?? '';
  return `${value('hour')}:${value('minute')}`;
}

export function bucketFullLabel(
  startIso: string,
  endIso: string,
  bucket: 'hour' | 'day',
): string {
  if (bucket === 'day') {
    const utcDay = startIso.slice(0, 10);
    return `UTC ${utcDay}（本地 ${formatShortDateTime(startIso)} — ${formatShortDateTime(endIso)}）`;
  }
  return `${formatShortDateTime(startIso)} — ${formatShortDateTime(endIso)}`;
}

export function buildEventsOverviewUrl(input: {
  from?: string;
  to?: string;
  action?: string;
  family?: string;
  stage?: string;
  rule_id?: string;
  site_id?: string;
}): string {
  const entries: Array<[string, string | undefined]> = [
    ['from', input.from],
    ['to', input.to],
    ['site_id', input.site_id],
    ['action', input.action],
    ['family', input.family],
    ['rule_id', input.rule_id],
    ['stage', input.stage],
  ];
  const params = new URLSearchParams();
  for (const [key, value] of entries) {
    const trimmed = value?.trim();
    if (trimmed) params.set(key, trimmed);
  }
  const query = params.toString();
  return query ? `/events?${query}` : '/events';
}

function eventBucketEnd(stats: EventStats, index: number): string {
  const next = stats.buckets[index + 1];
  return next?.start ?? stats.to;
}

function trafficBucketEnd(stats: TrafficStats, index: number): string {
  const next = stats.buckets[index + 1];
  return next?.start ?? stats.to;
}

export function buildEventChartRows(stats: EventStats): ChartBucketRow[] {
  const bucket = stats.bucket === 'day' ? 'day' : 'hour';
  return stats.buckets.map((item, index) => {
    const end = eventBucketEnd(stats, index);
    return {
      key: item.start,
      start: item.start,
      end,
      axisLabel: bucketAxisLabel(item.start, bucket),
      fullLabel: bucketFullLabel(item.start, end, bucket),
      total: item.total,
      blocked: item.blocked,
      observed: item.observed,
      allowed: item.allowed,
      samples: null,
      hasData: true,
      linkTo: buildEventsOverviewUrl({
        from: item.start,
        to: end,
        action: '',
      }),
    };
  });
}

export function buildTrafficChartRows(stats: TrafficStats): ChartBucketRow[] {
  const bucket = stats.bucket === 'day' ? 'day' : 'hour';
  return stats.buckets.map((item, index) => {
    const end = trafficBucketEnd(stats, index);
    return {
      key: item.start,
      start: item.start,
      end,
      axisLabel: bucketAxisLabel(item.start, bucket),
      fullLabel: bucketFullLabel(item.start, end, bucket),
      total: item.requests,
      blocked: item.blocked,
      observed: item.observed,
      allowed: item.allowed,
      samples: item.samples,
      hasData: item.samples > 0,
      linkTo: buildEventsOverviewUrl({
        from: item.start,
        to: end,
      }),
    };
  });
}

export function foldContributions(
  items: Array<{ key: string; label: string; count: number }>,
  total: number,
  limit = 5,
): ContributionItem[] {
  const sorted = [...items].sort((left, right) =>
    right.count - left.count || left.key.localeCompare(right.key));
  const top = sorted.slice(0, limit);
  const topTotal = top.reduce((sum, item) => sum + item.count, 0);
  const result: ContributionItem[] = top.map((item) => ({
    ...item,
    share: total > 0 ? item.count / total : 0,
  }));
  const other = Math.max(0, total - topTotal);
  if (other > 0) {
    result.push({
      key: '__other__',
      label: '其他 / 未分类',
      count: other,
      share: total > 0 ? other / total : 0,
    });
  }
  return result;
}

export function buildEventFamilyItems(
  stats: EventStats,
  catalog?: RuleCatalog,
): ContributionItem[] {
  const families = new Map<string, string>();
  for (const family of catalog?.families ?? []) {
    if (family.id && family.name) families.set(family.id, family.name);
  }
  const items = (stats.by_family ?? []).map((item) => ({
    key: item.key,
    label: item.key
      ? (() => {
        const label = eventFamilyLabel(item.key, families.get(item.key));
        return label === item.key ? '其他类型' : label;
      })()
      : '未分类',
    count: item.count,
  }));
  return foldContributions(items, stats.total_events, 5);
}

export function buildEventStageItems(stats: EventStats): ContributionItem[] {
  const items = (stats.by_stage ?? []).map((item) => ({
    key: item.key,
    label: item.key
      ? (() => {
        const label = eventStageLabel(item.key);
        return label === item.key ? '其他阶段' : label;
      })()
      : '未分类',
    count: item.count,
  }));
  return foldContributions(items, stats.total_events, 5);
}

export function buildTopRuleItems(
  stats: EventStats,
  catalog?: RuleCatalog,
): TopRuleItem[] {
  const names = buildRuleCatalogIndex(catalog).rules;
  return (stats.top_rules ?? []).slice(0, 6).map((item) => ({
    key: item.key,
    label: names.get(item.key)?.name?.trim() || '未命名规则',
    count: item.count,
    share: stats.total_events > 0 ? item.count / stats.total_events : 0,
  }));
}

export function summarizeSites(sites: Site[]): SitesSummary {
  let enforce = 0;
  let observe = 0;
  let other = 0;
  for (const site of sites) {
    if (site.mode === 'enforce') enforce += 1;
    else if (site.mode === 'observe') observe += 1;
    else other += 1;
  }
  return { total: sites.length, enforce, observe, other };
}

export function buildSiteAttackRows(
  bySite: Array<{
    key: string;
    total: number;
    blocked: number;
    observed: number;
    allowed: number;
  }> | undefined,
  sites: Site[],
  limit = 6,
): SiteAttackRow[] {
  const sitesById = new Map(sites.map((site) => [site.id, site]));
  return (bySite ?? [])
    .filter((item) => item.total > 0)
    .slice(0, limit)
    .map((item) => {
      const site = sitesById.get(item.key);
      return {
        siteId: item.key,
        name: site?.name?.trim() || '未知站点',
        mode: site?.mode || 'unknown',
        total: item.total,
        blocked: item.blocked,
        observed: item.observed,
        allowed: item.allowed,
      };
    });
}

export function summarizeBans(active: ActiveBanList): BanSummary {
  const manual = active.manual.length;
  const auto = active.auto_total;
  return { manual, auto, total: manual + auto };
}

function certificateDisplayName(cert: Pick<Certificate, 'name' | 'common_name'>): string {
  return cert.name?.trim() || cert.common_name?.trim() || '未命名证书';
}

export function summarizeCertificates(
  certificates: Certificate[],
  now: Date = new Date(),
  warnDays = CERT_WARN_DAYS,
): CertificateSummary {
  const nowMs = now.getTime();
  const expiredItems: CertificateDeadline[] = [];
  const expiringItems: CertificateDeadline[] = [];
  const allDeadlines: CertificateDeadline[] = [];
  let valid = 0;
  let notYetValid = 0;

  for (const cert of certificates) {
    const notAfterMs = Date.parse(cert.not_after);
    const notBeforeMs = Date.parse(cert.not_before);
    const expired = Boolean(cert.expired)
      || (Number.isFinite(notAfterMs) && notAfterMs <= nowMs);
    const notYet = !expired && (
      Boolean(cert.not_yet_valid)
      || (Number.isFinite(notBeforeMs) && notBeforeMs > nowMs)
    );
    const daysLeft = Number.isFinite(notAfterMs)
      ? Math.ceil((notAfterMs - nowMs) / DAY_MS)
      : NaN;
    let state: CertificateDeadline['state'];
    if (expired) state = 'expired';
    else if (notYet) state = 'not_yet_valid';
    else if (Number.isFinite(notAfterMs) && notAfterMs - nowMs <= warnDays * DAY_MS) {
      state = 'expiring';
    } else state = 'valid';

    const deadline: CertificateDeadline = {
      id: cert.id,
      name: certificateDisplayName(cert),
      notAfter: cert.not_after,
      daysLeft: Number.isFinite(daysLeft) ? daysLeft : 0,
      state,
    };
    allDeadlines.push(deadline);
    if (state === 'expired') expiredItems.push(deadline);
    else if (state === 'expiring') expiringItems.push(deadline);
    else if (state === 'not_yet_valid') notYetValid += 1;
    else valid += 1;
  }

  expiredItems.sort((a, b) => a.notAfter.localeCompare(b.notAfter));
  expiringItems.sort((a, b) => a.notAfter.localeCompare(b.notAfter));
  const nearest = [...allDeadlines]
    .filter((item) => item.state === 'expired' || item.state === 'expiring')
    .sort((a, b) => a.notAfter.localeCompare(b.notAfter))
    .slice(0, 2);
  return {
    total: certificates.length,
    valid,
    expiring: expiringItems.length,
    expired: expiredItems.length,
    notYetValid,
    expiredItems,
    expiringItems,
    nearest,
  };
}

export function formatCertificateDeadline(item: CertificateDeadline): string {
  if (item.state === 'expired') return '已过期';
  if (item.state === 'not_yet_valid') return '尚未生效';
  if (item.daysLeft <= 0) return '今天到期';
  return `${item.daysLeft} 天后到期`;
}

export function summarizeRuleFeed(
  catalog?: RuleCatalog,
  feed?: RuleFeedStatus,
): RuleFeedSummary {
  const history = feed?.history ?? [];
  const activeHistory = history.find((entry) =>
    feed?.active_history_id ? entry.id === feed.active_history_id : entry.active);
  let ruleCount: number | null = null;
  if (catalog) ruleCount = catalog.vuln?.length ?? 0;
  else if (activeHistory) ruleCount = activeHistory.rule_count;

  let sourceLabel = '状态未知';
  if (feed) {
    if (feed.channel === 'subscription') sourceLabel = '订阅规则';
    else if (feed.channel === 'free') sourceLabel = '免费规则';
    else if (feed.channel === 'offline' || feed.source === 'offline') sourceLabel = '离线导入';
    else if (feed.configured) sourceLabel = '在线规则源';
    else sourceLabel = '未配置规则源';
  }

  let stateLabel = '状态未知';
  let stateTone: RuleFeedSummary['stateTone'] = 'neutral';
  if (feed) {
    if (feed.last_status === 'failed') {
      stateLabel = '更新失败';
      stateTone = 'danger';
    } else if (feed.last_status === 'ok') {
      stateLabel = '已同步';
      stateTone = 'ok';
    } else if (feed.source === 'offline' || feed.channel === 'offline') {
      stateLabel = '离线导入';
      stateTone = 'ok';
    } else if (feed.configured && !feed.public_key_configured) {
      stateLabel = '待配置公钥';
      stateTone = 'warn';
    } else if (feed.configured) {
      stateLabel = '尚未检查';
      stateTone = 'neutral';
    } else {
      stateLabel = '未配置';
      stateTone = 'neutral';
    }
  }

  return {
    ruleCount,
    sourceLabel,
    stateLabel,
    stateTone,
    lastCheckLabel: feed?.last_check_at
      ? formatShortDateTime(feed.last_check_at)
      : '尚未检查',
    lastCheckAt: feed?.last_check_at ?? '',
    sequence: feed?.active_sequence ?? feed?.current_sequence ?? 0,
    rulesetVersion: feed?.accepted_ruleset_version ?? feed?.current_ruleset_version ?? '',
    configured: Boolean(feed?.configured),
    publicKeyConfigured: Boolean(feed?.public_key_configured),
  };
}

function summarizeNames(names: string[], limit = 2): string {
  if (names.length === 0) return '';
  const unique = Array.from(new Set(names.map((name) => name.trim()).filter(Boolean)));
  if (unique.length <= limit) return unique.join('、');
  return `${unique.slice(0, limit).join('、')} 等 ${unique.length} 个`;
}

function hasError(value: unknown): boolean {
  return value !== undefined && value !== null && value !== false;
}

export function buildAttentionItems(input: AttentionInput): OverviewAttentionItem[] {
  const items: OverviewAttentionItem[] = [];
  const now = input.now ?? new Date();
  const system = input.system;
  const systemFailed = hasError(input.systemError);

  if (hasError(input.healthError) || systemFailed || (system && system.status !== 'ok')) {
    items.push({
      code: 'service_unavailable',
      severity: 'danger',
      title: '服务状态异常',
      detail: '请查看系统状态，确认服务与存储健康。',
      to: '/system',
    });
  }

  if (system && !systemFailed) {
    const drift = system.deployer?.drift?.state;
    if (drift === 'drifted') {
      items.push({
        code: 'deployer_drifted',
        severity: 'danger',
        title: '配置同步存在差异',
        detail: '运行配置与当前生效配置不一致，请人工检查。',
        to: '/system',
      });
    } else if (drift === 'propagating') {
      items.push({
        code: 'deployer_propagating',
        severity: 'info',
        title: '配置正在同步',
        detail: '完成前暂不确认运行状态。',
        to: '/system',
      });
    } else if (!drift || drift === 'unknown') {
      items.push({
        code: 'deployer_unknown',
        severity: 'warn',
        title: '配置同步状态未知',
        detail: '暂时无法确认运行状态与当前生效配置是否一致。',
        to: '/system',
      });
    }

    if (system.storage?.status && system.storage.status !== 'ok') {
      items.push({
        code: 'storage_degraded',
        severity: 'danger',
        title: '控制存储状态异常',
        detail: '配置修改与查询可能受影响，请查看系统状态。',
        to: '/system',
      });
    }

    if (system.auth && system.auth.enabled === false) {
      items.push({
        code: 'auth_disabled',
        severity: 'warn',
        title: '管理员登录保护未启用',
        detail: '请确认控制面仅通过受控网络访问。',
        to: '/system',
      });
    }

    if (system.syslog && system.syslog.enabled
      && (system.syslog.status !== 'ok' || system.syslog.dropped > 0)) {
      const detail = system.syslog.dropped > 0
        ? `日志外发异常，已丢弃 ${formatNumber(system.syslog.dropped)} 条日志。`
        : '日志外发已启用，但当前连接或状态异常。';
      items.push({
        code: 'syslog_degraded',
        severity: 'warn',
        title: '日志外发异常',
        detail,
        to: '/syslog',
      });
    }
  }

  const eventServiceFailed = Boolean(system && system.events && system.events.status !== 'ok');
  if (hasError(input.eventStatsError) || eventServiceFailed) {
    items.push({
      code: 'events_unavailable',
      severity: 'danger',
      title: '攻击日志服务暂不可用',
      detail: '事件统计与攻击趋势可能无法更新。',
      to: '/system',
    });
  }

  if (hasError(input.sitesError)) {
    items.push({
      code: 'sites_unavailable',
      severity: 'info',
      title: '站点状态暂不可用',
      detail: '无法检查站点模式与配置数量。',
      to: '/sites',
    });
  } else if (input.sites) {
    const summary = summarizeSites(input.sites);
    if (summary.observe > 0) {
      const observeNames = input.sites
        .filter((site) => site.mode === 'observe')
        .map((site) => site.name);
      items.push({
        code: 'sites_observe',
        severity: 'warn',
        title: '站点处于仅观察模式',
        detail: `${formatNumber(summary.observe)} 个站点仅记录不会阻断`
          + (observeNames.length > 0 ? `：${summarizeNames(observeNames)}` : ''),
        to: '/sites',
      });
    }
  }

  if (hasError(input.certificatesError)) {
    items.push({
      code: 'certificates_unavailable',
      severity: 'info',
      title: '证书状态暂不可用',
      detail: '无法检查证书到期风险。',
      to: '/certificates',
    });
  } else if (input.certificates) {
    const summary = summarizeCertificates(input.certificates, now);
    if (summary.expired > 0) {
      const names = summary.expiredItems.map((item) => item.name);
      items.push({
        code: 'cert_expired',
        severity: 'danger',
        title: `${formatNumber(summary.expired)} 张证书已过期`,
        detail: names.length > 0 ? `已过期：${summarizeNames(names)}` : '请及时更换证书。',
        to: '/certificates',
      });
    }
    if (summary.expiring > 0) {
      const examples = summary.expiringItems
        .slice(0, 2)
        .map((item) => `${item.name}（${formatCertificateDeadline(item)}）`);
      const suffix = summary.expiring > 2 ? ` 等 ${summary.expiring} 张` : '';
      items.push({
        code: 'cert_expiring',
        severity: 'warn',
        title: `${formatNumber(summary.expiring)} 张证书将在 30 天内到期`,
        detail: examples.length > 0 ? `${examples.join('、')}${suffix}` : '请及时续期。',
        to: '/certificates',
      });
    }
  }

  if (hasError(input.bansError)) {
    items.push({
      code: 'bans_unavailable',
      severity: 'info',
      title: '封禁状态暂不可用',
      detail: '无法确认当前手动与自动封禁数量。',
      to: '/bans',
    });
  }

  if (hasError(input.rulesError) || hasError(input.ruleFeedError)) {
    items.push({
      code: 'rules_unavailable',
      severity: 'info',
      title: '规则状态暂不可用',
      detail: '规则目录或更新状态读取失败。',
      to: '/rule-feed',
    });
  } else {
    if (input.rules && input.rules.vuln.length === 0) {
      items.push({
        code: 'rules_empty',
        severity: 'warn',
        title: '尚未加载漏洞规则',
        detail: '当前仅通用检测生效，请配置在线规则源或导入规则包。',
        to: '/rule-feed',
      });
    }
    if (input.ruleFeed) {
      if (input.ruleFeed.last_status === 'failed') {
        items.push({
          code: 'rule_feed_failed',
          severity: 'danger',
          title: '规则更新失败',
          detail: '当前继续使用已安装规则，请查看规则更新状态。',
          to: '/rule-feed',
        });
      } else if (input.ruleFeed.configured && !input.ruleFeed.public_key_configured) {
        items.push({
          code: 'rule_feed_key_missing',
          severity: 'warn',
          title: '规则验签公钥未配置',
          detail: '在线规则更新无法完成验签。',
          to: '/rule-feed',
        });
      } else if (input.ruleFeed.configured && !input.ruleFeed.last_check_at) {
        items.push({
          code: 'rule_feed_unchecked',
          severity: 'info',
          title: '尚未完成规则检查',
          detail: '规则更新将在首次检查后生效。',
          to: '/rule-feed',
        });
      }
    }
  }

  if (hasError(input.trafficStatsError)) {
    items.push({
      code: 'traffic_unavailable',
      severity: 'warn',
      title: '真实流量采样暂不可用',
      detail: '请求流量统计与拦截率可能不完整。',
    });
  } else if (input.trafficStats?.sampler?.status === 'degraded') {
    items.push({
      code: 'traffic_degraded',
      severity: 'warn',
      title: '流量采样异常',
      detail: '最近一次采样失败，流量统计可能缺失。',
    });
  }

  const severityRank: Record<OverviewSeverity, number> = { danger: 0, warn: 1, info: 2 };
  return items
    .map((item, index) => ({ item, index }))
    .sort((left, right) =>
      severityRank[left.item.severity] - severityRank[right.item.severity]
      || left.index - right.index)
    .map(({ item }) => item);
}

export function formatClockLabel(iso: string): string {
  return formatClockTime(iso);
}

export function formatFullDateTime(iso: string): string {
  return formatDateTime(iso);
}

export function eventCountByKey(items: EventStatsCount[]): Map<string, number> {
  return new Map(items.map((item) => [item.key, item.count]));
}
