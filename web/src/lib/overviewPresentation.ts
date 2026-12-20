import type {
  EventStats,
  HealthResponse,
  SystemStatus,
} from '../api/types';
import { formatNumber } from './format';
import { eventsState, serviceState, type StatusPresentation } from './systemPresentation';

interface AsyncResource<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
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
