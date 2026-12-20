import type { ReactNode } from 'react';
import { RefreshCw, Rocket, Server, ShieldCheck } from 'lucide-react';
import type {
  DeployerDetail,
  SystemStatus,
} from '../api/types';
import type { AsyncData } from '../hooks/useAsyncData';
import {
  deployerDriftHint,
  deployerDriftLabel,
  deployerDriftReasonLabel,
  deployerDriftTone,
} from '../lib/deployerDrift';
import { formatDateTime, formatUptime } from '../lib/format';
import type {
  PublishPresentation,
  StatusPresentation,
} from '../lib/systemPresentation';
import {
  AdvancedDetails,
  ErrorState,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
  MetricCard,
} from './ui';

export function SystemOverviewCards({
  overall,
  status,
  driftState,
  driftReason,
  publish,
}: {
  overall: StatusPresentation;
  status: SystemStatus | undefined;
  driftState: string | undefined;
  driftReason: string | undefined;
  publish: PublishPresentation;
}) {
  return (
    <div className="status-strip" role="group" aria-label="系统关键状态">
      <MetricCard
        icon={<ShieldCheck size={14} />}
        title="服务状态"
        value={overall.label}
        foot={status?.version ? `版本 ${status.version}` : '等待状态'}
      />
      <MetricCard
        icon={<Server size={14} />}
        title="运行时长"
        value={status ? formatUptime(status.uptime_seconds) : '—'}
        foot={status ? formatDateTime(status.time) : '等待状态'}
      />
      <MetricCard
        icon={<RefreshCw size={14} />}
        title="运行同步"
        value={deployerDriftLabel(driftState)}
        foot={driftReason
          ? deployerDriftReasonLabel(driftReason)
          : deployerDriftHint(driftState)}
      />
      <MetricCard
        icon={<Rocket size={14} />}
        title="配置生效"
        value={publish.label}
        foot={publish.hint}
      />
    </div>
  );
}

export function StatusPanel({
  title,
  subtitle,
  icon,
  loading,
  loadingRows,
  loadingLabel,
  error,
  onRetry,
  children,
}: {
  title: string;
  subtitle: string;
  icon?: ReactNode;
  loading: boolean;
  loadingRows: number;
  loadingLabel: string;
  error: unknown;
  onRetry: () => void;
  children: ReactNode;
}) {
  return (
    <Panel title={title} subtitle={subtitle} action={icon}>
      {loading && <LoadingBlock rows={loadingRows} label={loadingLabel} />}
      {Boolean(error) && (
        <div className="panel-body">
          <ErrorState error={error} onRetry={onRetry} />
        </div>
      )}
      {children && <div className="panel-body stack gap-14">{children}</div>}
    </Panel>
  );
}

export function QueryStatusPanel<T>({
  title,
  subtitle,
  icon,
  query,
  loadingRows,
  loadingLabel,
  children,
}: {
  title: string;
  subtitle: string;
  icon?: ReactNode;
  query: AsyncData<T>;
  loadingRows: number;
  loadingLabel: string;
  children: (data: T) => ReactNode;
}) {
  return (
    <StatusPanel
      title={title}
      subtitle={subtitle}
      icon={icon}
      loading={query.loading}
      loadingRows={loadingRows}
      loadingLabel={loadingLabel}
      error={query.error}
      onRetry={query.reload}
    >
      {query.data !== undefined && children(query.data)}
    </StatusPanel>
  );
}

export function StatusSectionPanel<T>({
  title,
  subtitle,
  icon,
  data,
  missingNote,
  summary,
  actions,
  details,
}: {
  title: string;
  subtitle: string;
  icon?: ReactNode;
  data: T | null | undefined;
  missingNote: string;
  summary: (data: T) => ReactNode;
  actions?: (data: T) => ReactNode;
  details: (data: T) => ReactNode;
}) {
  return (
    <Panel title={title} subtitle={subtitle} action={icon}>
      {data !== undefined && (
        <div className="panel-body stack gap-14">
          {data ? (
            <>
              {summary(data)}
              {actions?.(data)}
              <AdvancedDetails>{details(data)}</AdvancedDetails>
            </>
          ) : (
            <InlineNote tone="warn">{missingNote}</InlineNote>
          )}
        </div>
      )}
    </Panel>
  );
}

export function DeployerStatusPanel({
  status,
  driftQuery,
  deployer,
  onReloadStatus,
}: {
  status: SystemStatus | undefined;
  driftQuery: AsyncData<DeployerDetail>;
  deployer: StatusPresentation;
  onReloadStatus: () => void;
}) {
  const drift = driftQuery.data?.drift;
  return (
    <Panel
      title="本地部署器"
      subtitle="部署应用能力与运行状态同步"
      action={(
        <button
          type="button"
          className="button small"
          onClick={() => {
            onReloadStatus();
            driftQuery.reload();
          }}
          disabled={driftQuery.loading}
          title="刷新本地部署器与同步状态"
        >
          <RefreshCw size={14} aria-hidden="true" /> 刷新
        </button>
      )}
    >
      <div className="panel-body stack gap-14">
        {status && (
          <dl className="kv">
            <KvRow label="部署器状态">
              <Tag tone={deployer.tone}>{deployer.label}</Tag>
            </KvRow>
            <KvRow label="正在应用">
              <span>{status.deployer.applying ? '是' : '否'}</span>
            </KvRow>
          </dl>
        )}

        {driftQuery.loading && (
          <LoadingBlock rows={4} label="正在检查部署同步状态" />
        )}
        {Boolean(driftQuery.error) && (
          <>
            <ErrorState error={driftQuery.error} onRetry={driftQuery.reload} />
            <InlineNote tone="warn">无法获取同步状态，请稍后重试。</InlineNote>
          </>
        )}
        {driftQuery.data && !drift && (
          <InlineNote tone="warn">服务未返回同步状态，暂时无法确认是否一致。</InlineNote>
        )}
        {drift && (
          <>
            <dl className="kv">
              <KvRow label="同步状态">
                <Tag tone={deployerDriftTone(drift.state)}>
                  {deployerDriftLabel(drift.state)}
                </Tag>
              </KvRow>
              <KvRow label="原因">
                {drift.reason ? deployerDriftReasonLabel(drift.reason) : '—'}
              </KvRow>
              <KvRow label="说明">
                {deployerDriftHint(drift.state)}
              </KvRow>
              {drift.checked_at && (
                <KvRow label="检查时间">{formatDateTime(drift.checked_at)}</KvRow>
              )}
            </dl>

            {drift.state === 'drifted' && (
              <InlineNote tone="danger">
                运行状态与当前部署不一致，请人工检查服务配置；此检查不会自动覆盖现有配置。
              </InlineNote>
            )}
            {drift.state === 'propagating' && (
              <InlineNote tone="info">
                正在同步最新部署，完成前暂不确认同步状态。
              </InlineNote>
            )}
            {drift.state !== 'in_sync'
              && drift.state !== 'drifted'
              && drift.state !== 'propagating' && (
              <InlineNote tone="warn">
                暂时无法确认运行状态与当前部署是否一致，请稍后刷新查看。
              </InlineNote>
            )}

            <AdvancedDetails>
              <dl className="kv">
                <KvRow label="传输方式">
                  <span className="mono">{driftQuery.data?.transport || '—'}</span>
                </KvRow>
                <KvRow label="部署器原始状态">
                  <span className="mono">{driftQuery.data?.status || '—'}</span>
                </KvRow>
                {driftQuery.data?.detail && (
                  <KvRow label="服务返回说明"><span>{driftQuery.data.detail}</span></KvRow>
                )}
                <KvRow label="原始同步状态"><span className="mono">{drift.state}</span></KvRow>
                {drift.reason && (
                  <KvRow label="原因编码"><span className="mono">{drift.reason}</span></KvRow>
                )}
                {drift.detail && (
                  <KvRow label="同步详情"><span>{drift.detail}</span></KvRow>
                )}
                {drift.checked_at && (
                  <KvRow label="检查时间原始值">
                    <span className="mono">{drift.checked_at}</span>
                  </KvRow>
                )}
                <KvRow label="当前生效记录">
                  {drift.active_apply_id ? (
                    <span className="mono">{drift.active_apply_id}</span>
                  ) : (
                    <span>—</span>
                  )}
                </KvRow>
                <KvRow label="生效配置摘要">
                  {drift.active_config_sha256
                    ? <code className="hash-cell">{drift.active_config_sha256}</code>
                    : <span>—</span>}
                </KvRow>
                <KvRow label="生效规则包摘要">
                  {drift.active_pack_sha256
                    ? <code className="hash-cell">{drift.active_pack_sha256}</code>
                    : <span>—</span>}
                </KvRow>
                <KvRow label="观测配置摘要">
                  {drift.observed_config_sha256
                    ? <code className="hash-cell">{drift.observed_config_sha256}</code>
                    : <span>—</span>}
                </KvRow>
                <KvRow label="观测规则包摘要">
                  {drift.observed_pack_id
                    ? <code className="hash-cell">{drift.observed_pack_id}</code>
                    : <span>—</span>}
                </KvRow>
              </dl>
            </AdvancedDetails>
          </>
        )}
      </div>
    </Panel>
  );
}
