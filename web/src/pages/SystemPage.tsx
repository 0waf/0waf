import { Link } from 'react-router-dom';
import {
  ArrowLeft,
  Database,
  KeyRound,
  PackageCheck,
  RefreshCw,
  Rocket,
  ScrollText,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useApiClient } from '../api/context';
import { useAsyncData } from '../hooks/useAsyncData';
import { formatDateTime, formatUptime } from '../lib/format';
import {
  auditState,
  authState,
  certificateSummary,
  deployerState,
  eventsState,
  packState,
  publishState,
  overallSystemState,
  serviceState,
  syslogState,
  type StatusPresentation,
} from '../lib/systemPresentation';
import {
  AdvancedDetails,
  ErrorState,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
} from '../components/ui';
import {
  DeployerStatusPanel,
  QueryStatusPanel,
  StatusSectionPanel,
  SystemOverviewCards,
} from '../components/SystemPanels';

export function SystemPage() {
  const client = useApiClient();
  const health = useAsyncData('system-health', () => client.getHealth());
  const status = useAsyncData('system-status', () => client.getSystemStatus());
  const deployerDrift = useAsyncData(
    'system-deployer',
    () => client.getSystemDeployer(),
  );
  const statusData = status.data;
  const healthPresentation = serviceState(health.data?.status);
  const overallPresentation: StatusPresentation = overallSystemState({
    healthStatus: health.data?.status,
    healthError: health.error,
    status: statusData,
    statusError: status.error,
  });
  const publish = publishState(statusData?.publish?.status);
  const deployer = deployerState(statusData?.deployer.status);
  const events = eventsState(statusData?.events?.status);
  const storage = serviceState(statusData?.storage.status);
  const pack = packState(statusData?.pack.status);
  const certificates = certificateSummary(statusData?.certificates);
  const auth = authState(statusData?.auth);
  const audit = auditState(statusData?.audit);
  const syslog = syslogState(statusData?.syslog?.status);

  const refreshAll = () => {
    health.reload();
    status.reload();
    deployerDrift.reload();
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">运行状态</p>
          <h1 className="page-title">系统状态</h1>
          <p className="page-subtitle">
            查看服务运行、存储、规则数据、证书、认证、审计、日志外发与本地部署器的当前状态。
          </p>
        </div>
        <div className="actions">
          <Link className="button" to="/"><ArrowLeft size={15} /> 返回总览</Link>
          <button
            type="button"
            className="button"
            onClick={refreshAll}
            disabled={health.loading || status.loading || deployerDrift.loading}
          >
            <RefreshCw size={15} /> 刷新全部
          </button>
        </div>
      </div>

      <SystemOverviewCards
        overall={overallPresentation}
        status={statusData}
        driftState={deployerDrift.data?.drift?.state}
        driftReason={deployerDrift.data?.drift?.reason}
        publish={publish}
      />

      {!statusData && (
        <Panel
          title="系统状态"
          subtitle="读取控制面存储、规则、事件、认证与审计状态"
        >
          {status.loading ? (
            <LoadingBlock rows={6} label="正在加载系统状态" />
          ) : (
            <div className="panel-body">
              <ErrorState error={status.error} onRetry={status.reload} />
            </div>
          )}
        </Panel>
      )}

      <div className="layout-main">
          <div className="stack">
            <QueryStatusPanel
              title="服务健康"
              subtitle="服务运行状态与基本信息"
              icon={<ShieldCheck size={16} aria-hidden="true" />}
              query={health}
              loadingRows={3}
              loadingLabel="正在加载服务健康状态"
            >
              {(healthData) => (
                <>
                  <dl className="kv">
                    <KvRow label="服务状态">
                      <Tag tone={healthPresentation.tone}>{healthPresentation.label}</Tag>
                    </KvRow>
                    <KvRow label="版本">
                      <span>{statusData?.version || '未知'}</span>
                    </KvRow>
                    <KvRow label="运行时长">
                      <span>{statusData ? formatUptime(statusData.uptime_seconds) : '未知'}</span>
                    </KvRow>
                    <KvRow label="服务端时间">
                      <span>{formatDateTime(healthData.time)}</span>
                    </KvRow>
                  </dl>
                  <AdvancedDetails>
                    <dl className="kv">
                      <KvRow label="服务名称"><span className="mono">{healthData.service}</span></KvRow>
                      <KvRow label="服务角色"><span className="mono">{healthData.role}</span></KvRow>
                      <KvRow label="原始状态"><span className="mono">{healthData.status}</span></KvRow>
                      {statusData && (
                        <>
                          <KvRow label="总体状态"><span className="mono">{statusData.status}</span></KvRow>
                          <KvRow label="状态时间"><span className="mono">{statusData.time}</span></KvRow>
                        </>
                      )}
                    </dl>
                  </AdvancedDetails>
                </>
              )}
            </QueryStatusPanel>

            <StatusSectionPanel
              title="控制存储"
              subtitle="站点、策略、证书与审计数据的存储状态"
              icon={<Database size={16} aria-hidden="true" />}
              data={statusData ? statusData.storage ?? null : undefined}
              missingNote="服务未提供存储状态。"
              summary={() => (
                <dl className="kv">
                  <KvRow label="存储状态">
                    <Tag tone={storage.tone}>{storage.label}</Tag>
                  </KvRow>
                </dl>
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="存储类型"><span className="mono">{data.driver}</span></KvRow>
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="日志模式"><span className="mono">{data.journal_mode}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="规则数据"
              subtitle="防护规则集的编译与加载状态"
              icon={<PackageCheck size={16} aria-hidden="true" />}
              data={statusData ? statusData.pack ?? null : undefined}
              missingNote="服务未提供规则数据状态。"
              summary={() => (
                <dl className="kv">
                  <KvRow label="数据状态">
                    <Tag tone={pack.tone}>{pack.label}</Tag>
                  </KvRow>
                </dl>
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="格式版本"><span className="mono">v{data.format_version}</span></KvRow>
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="配置生效"
              subtitle="保存监听器或站点配置后自动校验、reload 并确认运行状态"
              icon={<Rocket size={16} aria-hidden="true" />}
              data={statusData ? statusData.publish ?? null : undefined}
              missingNote="服务未提供配置生效状态。"
              summary={() => (
                <dl className="kv">
                  <KvRow label="生效方式状态">
                    <Tag tone={publish.tone}>{publish.label}</Tag>
                  </KvRow>
                  <KvRow label="生效方式"><span>{publish.hint}</span></KvRow>
                </dl>
              )}
              actions={() => (
                <div className="actions">
                  <Link className="button small" to="/sites">管理防护站点</Link>
                </div>
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="配置产物目录">
                    <code>{data.artifacts_root ?? '未配置'}</code>
                  </KvRow>
                  <KvRow label="已应用标记">
                    <span className="mono">{String(data.applied)}</span>
                  </KvRow>
                  <KvRow label="已生效标记">
                    <span className="mono">{String(data.reloaded)}</span>
                  </KvRow>
                  {data.detail && (
                    <KvRow label="服务返回说明"><span>{data.detail}</span></KvRow>
                  )}
                </dl>
              )}
            />
          </div>

          <div className="stack">
            <DeployerStatusPanel
              status={statusData}
              driftQuery={deployerDrift}
              deployer={deployer}
              onReloadStatus={status.reload}
            />

            <StatusSectionPanel
              title="事件服务"
              subtitle="攻击日志查询与统计"
              icon={<ShieldAlert size={16} aria-hidden="true" />}
              data={statusData ? statusData.events ?? null : undefined}
              missingNote="服务未提供事件服务状态。"
              summary={() => (
                <dl className="kv">
                  <KvRow label="服务状态">
                    <Tag tone={events.tone}>{events.label}</Tag>
                  </KvRow>
                </dl>
              )}
              actions={(data) => (
                data.status === 'ok' ? (
                  <div>
                    <Link className="button small" to="/events">查看攻击日志</Link>
                  </div>
                ) : (
                  <InlineNote tone="warn">事件查询当前不可用，请稍后重试。</InlineNote>
                )
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="服务返回说明"><span>{data.detail}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="日志外发"
              subtitle="Syslog 外发连接与来源队列状态"
              icon={<Send size={16} aria-hidden="true" />}
              data={statusData ? statusData.syslog ?? null : undefined}
              missingNote="服务未提供日志外发状态。"
              summary={(data) => (
                <dl className="kv">
                  <KvRow label="运行状态">
                    <Tag tone={syslog.tone}>{syslog.label}</Tag>
                  </KvRow>
                  <KvRow label="来源开关">
                    <span>{data.enabled ? '已启用' : '已关闭'}</span>
                  </KvRow>
                  {data.has_override && (
                    <KvRow label="配置来源"><Tag tone="info">UI 覆盖</Tag></KvRow>
                  )}
                </dl>
              )}
              actions={() => (
                <div>
                  <Link className="button small" to="/syslog">配置日志外发</Link>
                </div>
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="已配置目标"><span className="mono">{String(data.configured)}</span></KvRow>
                  <KvRow label="已连接"><span className="mono">{String(data.connected)}</span></KvRow>
                  <KvRow label="累计丢弃"><span>{data.dropped}</span></KvRow>
                  <KvRow label="服务返回说明"><span>{data.detail || '—'}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="证书服务"
              subtitle="证书导入与文件生成"
              icon={<ShieldCheck size={16} aria-hidden="true" />}
              data={statusData ? statusData.certificates ?? null : undefined}
              missingNote="服务未提供证书服务状态。"
              summary={(data) => (
                <dl className="kv">
                  <KvRow label="服务状态">
                    <Tag tone={certificates.tone}>{certificates.label}</Tag>
                  </KvRow>
                  <KvRow label="证书导入">
                    <Tag tone={data.available ? 'ok' : 'danger'}>
                      {data.available ? '可用' : '不可用'}
                    </Tag>
                  </KvRow>
                  <KvRow label="证书文件生成">
                    <Tag tone={data.materialization_configured ? 'ok' : 'warn'}>
                      {data.materialization_configured ? '已配置' : '未配置'}
                    </Tag>
                  </KvRow>
                </dl>
              )}
              actions={(data) => (
                data.available ? (
                  <div>
                    <Link className="button small" to="/certificates">打开证书管理</Link>
                  </div>
                ) : (
                  <InlineNote tone="warn">证书服务当前不可用，请稍后重试。</InlineNote>
                )
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="已配置"><span className="mono">{String(data.configured)}</span></KvRow>
                  <KvRow label="可用"><span className="mono">{String(data.available)}</span></KvRow>
                  <KvRow label="文件生成已配置">
                    <span className="mono">{String(data.materialization_configured)}</span>
                  </KvRow>
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="服务返回说明"><span>{data.detail || '—'}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="认证保护"
              subtitle="管理员登录与会话保护"
              icon={<KeyRound size={16} aria-hidden="true" />}
              data={statusData ? statusData.auth ?? null : undefined}
              missingNote="服务未提供认证状态。"
              summary={(data) => (
                <dl className="kv">
                  <KvRow label="保护状态">
                    <Tag tone={auth.tone}>{auth.label}</Tag>
                  </KvRow>
                  <KvRow label="登录保护">
                    <span>{data.enabled ? '已启用' : '未启用'}</span>
                  </KvRow>
                </dl>
              )}
              actions={(data) => (
                !data.available && (
                  <InlineNote tone="warn">登录保护当前不可用，请检查服务配置。</InlineNote>
                )
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="已启用"><span className="mono">{String(data.enabled)}</span></KvRow>
                  <KvRow label="可用"><span className="mono">{String(data.available)}</span></KvRow>
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="服务返回说明"><span>{data.detail || '—'}</span></KvRow>
                </dl>
              )}
            />

            <StatusSectionPanel
              title="审计服务"
              subtitle="操作记录查询与导出"
              icon={<ScrollText size={16} aria-hidden="true" />}
              data={statusData ? statusData.audit ?? null : undefined}
              missingNote="服务未提供审计服务状态。"
              summary={(data) => (
                <dl className="kv">
                  <KvRow label="服务状态">
                    <Tag tone={audit.tone}>{audit.label}</Tag>
                  </KvRow>
                  <KvRow label="记录写入">
                    <span>{data.available ? '可用' : '不可用'}</span>
                  </KvRow>
                </dl>
              )}
              actions={(data) => (
                data.available ? (
                  <div>
                    <Link className="button small" to="/audit">打开审计日志</Link>
                  </div>
                ) : (
                  <InlineNote tone="warn">审计服务当前不可用，请稍后重试。</InlineNote>
                )
              )}
              details={(data) => (
                <dl className="kv">
                  <KvRow label="可用"><span className="mono">{String(data.available)}</span></KvRow>
                  <KvRow label="原始状态"><span className="mono">{data.status}</span></KvRow>
                  <KvRow label="服务返回说明"><span>{data.detail || '—'}</span></KvRow>
                </dl>
              )}
            />
          </div>
      </div>
    </div>
  );
}
