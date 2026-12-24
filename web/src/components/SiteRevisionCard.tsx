import { useState } from 'react';
import { Eye, RotateCcw } from 'lucide-react';
import type {
  SiteNginxConfig,
  SiteRevision,
  SiteRevisionDetail,
} from '../api/types';
import { useApiClient } from '../api/context';
import { formatDateTime } from '../lib/format';
import {
  blockLevelLabel,
  failModeLabel,
  modeLabel,
} from '../lib/policyDisplay';
import { NginxConfigPreview } from './NginxConfigPreview';
import { InlineNote, KvRow, Tag } from './ui';

function revisionSummary(detail: SiteRevisionDetail) {
  const servers = detail.upstream?.servers?.length ?? 0;
  const policy = detail.policy;
  return {
    mode: policy.mode,
    failMode: policy.fail_mode,
    blockLevel: policy.waf.common.block_level,
    listeners: detail.listener_ids.length,
    host: detail.host,
    upstreamHost: detail.upstream_host ?? '',
    upstreamProtocol: detail.upstream?.protocol === 'https' ? 'HTTPS' : 'HTTP',
    requestHeaders: detail.request_headers?.length ?? 0,
    clientMaxBodySize: detail.client_max_body_size
      ?? detail.policy.waf.body.stream_limit,
    certificate: detail.certificate_id ? '已配置' : '未配置',
    servers,
    allowlist: policy.allowlist.rules.length,
    exceptions: policy.exceptions.rules.length,
    cc: policy.cc.rules.length,
    geo: policy.geo.enabled ? policy.geo.countries.length : 0,
    customRules: policy.waf.vuln.custom_rules?.length ?? 0,
    vulnRuleOverrides: Object.keys(policy.waf.vuln.rule_overrides).length,
    vulnFamiliesDisabled: Object.values(policy.waf.vuln.family_overrides)
      .filter((enabled) => !enabled).length,
    customConfig: Boolean(detail.custom_config),
  };
}

export function RevisionSummary({ detail }: { detail: SiteRevisionDetail }) {
  const summary = revisionSummary(detail);
  return (
    <dl className="kv">
      <KvRow label="防护模式">
        <span>{modeLabel(summary.mode)}</span>
      </KvRow>
      <KvRow label="故障模式">
        <span>{failModeLabel(summary.failMode)}</span>
      </KvRow>
      <KvRow label="通用档位">
        <span>{blockLevelLabel(summary.blockLevel)}</span>
      </KvRow>
      <KvRow label="监听器">
        <span>{summary.listeners} 个监听器</span>
      </KvRow>
      <KvRow label="站点域名">
        <span>{summary.host}</span>
      </KvRow>
      <KvRow label="回源 Host">
        <span>{summary.upstreamHost || '$host'}</span>
      </KvRow>
      <KvRow label="上游协议">
        <span>{summary.upstreamProtocol}</span>
      </KvRow>
      <KvRow label="上游服务器">
        <span>{summary.servers} 台</span>
      </KvRow>
      <KvRow label="上游请求头">
        <span>{summary.requestHeaders} 个</span>
      </KvRow>
      <KvRow label="客户端请求体上限">
        <span>{summary.clientMaxBodySize === 0 ? '不限制' : `${summary.clientMaxBodySize} 字节`}</span>
      </KvRow>
      <KvRow label="TLS 证书">
        <span>{summary.certificate}</span>
      </KvRow>
      <KvRow label="策略规则">
        <span>
          白名单 {summary.allowlist} ·
          {' '}例外 {summary.exceptions} ·
          {' '}CC {summary.cc} ·
          {' '}地域 {summary.geo} ·
          {' '}自定义 {summary.customRules} ·
          {' '}漏洞子类停用 {summary.vulnFamiliesDisabled} ·
          {' '}漏洞规则覆盖 {summary.vulnRuleOverrides}
        </span>
      </KvRow>
      <KvRow label="自定义配置">
        <span>{summary.customConfig ? '已配置' : '未配置'}</span>
      </KvRow>
    </dl>
  );
}

export function SiteRevisionCard({
  siteId,
  revision,
  active,
  restoring,
  restoreDisabled,
  onRestore,
}: {
  siteId: string;
  revision: SiteRevision;
  active: boolean;
  restoring: boolean;
  restoreDisabled: boolean;
  onRestore: (revision: number) => Promise<void>;
}) {
  const client = useApiClient();
  const [open, setOpen] = useState(false);
  const [detail, setDetail] = useState<SiteRevisionDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<unknown>(null);
  const [nginxConfig, setNginxConfig] = useState<SiteNginxConfig | null>(null);
  const [nginxLoading, setNginxLoading] = useState(false);
  const [nginxError, setNginxError] = useState<unknown>(null);

  const toggleDetail = async () => {
    if (open) {
      setOpen(false);
      setDetail(null);
      setDetailError(null);
      return;
    }
    if (detailLoading) return;
    setOpen(true);
    setNginxConfig(null);
    setNginxError(null);
    setDetailLoading(true);
    setDetailError(null);
    try {
      setDetail(await client.getSiteRevision(siteId, revision.revision));
    } catch (error) {
      setDetail(null);
      setDetailError(error);
    } finally {
      setDetailLoading(false);
    }
  };

  const toggleNginxConfig = async () => {
    if (nginxConfig?.revision === revision.revision) {
      setNginxConfig(null);
      setNginxError(null);
      return;
    }
    if (nginxLoading) return;
    setNginxLoading(true);
    setNginxError(null);
    try {
      setNginxConfig(
        await client.getSiteRevisionNginxConfig(siteId, revision.revision),
      );
    } catch (error) {
      setNginxConfig(null);
      setNginxError(error);
    } finally {
      setNginxLoading(false);
    }
  };

  return (
    <div
      className="stack gap-8"
      style={{
        padding: 10,
        borderRadius: 6,
        border: '1px solid var(--line)',
        background: 'var(--surface-3)',
      }}
    >
      <div className="section-heading">
        <div>
          <strong>版本 {revision.revision}</strong>
          {active && <Tag tone="ok">当前生效</Tag>}
        </div>
        <div className="actions">
          <button
            type="button"
            className="button small"
            onClick={() => void toggleDetail()}
            disabled={detailLoading}
          >
            <Eye size={13} /> {open ? '收起' : '查看'}
          </button>
          {!active && (
            <button
              type="button"
              className="button small primary"
              onClick={() => void onRestore(revision.revision)}
              disabled={restoreDisabled}
            >
              <RotateCcw size={13} />
              {restoring ? '恢复中…' : '恢复并生效'}
            </button>
          )}
        </div>
      </div>
      <span className="micro muted">
        保存于 {formatDateTime(revision.created_at)}
      </span>

      {open && (
        <div className="stack gap-10">
          {detailLoading && (
            <span className="micro muted">正在读取版本详情…</span>
          )}
          {Boolean(detailError) && (
            <InlineNote tone="danger">
              读取该版本失败，请稍后重试。
            </InlineNote>
          )}
          {detail?.revision === revision.revision && (
            <RevisionSummary detail={detail} />
          )}
          <div className="section-heading">
            <div>
              <strong>站点 Nginx 配置</strong>
              <div className="micro muted">
                按该版本保存的站点配置与当前监听器只读渲染
              </div>
            </div>
            <button
              type="button"
              className="button small"
              onClick={() => void toggleNginxConfig()}
              disabled={nginxLoading}
            >
              {nginxConfig?.revision === revision.revision
                ? '收起 Nginx 配置'
                : '查看 Nginx 配置'}
            </button>
          </div>
          {nginxLoading && (
            <span className="micro muted">正在生成 Nginx 配置…</span>
          )}
          {Boolean(nginxError) && (
            <InlineNote tone="danger">
              无法生成该版本的 Nginx 配置，请检查监听器是否仍然存在或配置是否有效。
            </InlineNote>
          )}
          {nginxConfig && nginxConfig.revision === revision.revision && (
            <NginxConfigPreview
              filename={nginxConfig.filename}
              sha256={nginxConfig.sha256}
              content={nginxConfig.content}
              ariaLabel={`版本 ${revision.revision} 的 Nginx 配置`}
            />
          )}
        </div>
      )}
    </div>
  );
}
