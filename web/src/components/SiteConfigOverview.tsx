import { formatDateTime } from '../lib/format';
import type { PolicyDocument } from '../api/types';
import type { SiteConfigForm } from '../lib/siteConfig';
import {
  BlockLevelTag,
  FailModeTag,
  KvRow,
  ModeTag,
  Panel,
} from './ui';

export function SiteConfigOverview({
  siteId,
  isNew,
  siteName,
  activeRevision,
  updatedAt,
  etag,
  configSha,
  form,
  document,
}: {
  siteId: string | undefined;
  isNew: boolean;
  siteName: string;
  activeRevision: number;
  updatedAt: string | undefined;
  etag: string | null;
  configSha: string;
  form: SiteConfigForm | null;
  document: PolicyDocument | null;
}) {
  return (
    <Panel title="站点概览">
      <dl className="kv panel-kv">
        <KvRow label="站点名称"><span>{siteName}</span></KvRow>
        <KvRow label="当前生效版本">
          <span>{isNew ? '保存后生成版本 1' : `版本 ${activeRevision}`}</span>
        </KvRow>
        <KvRow label="最近保存时间">
          <span>{updatedAt ? formatDateTime(updatedAt) : '尚未保存'}</span>
        </KvRow>
        {form && (
          <>
            <KvRow label="监听器">
              <span>{form.listener_ids.length} 个</span>
            </KvRow>
            <KvRow label="站点域名">
              <span>{form.host.trim() || '尚未填写'}</span>
            </KvRow>
            <KvRow label="回源 Host">
              <span>{form.upstream_host.trim() || '$host'}</span>
            </KvRow>
            <KvRow label="上游协议">
              <span>{form.upstream.protocol === 'https' ? 'HTTPS' : 'HTTP'}</span>
            </KvRow>
            <KvRow label="上游服务器">
              <span>{form.upstream.servers.length} 台</span>
            </KvRow>
            <KvRow label="上游请求头">
              <span>{form.request_headers.length} 个</span>
            </KvRow>
            <KvRow label="客户端请求体上限">
              <span>
                {form.client_max_body_size.trim() === '0'
                  ? '不限制'
                  : form.client_max_body_size.trim() || '未填写'}
              </span>
            </KvRow>
            <KvRow label="TLS 证书">
              <span>{form.certificate_id ? '已配置' : '未配置'}</span>
            </KvRow>
            <KvRow label="自定义配置">
              <span>{form.custom_config.trim() ? '已配置' : '未配置'}</span>
            </KvRow>
            <KvRow label="拦截页面">
              <span>
                {form.block_page.mode === 'custom'
                  ? '本站点自定义'
                  : '继承全局'}
              </span>
            </KvRow>
          </>
        )}
        {document && (
          <>
            <KvRow label="模式"><ModeTag mode={document.mode} /></KvRow>
            <KvRow label="故障策略"><FailModeTag mode={document.fail_mode} /></KvRow>
            <KvRow label="通用档位">
              <BlockLevelTag level={document.waf.common.block_level} />
            </KvRow>
            <KvRow label="通用漏洞防护">
              <span>
                {document.waf.common.enabled ? '已启用' : '已停用'}
                {' · '}停用 {Object.values(document.waf.common.family_overrides).filter((enabled) => !enabled).length} 个子类
              </span>
            </KvRow>
            <KvRow label="漏洞防护规则">
              <span>
                {document.waf.vuln.enabled ? '已启用' : '已停用'}
                {' · '}停用 {Object.values(document.waf.vuln.family_overrides).filter((enabled) => !enabled).length} 个子类
                {' · '}覆盖 {Object.keys(document.waf.vuln.rule_overrides).length} 条规则
              </span>
            </KvRow>
            <KvRow label="白名单">
              <span>
                {document.allowlist.enabled ? '已启用' : '已停用'}
                {' · '}{document.allowlist.rules.length} 条
              </span>
            </KvRow>
            <KvRow label="例外规则">
              <span>
                {document.exceptions.enabled ? '已启用' : '已停用'}
                {' · '}{document.exceptions.rules.length} 条
              </span>
            </KvRow>
            <KvRow label="CC 限速">
              <span>
                {document.cc.enabled ? '已启用' : '已停用'}
                {' · '}{document.cc.rules.length} 条
              </span>
            </KvRow>
            <KvRow label="地域策略">
              <span>
                {document.geo.enabled ? '已启用' : '已停用'}
                {' · '}{document.geo.countries.length} 个国家或地区
              </span>
            </KvRow>
          </>
        )}
      </dl>
      <details className="advanced-details" style={{ padding: '0 16px 16px' }}>
        <summary>技术详情</summary>
        <dl className="kv top-gap">
          <KvRow label="站点标识">
            <span className="mono">{siteId ?? '—'}</span>
          </KvRow>
          <KvRow label="版本标识">
            <code>{etag ?? '—'}</code>
          </KvRow>
          <KvRow label="内容摘要">
            <code className="hash-cell">{configSha || '—'}</code>
          </KvRow>
        </dl>
      </details>
    </Panel>
  );
}
