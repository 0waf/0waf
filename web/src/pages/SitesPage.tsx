import { useMemo, useState } from 'react';
import { MODE_OPTIONS } from '../lib/policyDisplay';
import { Link } from 'react-router-dom';
import { ExternalLink, Globe2, Plus, Search, SlidersHorizontal, Trash2 } from 'lucide-react';
import { useApiClient } from '../api/context';
import { siteWriteProblem } from '../lib/problemPresentation';
import { useAsyncData } from '../hooks/useAsyncData';
import { formatDateTime } from '../lib/format';
import { siteWriteInputFromDetail } from '../lib/siteConfig';
import type { Site, SiteMode } from '../api/types';
import {
  EmptyState,
  ErrorState,
  LoadingBlock,
  Panel,
  Tag,
} from '../components/ui';
import { usePageSubtitle } from '../components/PageChrome';
import { PageToolbar } from '../components/PageToolbar';
import { useToast } from '../state/ToastContext';

function modeSwitchError(error: unknown): string {
  return siteWriteProblem(error, {
    fallbackHeading: '切换防护模式失败',
    fallbackHint: '未能切换防护模式，请稍后重试。',
    overrides: {
      409: { hint: '配置生效失败，线上配置保持不变。' },
      412: { hint: '站点配置已被其他操作更新，请刷新列表后重试。' },
      503: { hint: '部署服务暂时不可用，请稍后重试。' },
    },
  });
}

function siteDeleteError(error: unknown): string {
  return siteWriteProblem(error, {
    fallbackHeading: '删除防护站点失败',
    fallbackHint: '未能删除站点，请稍后重试。',
    overrides: {
      404: { hint: '站点不存在，可能已被删除，请刷新列表后重试。' },
      412: { hint: '站点配置已被其他操作更新，请刷新列表后重试。' },
      503: { hint: '本地部署器暂时不可用，站点未删除，请稍后重试。' },
    },
  });
}

export function SitesPage() {
  const client = useApiClient();
  const toast = useToast();
  const [query, setQuery] = useState('');
  const [switchingID, setSwitchingID] = useState<string | null>(null);
  const [deletingID, setDeletingID] = useState<string | null>(null);
  const sites = useAsyncData('sites', () => client.listSites());
  const items = sites.data ?? null;

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const rows = items ?? [];
    if (!needle) return rows;
    return rows.filter((site) =>
      [site.name, site.host ?? '', site.url ?? '', site.mode, site.fail_mode, site.block_level]
        .some((value) => value.toLowerCase().includes(needle)),
    );
  }, [query, items]);
  usePageSubtitle('每个站点包含监听器与域名、单一上游池和防护策略；保存配置后立即生效。');

  const switchMode = async (site: Site, nextMode: SiteMode) => {
    if (!items || switchingID || deletingID || nextMode === site.mode) return;
    setSwitchingID(site.id);
    try {
      const detail = await client.getSite(site.id);
      if (!detail.etag) {
        throw new Error('站点内容尚未同步，请稍后重试。');
      }
      const updated = await client.updateSite(
        site.id,
        siteWriteInputFromDetail(detail, {
          policy: { ...detail.policy, mode: nextMode },
        }),
        detail.etag,
      );
      sites.reload();
      toast.success(
        '防护模式已切换',
        `${site.name} 当前为${updated.policy.mode === 'enforce' ? '阻断' : '仅观察'}模式`,
      );
    } catch (error) {
      toast.error('切换防护模式失败', new Error(modeSwitchError(error)));
    } finally {
      setSwitchingID(null);
    }
  };

  const removeSite = async (site: Site) => {
    if (deletingID || switchingID) return;
    if (!window.confirm(
      `确定删除防护站点“${site.name}”？\n\n`
        + '删除后将立即停止该站点转发并移除全部配置版本，无法恢复。',
    )) {
      return;
    }
    setDeletingID(site.id);
    try {
      const detail = await client.getSite(site.id);
      if (!detail.etag) {
        throw new Error('站点内容尚未同步，请稍后重试。');
      }
      await client.deleteSite(site.id, detail.etag);
      toast.success('防护站点已删除', site.name);
      sites.reload();
    } catch (error) {
      toast.error('删除防护站点失败', new Error(siteDeleteError(error)));
    } finally {
      setDeletingID(null);
    }
  };

  return (
    <div className="page">
      <h1 className="sr-only">防护站点</h1>

      <PageToolbar
        leading={(
          <>
            <label className="search-field">
              <Search size={15} aria-hidden="true" />
              <input
                aria-label="搜索站点"
                placeholder="搜索站点名称、模式或档位"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </label>
            <span className="toolbar-meta">
              <SlidersHorizontal size={14} aria-hidden="true" />
              {items ? `${filtered.length} / ${items.length} 个站点` : '正在加载'}
            </span>
          </>
        )}
        actions={(
          <>
            <Link className="button small" to="/listeners">监听器</Link>
            <Link className="button small primary" to="/sites/new">
              <Plus size={14} /> 新建防护站点
            </Link>
          </>
        )}
        actionsLabel="站点操作"
      />

      <Panel>
        {sites.loading && <LoadingBlock rows={6} label="正在加载站点列表" />}
        {Boolean(sites.error) && (
          <div className="panel-body">
            <ErrorState error={sites.error} onRetry={sites.reload} />
          </div>
        )}
        {items && items.length === 0 && (
          <EmptyState
            title="还没有防护站点"
            description="先添加监听器，再创建防护站点。保存站点配置后会立即生效。"
            action={(
              <div className="actions">
                <Link className="button" to="/listeners">添加监听器</Link>
                <Link className="button primary" to="/sites/new">
                  <Plus size={15} /> 新建防护站点
                </Link>
              </div>
            )}
          />
        )}
        {items && items.length > 0 && filtered.length === 0 && (
          <EmptyState
            title="没有匹配的站点"
            description="调整搜索词，或清空搜索查看全部站点。"
            action={(
              <button type="button" className="button" onClick={() => setQuery('')}>
                清空搜索
              </button>
            )}
          />
        )}
        {filtered.length > 0 && (
          <div className="table-scroll" role="region" aria-label="防护站点表格" tabIndex={0}>
            <table className="data-table">
              <caption className="sr-only">防护站点列表</caption>
              <thead>
                <tr>
                  <th scope="col">站点</th>
                  <th scope="col">站点地址</th>
                  <th scope="col">防护模式</th>
                  <th scope="col">当前状态</th>
                  <th scope="col">更新时间</th>
                  <th scope="col"><span className="sr-only">操作</span></th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((site) => (
                  <tr key={site.id}>
                    <td>
                      <Link className="site-cell" to={`/sites/${encodeURIComponent(site.id)}`}>
                        <span className="site-avatar"><Globe2 size={16} /></span>
                        <span className="site-cell-text">
                          <span className="site-name">{site.name}</span>
                        </span>
                      </Link>
                    </td>
                    <td>
                      {site.url ? (
                        <a
                          className="site-url"
                          href={site.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          title="在新页面打开站点"
                        >
                          <span className="mono">{site.url}</span>
                          <ExternalLink size={13} aria-hidden="true" />
                        </a>
                      ) : (
                        <span className="micro muted">未绑定监听器</span>
                      )}
                    </td>
                    <td>
                      <select
                        className={`select mode-select ${site.mode === 'enforce' ? 'is-enforce' : 'is-observe'}`}
                        aria-label={`切换 ${site.name} 的防护模式`}
                        value={site.mode}
                        disabled={switchingID !== null || deletingID !== null}
                        onChange={(event) => {
                          void switchMode(site, event.target.value as SiteMode);
                        }}
                      >
                        {MODE_OPTIONS.map((option) => (
                          <option key={option.value} value={option.value}>{option.label}</option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <Tag tone="ok">已生效 · 版本 {site.active_revision}</Tag>
                    </td>
                    <td><span className="mono micro">{formatDateTime(site.updated_at)}</span></td>
                    <td className="row-action">
                      <div className="row-actions">
                        <Link
                          className="button small"
                          to={`/sites/${encodeURIComponent(site.id)}`}
                        >
                          编辑配置
                        </Link>
                        <button
                          type="button"
                          className="button small ghost"
                          disabled={deletingID !== null || switchingID !== null}
                          onClick={() => void removeSite(site)}
                        >
                          <Trash2 size={13} />
                          {' '}
                          {deletingID === site.id ? '删除中…' : '删除'}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
