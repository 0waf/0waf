import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Ban, Plus, RefreshCw, ShieldOff, Trash2 } from 'lucide-react';
import type {
  ActiveBanEntry,
  BanPolicy,
  BanRule,
  BanScope,
  Site,
} from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useAsyncData } from '../hooks/useAsyncData';
import { remainingBanSeconds, visibleActiveAutoBans } from '../lib/banDisplay';
import { formatDateTime } from '../lib/format';
import { missingETagError } from '../lib/problemPresentation';
import { ResourceProblem } from '../components/ResourceProblem';
import { usePageSubtitle } from '../components/PageChrome';
import { PageToolbar } from '../components/PageToolbar';
import {
  EmptyState,
  Field,
  InlineNote,
  LoadingBlock,
  Panel,
  Tag,
  Toggle,
  fieldClass,
  humanizeProblem,
} from '../components/ui';
import { useToast } from '../state/ToastContext';

type BanTab = 'list' | 'config';
type TtlPreset = '300' | '3600' | '14400' | '86400' | '604800' | 'permanent' | 'custom';

const TTL_OPTIONS: Array<{ value: TtlPreset; label: string }> = [
  { value: '300', label: '5 分钟' },
  { value: '3600', label: '1 小时' },
  { value: '14400', label: '4 小时' },
  { value: '86400', label: '24 小时' },
  { value: '604800', label: '7 天' },
  { value: 'permanent', label: '永久' },
  { value: 'custom', label: '自定义时间' },
];

interface BanPolicyForm {
  enabled: boolean;
  threshold: string;
  windowSeconds: string;
  tiers: string[];
  banScope: BanScope;
}

function policyFormFrom(policy: BanPolicy): BanPolicyForm {
  return {
    enabled: policy.enabled,
    threshold: String(policy.threshold),
    windowSeconds: String(policy.window_seconds),
    tiers: policy.tiers_seconds.map(String),
    banScope: policy.ban_scope,
  };
}

function siteName(siteID: string | undefined, sites: Site[]): string {
  if (!siteID) return '—';
  return sites.find((site) => site.id === siteID)?.name ?? siteID;
}

function scopeLabel(scope: BanScope): string {
  return scope === 'global' ? '全局' : '站点';
}

function formatRemaining(seconds: number): string {
  if (seconds <= 0) return '已到期';
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hours > 0) return `${hours} 小时 ${minutes} 分钟`;
  if (minutes > 0) return `${minutes} 分钟 ${secs} 秒`;
  return `${secs} 秒`;
}

function expiresAtFromPreset(preset: TtlPreset, customValue: string): string | null | undefined {
  if (preset === 'permanent') return null;
  if (preset === 'custom') {
    if (!customValue) return undefined;
    const parsed = new Date(customValue);
    if (Number.isNaN(parsed.getTime())) return undefined;
    return parsed.toISOString();
  }
  return new Date(Date.now() + Number(preset) * 1000).toISOString();
}

export function BansPage() {
  const client = useApiClient();
  const toast = useToast();
  const sitesQuery = useAsyncData('ban-page-sites', () => client.listSites());
  const manualQuery = useAsyncData('ban-page-manual', () => client.listBans());
  const autoQuery = useAsyncData('ban-page-auto', () =>
    client.listActiveBans({ kind: 'auto', status: 'active', limit: 500 }),
  );
  const policyQuery = useAsyncData('ban-page-policy', () => client.getBanPolicy());
  const action = useAsyncAction<'create' | 'unban' | 'policy'>();

  const [tab, setTab] = useState<BanTab>('list');
  const [showCreate, setShowCreate] = useState(false);
  const [scope, setScope] = useState<BanScope>('site');
  const [siteID, setSiteID] = useState('');
  const [cidr, setCIDR] = useState('');
  const [note, setNote] = useState('');
  const [ttl, setTTL] = useState<TtlPreset>('86400');
  const [customExpiry, setCustomExpiry] = useState('');
  const [formError, setFormError] = useState('');
  const [policyForm, setPolicyForm] = useState<BanPolicyForm | null>(null);
  const [policyError, setPolicyError] = useState('');

  const sites = sitesQuery.data ?? [];
  const manual = manualQuery.data ?? [];
  const auto = autoQuery.data?.auto ?? [];
  const busy = action.busy !== null;
  const [nowMs, setNowMs] = useState(() => Date.now());
  const autoSnapshotAt = useMemo(() => Date.now(), [autoQuery.data]);
  const autoElapsed = Math.max(0, Math.floor((nowMs - autoSnapshotAt) / 1000));
  const visibleAuto = visibleActiveAutoBans(auto, autoElapsed);
  const locallyExpiredAuto = Math.max(0, auto.length - visibleAuto.length);
  const autoTotal = Math.max(
    visibleAuto.length,
    (autoQuery.data?.auto_total ?? auto.length) - locallyExpiredAuto,
  );

  useEffect(() => {
    if (policyQuery.data && policyForm === null) {
      setPolicyForm(policyFormFrom(policyQuery.data));
    }
  }, [policyQuery.data, policyForm]);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const reloadAll = () => {
    manualQuery.reload();
    autoQuery.reload();
    policyQuery.reload();
  };

  const createBan = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setFormError('');
    if (!cidr.trim()) {
      setFormError('请输入要封禁的 IP 或 CIDR。');
      return;
    }
    if (scope === 'site' && !siteID) {
      setFormError('站点级封禁必须选择站点。');
      return;
    }
    const expires = expiresAtFromPreset(ttl, customExpiry);
    if (expires === undefined) {
      setFormError('请选择有效的过期时间。');
      return;
    }
    await action.run('create', async () => {
      try {
        await client.createBan({
          scope,
          site_id: scope === 'site' ? siteID : undefined,
          cidr: cidr.trim(),
          note: note.trim(),
          enabled: true,
          expires_at: expires,
        });
        toast.success('封禁已生效', `${scopeLabel(scope)} · ${cidr.trim()}`);
        setCIDR('');
        setNote('');
        setShowCreate(false);
        manualQuery.reload();
      } catch (caught) {
        const message = humanizeProblem(caught).hint;
        setFormError(message);
        throw caught;
      }
    });
  };

  const unbanManual = async (rule: BanRule) => {
    if (!window.confirm(`确定解封 ${rule.cidr}？`)) return;
    await action.run('unban', async () => {
      try {
        const current = await client.getBan(rule.id);
        if (!current.etag) throw missingETagError();
        await client.deleteBan(rule.id, current.etag);
        toast.success('已解封手动封禁', rule.cidr);
        manualQuery.reload();
      } catch (caught) {
        toast.error('解封失败', new Error(humanizeProblem(caught).hint));
        throw caught;
      }
    });
  };

  const unbanAuto = async (entry: ActiveBanEntry) => {
    if (!window.confirm(`确定解除自动封禁 ${entry.ip}？`)) return;
    await action.run('unban', async () => {
      try {
        await client.unbanAuto({
          scope: entry.scope,
          site_id: entry.site_id,
          ip: entry.ip,
        });
        toast.success('已解除自动封禁', entry.ip);
        autoQuery.reload();
      } catch (caught) {
        toast.error('解封失败', new Error(humanizeProblem(caught).hint));
        throw caught;
      }
    });
  };

  const savePolicy = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setPolicyError('');
    if (!policyForm || !policyQuery.data) return;
    const threshold = Number(policyForm.threshold);
    const windowSeconds = Number(policyForm.windowSeconds);
    const tiers = policyForm.tiers.map((value) => Number(value));
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100000) {
      setPolicyError('阈值必须是 1..100000 的整数。');
      return;
    }
    if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 86400) {
      setPolicyError('统计窗口必须是 1..86400 秒。');
      return;
    }
    if (
      tiers.length < 1
      || tiers.length > 8
      || tiers.some((value) => !Number.isInteger(value) || value < 1 || value > 604800)
    ) {
      setPolicyError('档位时长必须是 1..8 项、每项 1..604800 秒的整数。');
      return;
    }
    const etag = policyQuery.data.etag;
    if (!etag) {
      setPolicyError('缺少配置版本标识，请刷新后重试。');
      return;
    }
    await action.run('policy', async () => {
      try {
        const saved = await client.updateBanPolicy(
          {
            enabled: policyForm.enabled,
            threshold,
            window_seconds: windowSeconds,
            tiers_seconds: tiers,
            ban_scope: policyForm.banScope,
          },
          etag,
        );
        setPolicyForm(policyFormFrom(saved));
        toast.success(
          '封禁配置已保存',
          saved.enabled ? '自动封禁已启用' : '自动封禁已关闭，仅保留拦截',
        );
        policyQuery.reload();
        autoQuery.reload();
      } catch (caught) {
        setPolicyError(humanizeProblem(caught).hint);
        throw caught;
      }
    });
  };

  const updateTier = (index: number, value: string) => {
    setPolicyForm((current) => {
      if (!current) return current;
      const tiers = [...current.tiers];
      tiers[index] = value;
      return { ...current, tiers };
    });
  };
  usePageSubtitle('手动封禁与自动临时封禁；配置修改通过本地管理通道热更新，不触发 NGINX reload。');

  return (
    <div className="page">
      <h1 className="sr-only">封禁管理</h1>

      <PageToolbar
        leading={(
          <div className="tab-bar" role="tablist" aria-label="封禁页签">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'list'}
              className={`tab ${tab === 'list' ? 'active' : ''}`}
              onClick={() => setTab('list')}
            >
              封禁列表
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'config'}
              className={`tab ${tab === 'config' ? 'active' : ''}`}
              onClick={() => setTab('config')}
            >
              封禁配置
            </button>
          </div>
        )}
        actions={(
          <>
            <button
              type="button"
              className="button small"
              onClick={reloadAll}
              disabled={manualQuery.loading || autoQuery.loading || policyQuery.loading}
            >
              <RefreshCw size={14} /> 刷新
            </button>
            {tab === 'list' && (
              <button
                type="button"
                className="button small primary"
                onClick={() => setShowCreate((current) => !current)}
                disabled={busy}
              >
                {showCreate ? <ShieldOff size={14} /> : <Plus size={14} />}
                {showCreate ? '收起表单' : '添加封禁 IP'}
              </button>
            )}
          </>
        )}
        actionsLabel="封禁操作"
      />

      {tab === 'list' && (
        <div className="stack gap-14">
          {showCreate && (
            <Panel title="添加手动封禁" subtitle="手动封禁不受自动封禁开关影响，仍然生效。">
              <form className="panel-body stack gap-14" onSubmit={(event) => void createBan(event)}>
                <div className="form-grid">
                  <Field label="作用域" htmlFor="ban-scope" required>
                    <select
                      id="ban-scope"
                      className="select"
                      value={scope}
                      onChange={(event) => setScope(event.target.value as BanScope)}
                    >
                      <option value="site">站点级（默认）</option>
                      <option value="global">全局</option>
                    </select>
                  </Field>
                  <Field label="站点" htmlFor="ban-site" required={scope === 'site'}>
                    <select
                      id="ban-site"
                      className="select"
                      value={siteID}
                      disabled={scope === 'global'}
                      onChange={(event) => setSiteID(event.target.value)}
                    >
                      <option value="">请选择站点</option>
                      {sites.map((site) => (
                        <option key={site.id} value={site.id}>{site.name}</option>
                      ))}
                    </select>
                  </Field>
                  <Field label="IP / CIDR" htmlFor="ban-cidr" required error={formError || undefined}>
                    <input
                      id="ban-cidr"
                      className={fieldClass('input mono', formError || undefined)}
                      value={cidr}
                      placeholder="203.0.113.7 或 203.0.113.0/24"
                      onChange={(event) => setCIDR(event.target.value)}
                    />
                  </Field>
                  <Field label="封禁时长" htmlFor="ban-ttl">
                    <select
                      id="ban-ttl"
                      className="select"
                      value={ttl}
                      onChange={(event) => setTTL(event.target.value as TtlPreset)}
                    >
                      {TTL_OPTIONS.map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                  </Field>
                  {ttl === 'custom' && (
                    <Field label="自定义到期时间" htmlFor="ban-custom-expiry">
                      <input
                        id="ban-custom-expiry"
                        type="datetime-local"
                        className="input"
                        value={customExpiry}
                        onChange={(event) => setCustomExpiry(event.target.value)}
                      />
                    </Field>
                  )}
                  <Field label="备注" htmlFor="ban-note">
                    <input
                      id="ban-note"
                      className="input"
                      value={note}
                      maxLength={256}
                      placeholder="可选"
                      onChange={(event) => setNote(event.target.value)}
                    />
                  </Field>
                </div>
                {formError && <InlineNote tone="danger"><span>{formError}</span></InlineNote>}
                <div className="form-actions">
                  <button type="submit" className="button primary" disabled={busy}>
                    {action.busy === 'create' ? '正在生效…' : '添加封禁'}
                  </button>
                  <button type="button" className="button" onClick={() => setShowCreate(false)}>
                    取消
                  </button>
                </div>
              </form>
            </Panel>
          )}

          {action.error && !showCreate ? (
            <ResourceProblem error={action.error} onReload={reloadAll} />
          ) : null}

          <Panel title="手动封禁" action={<Tag tone="info">{manual.length} 条</Tag>}>
            {manualQuery.error ? (
              <ResourceProblem error={manualQuery.error} onReload={manualQuery.reload} />
            ) : manualQuery.loading && !manualQuery.data ? (
              <LoadingBlock rows={3} label="正在加载手动封禁" />
            ) : manual.length === 0 ? (
              <EmptyState title="暂无手动封禁" description="点击“添加封禁 IP”创建全局或站点级封禁。" />
            ) : (
              <div className="table-scroll" role="region" aria-label="手动封禁表格">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>IP / CIDR</th>
                      <th>作用域</th>
                      <th>站点</th>
                      <th>状态</th>
                      <th>创建时间</th>
                      <th>到期时间</th>
                      <th>备注</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {manual.map((rule) => {
                      const active = rule.enabled && !rule.expired;
                      return (
                        <tr key={rule.id}>
                          <td className="mono">{rule.cidr}</td>
                          <td><Tag tone={rule.scope === 'global' ? 'warn' : 'info'}>{scopeLabel(rule.scope)}</Tag></td>
                          <td>{rule.scope === 'site' ? siteName(rule.site_id, sites) : '全部站点'}</td>
                          <td>
                            <Tag tone={active ? 'danger' : 'neutral'}>
                              {active ? '生效中' : rule.expired ? '已过期' : '已禁用'}
                            </Tag>
                          </td>
                          <td>{rule.created_at ? formatDateTime(rule.created_at) : '—'}</td>
                          <td>{rule.expires_at ? formatDateTime(rule.expires_at) : '永久'}</td>
                          <td>{rule.note || '—'}</td>
                          <td>
                            <button
                              type="button"
                              className="button small"
                              onClick={() => void unbanManual(rule)}
                              disabled={busy}
                            >
                              <Trash2 size={14} /> 解封
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel
            title="自动封禁"
            subtitle="仅展示当前生效中的自动封禁，到期后自动从列表移除；当日档位计数保留至次日 0 点（Asia/Shanghai）用于升级判定。"
            action={<Tag tone="info">{autoTotal} 条</Tag>}
          >
            {autoQuery.error ? (
              <ResourceProblem error={autoQuery.error} onReload={autoQuery.reload} />
            ) : autoQuery.loading && !autoQuery.data ? (
              <LoadingBlock rows={3} label="正在加载自动封禁" />
            ) : visibleAuto.length === 0 ? (
              <EmptyState title="当前没有自动封禁" description="自动封禁由攻击请求达到阈值触发，或在封禁配置中启用。" />
            ) : (
              <div className="table-scroll" role="region" aria-label="自动封禁表格">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>IP</th>
                      <th>作用域</th>
                      <th>站点</th>
                      <th>档位</th>
                      <th>当日次数</th>
                      <th>开始时间</th>
                      <th>到期时间</th>
                      <th>剩余时间</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleAuto.map((entry) => (
                      <tr key={`${entry.scope}-${entry.site_id ?? ''}-${entry.ip}`}>
                        <td className="mono">{entry.ip}</td>
                        <td><Tag tone={entry.scope === 'global' ? 'warn' : 'info'}>{scopeLabel(entry.scope)}</Tag></td>
                        <td>{entry.scope === 'site' ? siteName(entry.site_id, sites) : '全部站点'}</td>
                        <td>第 {entry.tier_index + 1} 档</td>
                        <td>{entry.daily_ban_count}</td>
                        <td>{entry.ban_started_at ? formatDateTime(entry.ban_started_at) : '—'}</td>
                        <td>{entry.ban_until ? formatDateTime(entry.ban_until) : '—'}</td>
                        <td>{formatRemaining(remainingBanSeconds(entry, autoElapsed))}</td>
                        <td>
                          <button
                            type="button"
                            className="button small"
                            onClick={() => void unbanAuto(entry)}
                            disabled={busy || !entry.active}
                          >
                            <Ban size={14} /> 解封
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      )}

      {tab === 'config' && (
        <div className="stack gap-14">
          {policyQuery.error ? (
            <ResourceProblem error={policyQuery.error} onReload={policyQuery.reload} />
          ) : null}
          {policyQuery.loading && !policyQuery.data ? (
            <LoadingBlock rows={4} label="正在加载封禁配置" />
          ) : null}
          {policyForm && policyQuery.data && (
            <Panel
              title="自动封禁配置"
              subtitle="全局唯一策略。关闭后仅保留 WAF/CC 拦截；封禁列表中的手动封禁仍然生效。"
              action={<Tag tone={policyForm.enabled ? 'danger' : 'neutral'}>{policyForm.enabled ? '已启用' : '已关闭'}</Tag>}
            >
              <form className="panel-body stack gap-14" onSubmit={(event) => void savePolicy(event)}>
                <div className="form-switch-cell">
                  <Toggle
                    label="启用自动封禁"
                    description="关闭时不累计、不触发、不执行自动封禁，并清除已有自动封禁；手动封禁不受影响。"
                    checked={policyForm.enabled}
                    onChange={(checked) => setPolicyForm({
                      ...policyForm,
                      enabled: checked,
                    })}
                  />
                </div>

                <div className="form-grid">
                  <Field label="统计阈值（次）" htmlFor="ban-threshold">
                    <input
                      id="ban-threshold"
                      type="number"
                      min={1}
                      max={100000}
                      className="input"
                      value={policyForm.threshold}
                      onChange={(event) => setPolicyForm({
                        ...policyForm,
                        threshold: event.target.value,
                      })}
                    />
                  </Field>
                  <Field label="统计窗口（秒）" htmlFor="ban-window">
                    <input
                      id="ban-window"
                      type="number"
                      min={1}
                      max={86400}
                      className="input"
                      value={policyForm.windowSeconds}
                      onChange={(event) => setPolicyForm({
                        ...policyForm,
                        windowSeconds: event.target.value,
                      })}
                    />
                  </Field>
                  <Field label="封禁作用域" htmlFor="ban-policy-scope">
                    <select
                      id="ban-policy-scope"
                      className="select"
                      value={policyForm.banScope}
                      onChange={(event) => setPolicyForm({
                        ...policyForm,
                        banScope: event.target.value as BanScope,
                      })}
                    >
                      <option value="site">仅触发站点（默认）</option>
                      <option value="global">全局封禁全部站点</option>
                    </select>
                  </Field>
                </div>

                <Field
                  label="按天分档时长（秒）"
                  hint="当天第 N 次触发取第 N 档；第三次封禁到期后同日再次触发仍按最高档；次日 0 点（Asia/Shanghai）重置。"
                >
                  <div className="stack gap-8">
                    {policyForm.tiers.map((value, index) => (
                      <div key={index} className="actions">
                        <span className="mono">第 {index + 1} 档</span>
                        <input
                          type="number"
                          min={1}
                          max={604800}
                          className="input"
                          aria-label={`第 ${index + 1} 档时长（秒）`}
                          value={value}
                          onChange={(event) => updateTier(index, event.target.value)}
                        />
                        <button
                          type="button"
                          className="button small"
                          onClick={() => setPolicyForm({
                            ...policyForm,
                            tiers: policyForm.tiers.filter((_, i) => i !== index),
                          })}
                          disabled={policyForm.tiers.length <= 1}
                        >
                          移除
                        </button>
                      </div>
                    ))}
                    <div>
                      <button
                        type="button"
                        className="button small"
                        onClick={() => setPolicyForm({
                          ...policyForm,
                          tiers: [...policyForm.tiers, '86400'],
                        })}
                        disabled={policyForm.tiers.length >= 8}
                      >
                        <Plus size={14} /> 添加档位
                      </button>
                    </div>
                  </div>
                </Field>

                <InlineNote tone="info">
                  <span>
                    仅站点 <code>enforce</code> 模式生效；CC 触发限额只拦截，不参与自动封禁计数。
                    修改 <code>ban_scope</code> 只影响之后新触发的封禁，已有封禁保持原作用域到期。
                  </span>
                </InlineNote>

                {policyError && (
                  <InlineNote tone="danger"><span>{policyError}</span></InlineNote>
                )}

                <div className="form-actions">
                  <button type="submit" className="button primary" disabled={busy}>
                    {action.busy === 'policy' ? '正在保存…' : '保存封禁配置'}
                  </button>
                  <button
                    type="button"
                    className="button"
                    onClick={() => setPolicyForm(policyFormFrom(policyQuery.data!))}
                    disabled={busy}
                  >
                    重置
                  </button>
                </div>
              </form>
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
