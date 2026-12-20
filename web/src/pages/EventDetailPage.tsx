import { useState } from 'react';
import { Link, useLocation, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  Ban,
  CheckCircle2,
  FilePlus2,
} from 'lucide-react';
import { useApiClient } from '../api/context';
import type { BanRuleRecord, BanScope, SiteRecord, WafEvent } from '../api/types';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useAsyncData } from '../hooks/useAsyncData';
import { formatDateTime } from '../lib/format';
import {
  EVENT_EXCEPTION_TTL_HOURS,
  buildRuleCatalogIndex,
  eventExceptionDraftPlan,
  eventExceptionDraftProblemMessage,
  eventFamilyLabel,
  formatRequestSummary,
  normalizedEventRequest,
  resolveEventPrimaryRule,
  resolveEventSiteName,
  resolveRuleDisplay,
  type EventExceptionDraftPlan,
  type RuleCatalogIndex,
} from '../lib/events';
import {
  EventActionTag,
  EventProblemNote,
  EventRequestSection,
  EventRuleHitsSection,
  EventStatusBadges,
} from '../components/EventDetails';
import { EventTechnicalDetailsPanel } from '../components/EventTechnicalDetails';
import {
  Field,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
  humanizeProblem,
} from '../components/ui';

function draftTargetLabel(
  plan: EventExceptionDraftPlan,
  event: WafEvent,
  catalogIndex: RuleCatalogIndex,
): { label: string; value: string } {
  if (plan.target.kind === 'rule_id') {
    const sameRule = plan.target.value === event.rule_id;
    const resolved = resolveRuleDisplay(catalogIndex, {
      ruleId: plan.target.value,
      ruleName: sameRule ? event.rule_name : undefined,
      family: sameRule ? event.family : undefined,
    });
    return {
      label: '目标规则',
      value: resolved.ruleName ?? plan.target.value,
    };
  }
  const resolved = resolveRuleDisplay(catalogIndex, { family: plan.target.value });
  return {
    label: '家族',
    value: resolved.familyName !== '—'
      ? resolved.familyName
      : eventFamilyLabel(plan.target.value),
  };
}

function draftPathText(plan: EventExceptionDraftPlan): string {
  return plan.path.type === 'exact' ? plan.path.value : '任意路径';
}

function draftMethodsText(plan: EventExceptionDraftPlan): string {
  return plan.methods.length > 0 ? plan.methods.join('、') : '任意方法';
}

function ExceptionDraftProblemNote({ error }: { error: unknown }) {
  const { heading, hint, tone } = eventExceptionDraftProblemMessage(error);
  return (
    <InlineNote tone={tone}>
      <div className="problem-note" role="alert">
        <AlertTriangle size={17} aria-hidden="true" />
        <div>
          <strong>{heading}</strong>
          <p>{hint}</p>
        </div>
      </div>
    </InlineNote>
  );
}

function EventDetailContent({
  event,
  backTo,
}: {
  event: WafEvent;
  backTo: string;
}) {
  const client = useApiClient();
  const sitesQuery = useAsyncData('event-detail-sites', () => client.listSites());
  const rulesQuery = useAsyncData('event-detail-rules', () => client.getRuleCatalog());
  const draftAction = useAsyncAction<'draft'>();
  const banAction = useAsyncAction<'ban'>();
  const [draftResult, setDraftResult] = useState<SiteRecord | null>(null);
  const [banResult, setBanResult] = useState<BanRuleRecord | null>(null);
  const [banScope, setBanScope] = useState<BanScope>('site');
  const [banTTL, setBanTTL] = useState<'3600' | '14400' | '86400' | '604800' | 'permanent'>('86400');
  const [banNote, setBanNote] = useState('');
  const draftBusy = draftAction.busy === 'draft';
  const draftError = draftAction.error;
  const banBusy = banAction.busy === 'ban';
  const banError = banAction.error;
  const eventIP = event.trusted_client_ip?.trim() ?? '';

  const sites = sitesQuery.data ?? [];
  const catalogIndex = buildRuleCatalogIndex(rulesQuery.data);
  const siteName = resolveEventSiteName(event, sites);
  const primaryRule = resolveEventPrimaryRule(event, catalogIndex);
  const request = normalizedEventRequest(event);
  const requestSummary = formatRequestSummary(event, { includeScheme: true });
  const draftPlan = eventExceptionDraftPlan(event);
  const draftTarget = draftPlan
    ? draftTargetLabel(draftPlan, event, catalogIndex)
    : null;

  const createExceptionDraft = async () => {
    if (!draftPlan || draftAction.busy !== null) return;
    if (!window.confirm(
      '从该事件添加例外规则并立即生效？\n\n'
        + '系统会创建新的站点配置版本并立即更新线上配置；生效失败时保持当前版本。',
    )) return;

    setDraftResult(null);
    await draftAction.run('draft', async () => {
      const saved = await client.createEventException(event.site_id, event.event_id);
      setDraftResult(saved);
    });
  };

  const createBan = async () => {
    if (!eventIP || banAction.busy !== null) return;
    const expiresAt = banTTL === 'permanent'
      ? null
      : new Date(Date.now() + Number(banTTL) * 1000).toISOString();
    setBanResult(null);
    await banAction.run('ban', async () => {
      const created = await client.createEventBan(event.event_id, {
        scope: banScope,
        site_id: banScope === 'site' ? event.site_id : undefined,
        note: banNote.trim(),
        expires_at: expiresAt,
      });
      setBanResult(created);
    });
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">攻击日志</p>
          <h1 className="page-title">事件详情</h1>
          <p className="page-subtitle">
            <span>{formatDateTime(event.ts)}</span>
            {' · '}
            <EventActionTag action={event.action} wouldBlock={event.would_block} />
            {' · '}
            <span>{siteName}</span>
            {primaryRule.ruleName && (
              <>
                {' · '}
                <span>{primaryRule.ruleName}</span>
              </>
            )}
          </p>
        </div>
        <div className="actions">
          <Link className="button" to={backTo}>
            <ArrowLeft size={15} /> 返回攻击日志
          </Link>
        </div>
      </div>

      <div className="stack gap-14">
        <Panel title="事件摘要">
          <div className="panel-body">
            <dl className="kv">
              <KvRow label="时间">
                <div>
                  <time dateTime={event.ts} title={event.ts}>
                    {formatDateTime(event.ts)}
                  </time>
                  <div className="micro muted mono">{event.ts}</div>
                </div>
              </KvRow>
              <KvRow label="动作/状态">
                <EventStatusBadges event={event} />
              </KvRow>
              <KvRow label="站点">{siteName}</KvRow>
              <KvRow label="客户端 IP">
                {request.clientIp || request.country ? (
                  <>
                    <span className="mono">{request.clientIp || '—'}</span>
                    {request.country && <span> · {request.country}</span>}
                  </>
                ) : (
                  <span className="muted">—</span>
                )}
              </KvRow>
              <KvRow label="请求摘要">
                {requestSummary !== '—' ? (
                  <span title={requestSummary}>{requestSummary}</span>
                ) : (
                  <span className="muted">—</span>
                )}
              </KvRow>
              <KvRow label="主规则">
                {primaryRule.ruleName || primaryRule.familyName !== '—' ? (
                  <div>
                    {primaryRule.ruleName && <div>{primaryRule.ruleName}</div>}
                    {primaryRule.familyName !== '—' && (
                      <div className="event-sub">{primaryRule.familyName}</div>
                    )}
                  </div>
                ) : (
                  <span className="muted">—</span>
                )}
              </KvRow>
            </dl>
          </div>
        </Panel>

        <div className="layout-main">
          <div className="stack gap-14">
            <EventRequestSection event={event} />
            <EventRuleHitsSection event={event} catalogIndex={catalogIndex} />
          </div>

          <div className="stack gap-14">
            <Panel
              title="添加例外"
              action={(
                <Tag tone={draftPlan ? 'info' : 'neutral'}>
                  {draftPlan ? '可添加' : '不适用'}
                </Tag>
              )}
            >
              <div className="panel-body stack gap-14">
                {draftPlan && draftTarget ? (
                  <dl className="kv">
                    <KvRow label={draftTarget.label}>{draftTarget.value}</KvRow>
                    <KvRow label="路径">
                      <span className="mono">{draftPathText(draftPlan)}</span>
                      {draftPlan.path.type === 'any' && (
                        <div className="micro muted">
                          事件路径不符合精确路径要求，将匹配任意路径。
                        </div>
                      )}
                    </KvRow>
                    <KvRow label="方法">
                      <span className="mono">{draftMethodsText(draftPlan)}</span>
                      {draftPlan.methods.length === 0 && (
                        <div className="micro muted">
                          事件未携带标准 HTTP 方法，将不限制请求方法。
                        </div>
                      )}
                    </KvRow>
                    <KvRow label="有效期">
                      默认 {EVENT_EXCEPTION_TTL_HOURS} 小时
                    </KvRow>
                  </dl>
                ) : (
                  <div className="micro muted">
                    {event.event_type === 'waf_exception_hit'
                      ? '该请求已命中现有例外规则，且事件未包含可用的规则或规则家族信息，无法添加例外。'
                      : '该事件没有可用的规则或规则家族信息，无法添加例外。'}
                  </div>
                )}

                {event.event_type === 'waf_exception_hit' && draftPlan && (
                  <InlineNote tone="info">
                    <span>
                      该请求命中了现有例外规则；仍可基于本次命中的规则添加新的例外规则并立即生效。
                    </span>
                  </InlineNote>
                )}

                <div className="actions">
                  <button
                    type="button"
                    className="button primary"
                    onClick={() => void createExceptionDraft()}
                    disabled={!draftPlan || draftBusy}
                  >
                    <FilePlus2 size={15} />
                    {' '}
                    {draftBusy ? '正在添加并生效…' : '添加例外并生效'}
                  </button>
                </div>

                {draftResult && (
                  <InlineNote tone="ok">
                    <div className="stack gap-10" role="status">
                      <div>
                        <CheckCircle2 size={16} aria-hidden="true" />
                        {' '}
                        <strong>
                          已添加例外并生效（当前版本 {draftResult.active_revision}）
                        </strong>
                      </div>
                      <div className="actions">
                        <Link
                          className="button small primary"
                          to={`/sites/${encodeURIComponent(draftResult.id)}`}
                        >
                          查看站点配置
                        </Link>
                      </div>
                    </div>
                  </InlineNote>
                )}

                {Boolean(draftError) && <ExceptionDraftProblemNote error={draftError} />}
              </div>
            </Panel>

            <Panel
              title="封禁来源 IP"
              action={(
                <Tag tone={eventIP ? 'info' : 'neutral'}>
                  {eventIP ? '可封禁' : '无 IP'}
                </Tag>
              )}
            >
              <div className="panel-body stack gap-14">
                {eventIP ? (
                  <>
                    <dl className="kv">
                      <KvRow label="来源 IP">
                        <span className="mono">{eventIP}</span>
                      </KvRow>
                      <KvRow label="当前站点">
                        {siteName}
                      </KvRow>
                    </dl>
                    <div className="form-grid">
                      <Field label="作用域" htmlFor="event-ban-scope">
                        <select
                          id="event-ban-scope"
                          className="select"
                          value={banScope}
                          onChange={(e) => setBanScope(e.target.value as BanScope)}
                        >
                          <option value="site">仅当前站点</option>
                          <option value="global">全局封禁</option>
                        </select>
                      </Field>
                      <Field label="封禁时长" htmlFor="event-ban-ttl">
                        <select
                          id="event-ban-ttl"
                          className="select"
                          value={banTTL}
                          onChange={(e) => setBanTTL(e.target.value as typeof banTTL)}
                        >
                          <option value="3600">1 小时</option>
                          <option value="14400">4 小时</option>
                          <option value="86400">24 小时</option>
                          <option value="604800">7 天</option>
                          <option value="permanent">永久</option>
                        </select>
                      </Field>
                      <Field label="备注" htmlFor="event-ban-note">
                        <input
                          id="event-ban-note"
                          className="input"
                          value={banNote}
                          maxLength={256}
                          placeholder="可选"
                          onChange={(e) => setBanNote(e.target.value)}
                        />
                      </Field>
                    </div>
                    <div className="actions">
                      <button
                        type="button"
                        className="button primary"
                        onClick={() => void createBan()}
                        disabled={banBusy}
                      >
                        <Ban size={15} />
                        {' '}
                        {banBusy ? '正在封禁…' : '封禁来源 IP'}
                      </button>
                    </div>
                  </>
                ) : (
                  <div className="micro muted">
                    该事件没有可信客户端 IP，无法创建封禁。
                  </div>
                )}
                {banResult && (
                  <InlineNote tone="ok">
                    <div className="stack gap-10" role="status">
                      <div>
                        <CheckCircle2 size={16} aria-hidden="true" />
                        {' '}
                        <strong>已封禁 {banResult.cidr}</strong>
                      </div>
                      <div className="actions">
                        <Link className="button small primary" to="/bans">
                          查看封禁列表
                        </Link>
                      </div>
                    </div>
                  </InlineNote>
                )}
                {Boolean(banError) && (
                  <InlineNote tone="danger">
                    <div role="alert">{humanizeProblem(banError).hint}</div>
                  </InlineNote>
                )}
              </div>
            </Panel>

            <EventTechnicalDetailsPanel event={event} />
          </div>
        </div>
      </div>
    </div>
  );
}

export function EventDetailPage() {
  const { eventId } = useParams();
  const location = useLocation();
  const client = useApiClient();
  const query = useAsyncData(`event:${eventId ?? 'missing'}`, () => {
    if (!eventId) return Promise.reject(new Error('缺少事件 ID。'));
    return client.getEvent(eventId);
  });
  const event = query.data;
  const backTo = `/events${location.search}`;

  if (event) {
    return <EventDetailContent key={event.event_id} event={event} backTo={backTo} />;
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">攻击日志</p>
          <h1 className="page-title">事件详情</h1>
          <p className="page-subtitle">查看攻击请求、命中规则与处置结果。</p>
        </div>
        <div className="actions">
          <Link className="button" to={backTo}>
            <ArrowLeft size={15} /> 返回攻击日志
          </Link>
        </div>
      </div>
      <div className="stack gap-14">
        {query.loading && (
          <Panel><LoadingBlock rows={8} label="正在加载事件详情" /></Panel>
        )}
        {Boolean(query.error) && (
          <Panel>
            <div className="panel-body">
              <EventProblemNote
                error={query.error}
                context="detail"
                onReload={query.reload}
              />
            </div>
          </Panel>
        )}
      </div>
    </div>
  );
}
