import { useEffect, useState, type FormEvent } from 'react';
import {
  RefreshCw,
  RotateCcw,
  Save,
  Send,
  ShieldAlert,
} from 'lucide-react';
import type {
  SyslogConfig,
  SyslogLaneStatus,
  SyslogOpsConfig,
  SyslogResponse,
  SyslogSourcesConfig,
  SyslogTestResult,
  SyslogTLSConfig,
  SyslogTransport,
} from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { formatBytes, formatDateTime, formatNumber } from '../lib/format';
import {
  SYSLOG_FACILITY_OPTIONS,
  SYSLOG_OPS_LEVEL_OPTIONS,
  SYSLOG_TRANSPORT_OPTIONS,
  syslogRuntimePresentation,
  syslogSourceLabel,
  validateSyslogConfig,
} from '../lib/syslog';
import { useToast } from '../state/ToastContext';
import {
  AdvancedDetails,
  ErrorState,
  Field,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
  Toggle,
  humanizeProblem,
} from '../components/ui';
import { usePageSubtitle } from '../components/PageChrome';
import { PageNotices, PageToolbar } from '../components/PageToolbar';

type SyslogAction = 'save' | 'reset' | 'test';

function laneRows(lanes: SyslogResponse['runtime']['lanes']): Array<{
  key: string;
  label: string;
  lane: SyslogLaneStatus;
}> {
  return [
    { key: 'events', label: 'WAF 安全事件', lane: lanes.events },
    { key: 'audit', label: '审计日志', lane: lanes.audit },
    { key: 'ops', label: '运维日志', lane: lanes.ops },
  ];
}

export function SyslogPage() {
  const client = useApiClient();
  const toast = useToast();
  const action = useAsyncAction<SyslogAction>();

  const [snapshot, setSnapshot] = useState<SyslogResponse | null>(null);
  const [form, setForm] = useState<SyslogConfig | null>(null);
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<SyslogTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const applySnapshot = (next: SyslogResponse, syncForm: boolean) => {
    setSnapshot(next);
    if (syncForm) {
      setForm(next.config);
      setDirty(false);
      setFormError(null);
    }
  };

  useEffect(() => {
    let active = true;
    setLoading(true);
    void client.getSyslog().then(
      (data) => {
        if (!active) return;
        setSnapshot(data);
        setForm(data.config);
        setDirty(false);
        setLoadError(null);
        setLoading(false);
      },
      (error: unknown) => {
        if (!active) return;
        setLoadError(error);
        setLoading(false);
      },
    );
    return () => {
      active = false;
    };
  }, [client]);

  const refresh = async (syncForm: boolean) => {
    setLoading(true);
    try {
      const data = await client.getSyslog();
      applySnapshot(data, syncForm);
      setLoadError(null);
    } catch (caught) {
      if (syncForm) {
        setLoadError(caught);
      } else {
        toast.error('刷新日志外发状态失败', caught);
      }
    } finally {
      setLoading(false);
    }
  };

  const updateForm = (updater: (current: SyslogConfig) => SyslogConfig) => {
    setForm((current) => (current ? updater(current) : current));
    setDirty(true);
    setFormError(null);
  };

  const updateSources = (updater: (current: SyslogSourcesConfig) => SyslogSourcesConfig) => {
    updateForm((current) => ({ ...current, sources: updater(current.sources) }));
  };

  const updateOps = (updater: (current: SyslogOpsConfig) => SyslogOpsConfig) => {
    updateSources((current) => ({ ...current, ops: updater(current.ops) }));
  };

  const updateTLS = (updater: (current: SyslogTLSConfig) => SyslogTLSConfig) => {
    updateForm((current) => ({ ...current, tls: updater(current.tls) }));
  };

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!form || action.isBusy()) return;
    const validationError = validateSyslogConfig(form);
    if (validationError) {
      setFormError(validationError);
      return;
    }
    await action.run('save', async () => {
      try {
        const next = await client.updateSyslog(form);
        applySnapshot(next, true);
        setTestResult(null);
        setTestError(null);
        toast.success('日志外发配置已保存并应用');
      } catch (caught) {
        const message = humanizeProblem(caught).hint;
        setFormError(message);
        toast.error('保存日志外发配置失败', caught);
        throw caught;
      }
    });
  };

  const reset = async () => {
    if (!snapshot || action.isBusy()) return;
    const confirmed = window.confirm(
      '恢复为配置文件默认的日志外发配置？\n\n'
      + '当前 UI 覆盖将被删除，并立即重新应用到 logd。',
    );
    if (!confirmed) return;
    await action.run('reset', async () => {
      try {
        const next = await client.resetSyslog();
        applySnapshot(next, true);
        setTestResult(null);
        setTestError(null);
        toast.success('已恢复配置文件默认配置');
      } catch (caught) {
        const message = humanizeProblem(caught).hint;
        setFormError(message);
        toast.error('恢复默认配置失败', caught);
        throw caught;
      }
    });
  };

  const test = async () => {
    if (!snapshot || action.isBusy()) return;
    setTestError(null);
    await action.run('test', async () => {
      try {
        const result = await client.testSyslog();
        setTestResult(result);
        setTestError(null);
        toast.success('测试日志已发送');
      } catch (caught) {
        const message = humanizeProblem(caught).hint;
        setTestResult(null);
        setTestError(message);
        toast.error('发送测试日志失败', caught);
        throw caught;
      }
    });
  };

  const busy = action.busy !== null;
  const runtime = snapshot?.runtime;
  const runtimePresentation = snapshot && runtime
    ? syslogRuntimePresentation(snapshot.config, runtime)
    : null;
  usePageSubtitle('配置 WAF 安全事件、审计日志与运维日志到远程 Syslog/SIEM；保存后实时应用到 logd，不触发 NGINX reload。');

  return (
    <div className="page">
      <h1 className="sr-only">日志外发</h1>

      {snapshot?.override_error && (
        <PageNotices>
          <InlineNote tone="danger">
            <span><strong>已保存的 UI 覆盖配置无效：</strong>{snapshot.override_error}</span>
          </InlineNote>
        </PageNotices>
      )}

      <PageToolbar
        actions={(
          <>
            <button
              type="button"
              className="button small"
              onClick={() => { void refresh(!dirty); }}
              disabled={loading || busy}
            >
              <RefreshCw size={14} /> {loading ? '刷新中…' : '刷新状态'}
            </button>
            <button
              type="button"
              className="button small primary"
              onClick={() => { void test(); }}
              disabled={!snapshot || busy || loading}
            >
              {action.isBusy('test') ? (
                <span className="spinner" aria-hidden="true" />
              ) : (
                <Send size={14} />
              )}
              {action.isBusy('test') ? '发送中…' : '发送测试日志'}
            </button>
          </>
        )}
        actionsLabel="日志外发操作"
      />

      {loading && !snapshot ? (
        <Panel>
          <LoadingBlock rows={8} label="正在加载日志外发配置" />
        </Panel>
      ) : loadError && !snapshot ? (
        <Panel>
          <ErrorState error={loadError} onRetry={() => { void refresh(true); }} />
        </Panel>
      ) : snapshot && form ? (
        <div className="stack">
          <Panel
            title="运行状态"
            subtitle="当前已应用配置、连接状态与各来源队列计数"
            action={runtimePresentation && (
              <Tag tone={runtimePresentation.tone}>{runtimePresentation.label}</Tag>
            )}
          >
            <div className="panel-body stack gap-14">
              {runtime && !runtime.available && (
                <InlineNote tone="warn">
                  无法读取 logd 运行状态，配置保存与测试发送当前可能不可用。
                </InlineNote>
              )}
              {runtime?.last_error && (
                <InlineNote tone="warn">
                  <span><strong>最近错误：</strong>{runtime.last_error}</span>
                </InlineNote>
              )}
              <dl className="kv">
                <KvRow label="配置来源">
                  <span className="row gap-6">
                    <Tag tone={snapshot.has_override ? 'info' : 'neutral'}>
                      {syslogSourceLabel(snapshot.source)}
                    </Tag>
                    {dirty && <Tag tone="warn">有未保存修改</Tag>}
                  </span>
                </KvRow>
                <KvRow label="有效配置">
                  <span>
                    {snapshot.config.enabled ? '已启用' : '未启用'}
                    {snapshot.config.transport
                      ? ` · ${snapshot.config.transport.toUpperCase()}`
                      : ''}
                    {snapshot.config.address ? ` · ${snapshot.config.address}` : ''}
                  </span>
                </KvRow>
                <KvRow label="已应用摘要">
                  {runtime?.config_sha256 ? (
                    <code className="hash-cell">{runtime.config_sha256}</code>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </KvRow>
                <KvRow label="已应用时间">
                  {runtime?.applied_at ? formatDateTime(runtime.applied_at) : <span className="muted">—</span>}
                </KvRow>
                <KvRow label="重连次数">
                  <span>{formatNumber(runtime?.reconnects ?? 0)}</span>
                </KvRow>
              </dl>

              {testError && (
                <InlineNote tone="danger"><span>{testError}</span></InlineNote>
              )}
              {testResult && (
                <InlineNote tone="ok">
                  <span>测试日志已发送（{formatDateTime(testResult.tested_at)}）。</span>
                </InlineNote>
              )}

              {runtime && (
                <>
                  <div className="table-scroll" role="region" aria-label="日志来源发送统计">
                    <table className="data-table compact-table">
                      <thead>
                        <tr>
                          <th>来源</th>
                          <th>开关</th>
                          <th>已发送</th>
                          <th>失败</th>
                          <th>队列丢弃</th>
                          <th>超长丢弃</th>
                          <th>队列深度</th>
                        </tr>
                      </thead>
                      <tbody>
                        {laneRows(runtime.lanes).map(({ key, label, lane }) => (
                          <tr key={key}>
                            <td>{label}</td>
                            <td>
                              <Tag tone={lane.enabled ? 'ok' : 'neutral'}>
                                {lane.enabled ? '已开启' : '已关闭'}
                              </Tag>
                            </td>
                            <td>{formatNumber(lane.sent)}</td>
                            <td>{formatNumber(lane.failed)}</td>
                            <td>{formatNumber(lane.queue_dropped)}</td>
                            <td>{formatNumber(lane.oversized_dropped)}</td>
                            <td>
                              {formatNumber(lane.queue_depth)}
                              {' / '}
                              {formatNumber(lane.queue_capacity)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <AdvancedDetails summary="队列与拒绝统计">
                    <dl className="kv">
                      <KvRow label="内部入口拒绝">
                        <span>{formatNumber(runtime.ingest_rejected)}</span>
                      </KvRow>
                      <KvRow label="配置变更丢弃">
                        <span>{formatNumber(runtime.config_change_dropped)}</span>
                      </KvRow>
                      <KvRow label="队列字节使用（事件）">
                        <span>
                          {formatBytes(runtime.lanes.events.queue_bytes)}
                          {' / '}
                          {formatBytes(runtime.lanes.events.queue_max_bytes)}
                        </span>
                      </KvRow>
                    </dl>
                  </AdvancedDetails>
                </>
              )}
            </div>
          </Panel>

          <Panel
            title="连接与 TLS"
            subtitle="目标、协议与证书校验配置"
            action={<ShieldAlert size={16} aria-hidden="true" />}
          >
            <form className="panel-body stack gap-14" onSubmit={(event) => void save(event)}>
              <div className="form-switch-cell">
                <Toggle
                  label="启用日志外发"
                  description="默认关闭；启用后默认仅发送 WAF 安全事件，审计与运维日志需单独开启。"
                  checked={form.enabled}
                  disabled={busy}
                  onChange={(checked) => updateForm((current) => ({
                    ...current,
                    enabled: checked,
                  }))}
                />
              </div>

              <div className="form-grid">
                <Field label="传输方式" htmlFor="syslog-transport" required={form.enabled}>
                  <select
                    id="syslog-transport"
                    className="select"
                    value={form.transport}
                    disabled={busy}
                    onChange={(event) => updateForm((current) => ({
                      ...current,
                      transport: event.target.value as SyslogTransport,
                    }))}
                  >
                    {SYSLOG_TRANSPORT_OPTIONS.map((option) => (
                      <option key={option.value || 'empty'} value={option.value}>
                        {option.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field
                  label="目标地址"
                  htmlFor="syslog-address"
                  required={form.enabled}
                  hint="host:port；IPv6 使用 [addr]:port，例如 siem.example:6514。"
                >
                  <input
                    id="syslog-address"
                    className="input mono"
                    value={form.address}
                    disabled={busy}
                    placeholder="siem.example:6514"
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => updateForm((current) => ({
                      ...current,
                      address: event.target.value,
                    }))}
                  />
                </Field>
                <Field label="Facility" htmlFor="syslog-facility">
                  <select
                    id="syslog-facility"
                    className="select"
                    value={form.facility}
                    disabled={busy}
                    onChange={(event) => updateForm((current) => ({
                      ...current,
                      facility: event.target.value,
                    }))}
                  >
                    {SYSLOG_FACILITY_OPTIONS.map((facility) => (
                      <option key={facility} value={facility}>{facility}</option>
                    ))}
                  </select>
                </Field>
                <Field
                  label="RFC 5424 HOSTNAME"
                  htmlFor="syslog-hostname"
                  hint="留空时使用容器 hostname；仅允许可打印 ASCII，不能包含空白。"
                >
                  <input
                    id="syslog-hostname"
                    className="input mono"
                    value={form.hostname}
                    disabled={busy}
                    placeholder="留空使用容器 hostname"
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(event) => updateForm((current) => ({
                      ...current,
                      hostname: event.target.value,
                    }))}
                  />
                </Field>
              </div>

              {form.transport === 'tls' && (
                <div className="form-block">
                  <div className="form-section-title">TLS 设置</div>
                  <div className="form-grid">
                    <Field
                      label="TLS Server Name"
                      htmlFor="syslog-tls-server-name"
                      hint="留空时使用目标地址中的主机名/IP，用于证书校验与 SNI。"
                    >
                      <input
                        id="syslog-tls-server-name"
                        className="input mono"
                        value={form.tls.server_name}
                        disabled={busy}
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => updateTLS((current) => ({
                          ...current,
                          server_name: event.target.value,
                        }))}
                      />
                    </Field>
                    <Field
                      label="CA 文件"
                      htmlFor="syslog-tls-ca-file"
                      hint="绝对干净路径；留空使用系统根证书。需预先挂载且 waf 可读。"
                    >
                      <input
                        id="syslog-tls-ca-file"
                        className="input mono"
                        value={form.tls.ca_file}
                        disabled={busy}
                        placeholder="/run/secrets/syslog-ca.pem"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => updateTLS((current) => ({
                          ...current,
                          ca_file: event.target.value,
                        }))}
                      />
                    </Field>
                    <Field
                      label="客户端证书文件"
                      htmlFor="syslog-tls-client-cert"
                      hint="仅 mTLS 需要；与客户端私钥文件成对配置。"
                    >
                      <input
                        id="syslog-tls-client-cert"
                        className="input mono"
                        value={form.tls.client_cert_file}
                        disabled={busy}
                        placeholder="/run/secrets/syslog-client.crt"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => updateTLS((current) => ({
                          ...current,
                          client_cert_file: event.target.value,
                        }))}
                      />
                    </Field>
                    <Field
                      label="客户端私钥文件"
                      htmlFor="syslog-tls-client-key"
                      hint="只填写挂载路径，不回显密钥内容；权限应限制为 waf/root 可读。"
                    >
                      <input
                        id="syslog-tls-client-key"
                        className="input mono"
                        value={form.tls.client_key_file}
                        disabled={busy}
                        placeholder="/run/secrets/syslog-client.key"
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(event) => updateTLS((current) => ({
                          ...current,
                          client_key_file: event.target.value,
                        }))}
                      />
                    </Field>
                  </div>
                  <div className="form-switch-cell">
                    <Toggle
                      label="跳过 TLS 证书校验（不安全）"
                      description="默认关闭。开启后将跳过服务端证书与主机名校验，仍保留 TLS 加密；仅用于明确接受风险的场景。"
                      checked={form.tls.insecure_skip_verify}
                      disabled={busy}
                      onChange={(checked) => updateTLS((current) => ({
                        ...current,
                        insecure_skip_verify: checked,
                      }))}
                    />
                  </div>
                  {form.tls.insecure_skip_verify && (
                    <InlineNote tone="danger">
                      已允许跳过 TLS 证书校验。中间人可篡改或窃听日志；请优先配置受信任 CA。
                    </InlineNote>
                  )}
                </div>
              )}

              <div className="form-block">
                <div className="form-section-title">日志来源</div>
                <div className="stack gap-10">
                  <Toggle
                    label="WAF 安全事件"
                    description="默认开启；转发经 logd 校验、脱敏后的攻击/观察/例外事件。"
                    checked={form.sources.events}
                    disabled={busy}
                    onChange={(checked) => updateSources((current) => ({
                      ...current,
                      events: checked,
                    }))}
                  />
                  <Toggle
                    label="审计日志"
                    description="默认关闭；转发已提交且脱敏的管理员操作与认证审计记录。"
                    checked={form.sources.audit}
                    disabled={busy}
                    onChange={(checked) => updateSources((current) => ({
                      ...current,
                      audit: checked,
                    }))}
                  />
                  <Toggle
                    label="收集运维日志"
                    description="默认关闭；开启后可选择 wafd 进程、NGINX 错误日志与入口脚本日志。"
                    checked={form.sources.ops.enabled}
                    disabled={busy}
                    onChange={(checked) => updateOps((current) => ({
                      ...current,
                      enabled: checked,
                    }))}
                  />
                </div>

                {form.sources.ops.enabled && (
                  <div className="form-block">
                    <div className="form-grid">
                      <Field label="运维日志最小级别" htmlFor="syslog-ops-level">
                        <select
                          id="syslog-ops-level"
                          className="select"
                          value={form.sources.ops.min_level}
                          disabled={busy}
                          onChange={(event) => updateOps((current) => ({
                            ...current,
                            min_level: event.target.value as SyslogOpsConfig['min_level'],
                          }))}
                        >
                          {SYSLOG_OPS_LEVEL_OPTIONS.map((option) => (
                            <option key={option.value} value={option.value}>{option.label}</option>
                          ))}
                        </select>
                      </Field>
                      <Field
                        label="NGINX 错误日志路径"
                        htmlFor="syslog-nginx-log-file"
                        hint="由容器部署配置固定；界面只读展示。"
                      >
                        <input
                          id="syslog-nginx-log-file"
                          className="input mono"
                          value={form.sources.ops.nginx_log_file}
                          disabled
                          readOnly
                        />
                      </Field>
                    </div>
                    <div className="stack gap-8">
                      <Toggle
                        label="wafd 进程日志"
                        description="control、deployer、logd 的结构化运行日志。"
                        checked={form.sources.ops.wafd}
                        disabled={busy}
                        onChange={(checked) => updateOps((current) => ({
                          ...current,
                          wafd: checked,
                        }))}
                      />
                      <Toggle
                        label="NGINX 错误日志"
                        description="按行读取并脱敏 NGINX 错误日志；访问日志保持关闭。"
                        checked={form.sources.ops.nginx}
                        disabled={busy}
                        onChange={(checked) => updateOps((current) => ({
                          ...current,
                          nginx: checked,
                        }))}
                      />
                      <Toggle
                        label="入口脚本日志"
                        description="容器入口脚本启动、监督与关闭日志。"
                        checked={form.sources.ops.entrypoint}
                        disabled={busy}
                        onChange={(checked) => updateOps((current) => ({
                          ...current,
                          entrypoint: checked,
                        }))}
                      />
                    </div>
                  </div>
                )}
              </div>

              <AdvancedDetails summary="高级设置">
                <div className="form-grid">
                  <Field
                    label="最大消息字节数"
                    htmlFor="syslog-max-message-bytes"
                    hint="512–65535；UDP 不超过 65507。超限消息整条丢弃并计数。"
                  >
                    <input
                      id="syslog-max-message-bytes"
                      type="number"
                      min={512}
                      max={65535}
                      className="input mono"
                      value={form.max_message_bytes}
                      disabled={busy}
                      onChange={(event) => updateForm((current) => ({
                        ...current,
                        max_message_bytes: Number(event.target.value),
                      }))}
                    />
                  </Field>
                  <Field
                    label="超时"
                    htmlFor="syslog-timeout"
                    hint="dial / TLS 握手 / 写入超时；100ms–30s，例如 5s 或 500ms。"
                  >
                    <input
                      id="syslog-timeout"
                      className="input mono"
                      value={form.timeout}
                      disabled={busy}
                      onChange={(event) => updateForm((current) => ({
                        ...current,
                        timeout: event.target.value,
                      }))}
                    />
                  </Field>
                  <Field
                    label="每来源队列条数上限"
                    htmlFor="syslog-queue-capacity"
                    hint="1–65536；满队时驱逐该来源最旧消息。"
                  >
                    <input
                      id="syslog-queue-capacity"
                      type="number"
                      min={1}
                      max={65536}
                      className="input mono"
                      value={form.queue_capacity}
                      disabled={busy}
                      onChange={(event) => updateForm((current) => ({
                        ...current,
                        queue_capacity: Number(event.target.value),
                      }))}
                    />
                  </Field>
                  <Field
                    label="每来源队列字节上限"
                    htmlFor="syslog-queue-max-bytes"
                    hint="64 KiB–256 MiB，且不小于最大消息字节数。"
                  >
                    <input
                      id="syslog-queue-max-bytes"
                      type="number"
                      min={65536}
                      max={268435456}
                      className="input mono"
                      value={form.queue_max_bytes}
                      disabled={busy}
                      onChange={(event) => updateForm((current) => ({
                        ...current,
                        queue_max_bytes: Number(event.target.value),
                      }))}
                    />
                  </Field>
                </div>
              </AdvancedDetails>

              {formError && (
                <InlineNote tone="danger">
                  <span role="alert"><strong>配置校验失败：</strong>{formError}</span>
                </InlineNote>
              )}

              <div className="form-actions">
                <button
                  type="submit"
                  className="button primary"
                  disabled={busy || loading}
                >
                  {action.isBusy('save') && <span className="spinner" aria-hidden="true" />}
                  <Save size={14} aria-hidden="true" />
                  {action.isBusy('save') ? '保存中…' : '保存并应用'}
                </button>
                <button
                  type="button"
                  className="button"
                  disabled={busy || loading}
                  onClick={() => { void refresh(true); }}
                >
                  <RefreshCw size={14} aria-hidden="true" />
                  重新加载配置
                </button>
                <button
                  type="button"
                  className="button"
                  disabled={busy || loading || !snapshot.has_override}
                  onClick={() => { void reset(); }}
                >
                  {action.isBusy('reset') && <span className="spinner" aria-hidden="true" />}
                  <RotateCcw size={14} aria-hidden="true" />
                  {action.isBusy('reset') ? '恢复中…' : '恢复配置文件默认'}
                </button>
              </div>
            </form>
          </Panel>
        </div>
      ) : null}
    </div>
  );
}
