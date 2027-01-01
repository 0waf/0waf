import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Flag, Send } from 'lucide-react';
import { useApiClient } from '../api/context';
import type {
  EventFeedbackPayload,
  EventFeedbackPreview,
  EventFeedbackResult,
  WafEvent,
} from '../api/types';
import {
  createFeedbackIdempotencyKey,
  eventFeedbackEligible,
  eventFeedbackProblemMessage,
} from '../lib/eventFeedback';
import { formatDateTime } from '../lib/format';
import {
  InlineNote,
  KvRow,
  Panel,
  Tag,
} from './ui';

interface EventFeedbackPanelProps {
  event: WafEvent;
}

function payloadRows(payload: EventFeedbackPayload): Array<{ label: string; value: string }> {
  const rows: Array<{ label: string; value: string }> = [];
  const add = (label: string, value: unknown) => {
    if (value === undefined || value === '' || value === null) return;
    rows.push({
      label,
      value: typeof value === 'boolean' ? (value ? '是' : '否') : String(value),
    });
  };
  add('规则 ID', payload.rule_id);
  add('规则家族', payload.family);
  add('命中字段', payload.field);
  add('阶段', payload.stage);
  add('动作', payload.action);
  add('事件类型', payload.event_type);
  add('观察模式命中（would_block）', payload.would_block);
  add('状态码', payload.status);
  add('置信度', payload.confidence);
  add('解码路径', payload.decode_path?.join(' → '));
  add('规则集', payload.rule_set);
  add('规则包 ID', payload.pack_id);
  add('0waf 版本', payload.waf_version);
  add('反馈协议版本', payload.schema_version);
  add('请求方法', payload.request.method);
  add('路径（已脱敏）', payload.request.path);
  add('Query（已脱敏）', payload.request.query);
  add('Body 摘要（已脱敏）', payload.request.body_excerpt);
  add('Body 字节数', payload.request.body_bytes);
  add('Body 摘要已截断', payload.request.body_truncated);
  add('请求证据已截断', payload.request.truncated);
  add('Body 判定模式', payload.body.mode);
  add('Body 窗口字节数', payload.body.window_bytes);
  add('Body 重叠字节数', payload.body.overlap_bytes);
  add('流式转发', payload.body.stream_forward);
  add('联系邮箱（可选）', payload.contact_email);
  payload.hits?.forEach((hit, index) => {
    add(`命中 ${index + 1} 规则`, hit.rule_id);
    add(`命中 ${index + 1} 家族`, hit.family);
    add(`命中 ${index + 1} 字段`, hit.field);
    add(`命中 ${index + 1} 阶段`, hit.stage);
    add(`命中 ${index + 1} 置信度`, hit.confidence);
    add(`命中 ${index + 1} 解码路径`, hit.decode_path?.join(' → '));
    add(`命中 ${index + 1} 偏移`, hit.offset);
    add(`命中 ${index + 1} 片段（已脱敏）`, hit.matched_text);
  });
  return rows;
}

export function EventFeedbackPanel({ event }: EventFeedbackPanelProps) {
  const client = useApiClient();
  const eligible = eventFeedbackEligible(event);
  const [email, setEmail] = useState('');
  const [preview, setPreview] = useState<EventFeedbackPreview | null>(null);
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState<'preview' | 'submit' | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<EventFeedbackResult | null>(null);

  useEffect(() => {
    if (!preview || typeof window === 'undefined') return undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && busy !== 'submit') {
        setPreview(null);
        setConfirmed(false);
        setError(null);
      }
    };
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [busy, preview]);

  async function openPreview() {
    if (!eligible || busy) return;
    setBusy('preview');
    setError(null);
    setResult(null);
    try {
      const next = await client.previewEventFeedback(
        event.site_id,
        event.event_id,
        email.trim(),
      );
      setPreview(next);
      setIdempotencyKey(createFeedbackIdempotencyKey());
      setConfirmed(false);
    } catch (previewError) {
      setError(previewError);
    } finally {
      setBusy(null);
    }
  }

  async function submitFeedback() {
    if (!preview || !confirmed || busy) return;
    setBusy('submit');
    setError(null);
    try {
      const receipt = await client.submitEventFeedback(event.site_id, event.event_id, {
        email: email.trim(),
        previewDigest: preview.preview_digest,
        idempotencyKey,
        confirmed: true,
      });
      setResult(receipt);
      setPreview(null);
      setConfirmed(false);
      setError(null);
    } catch (submitError) {
      setError(submitError);
    } finally {
      setBusy(null);
    }
  }

  const problem = error ? eventFeedbackProblemMessage(error) : null;
  const rows = preview ? payloadRows(preview.payload) : [];

  return (
    <>
      <Panel
        title="误报反馈"
        action={(
          <Tag tone={eligible ? 'info' : 'neutral'}>
            {eligible ? '可提交' : '不适用'}
          </Tag>
        )}
      >
        <div className="panel-body stack gap-14">
          <InlineNote tone="warn">
            <div>
              <strong>不要提交敏感信息</strong>
              <p>
                自动脱敏无法识别所有密码、密钥、token、Cookie、Authorization 值、
                个人信息或其他敏感内容。提交前请逐项检查预览。
              </p>
              <p>
                反馈会发送到官方 0waf.seclover.com，并在管理员删除前保留；
                匿名提交后无法撤回。
              </p>
            </div>
          </InlineNote>
          {eligible ? (
            <>
              <div className="field">
                <label htmlFor="event-feedback-email">联系邮箱（可选）</label>
                <input
                  id="event-feedback-email"
                  className="input"
                  type="email"
                  maxLength={254}
                  autoComplete="email"
                  placeholder="仅用于必要时联系，不验证归属，也不会自动发信"
                  value={email}
                  onChange={(inputEvent) => setEmail(inputEvent.target.value)}
                />
              </div>
              <div className="micro muted">
                预览会显示与最终发送完全一致的字段。Host 不会发送，并会明确显示为已移除。
              </div>
            </>
          ) : (
            <div className="micro muted">
              该事件没有可用于规则研判的规则或家族信息，无法提交误报反馈。
            </div>
          )}
          <div className="actions">
            <button
              type="button"
              className="button primary"
              onClick={() => void openPreview()}
              disabled={!eligible || busy !== null}
            >
              <Flag size={15} />
              {' '}
              {busy === 'preview' ? '正在生成预览…' : '预览并提交'}
            </button>
          </div>
          {problem && (
            <InlineNote tone={problem.tone}>
              <div role="alert">
                <strong>{problem.heading}</strong>
                <p>{problem.hint}</p>
              </div>
            </InlineNote>
          )}
          {result && (
            <InlineNote tone="ok">
              <div role="status">
                <CheckCircle2 size={16} aria-hidden="true" />
                {' '}
                <strong>误报反馈已提交</strong>
                <p>
                  反馈编号 <span className="mono">{result.id}</span>
                  {' · '}
                  接收时间 {formatDateTime(result.received_at)}
                </p>
              </div>
            </InlineNote>
          )}
        </div>
      </Panel>

      {preview && (
        <>
          <div
            className="drawer-backdrop feedback-preview-backdrop"
            aria-hidden="true"
            onClick={() => {
              if (busy !== 'submit') {
                setPreview(null);
                setConfirmed(false);
                setError(null);
              }
            }}
          />
          <div
            className="feedback-preview-dialog"
            role="dialog"
            aria-modal="true"
            aria-label="误报反馈提交预览"
          >
            <div className="feedback-preview-content">
              <div className="feedback-preview-header">
                <div>
                  <h2>提交信息预览</h2>
                  <p className="micro muted">
                    以下为最终外发内容。除“取消”外，浏览器不能修改任何证据字段。
                  </p>
                </div>
                <button
                  type="button"
                  className="button small"
                  onClick={() => {
                    setPreview(null);
                    setConfirmed(false);
                    setError(null);
                  }}
                  disabled={busy === 'submit'}
                >
                  取消
                </button>
              </div>
              <InlineNote tone="warn">
                <div>
                  <AlertTriangle size={16} aria-hidden="true" />
                  {' '}
                  <strong>请确认以下内容不包含敏感信息</strong>
                </div>
              </InlineNote>
              <dl className="kv">
                <KvRow label="发送目的地">
                  <span className="mono">{preview.destination}</span>
                </KvRow>
                <KvRow label="Host">
                  <Tag tone={preview.host_removed ? 'neutral' : 'danger'}>
                    {preview.host_removed ? '已移除' : '异常：未确认移除'}
                  </Tag>
                  <div className="micro muted">
                    Host 不存在于最终外发报文中，并非只在页面隐藏。
                  </div>
                </KvRow>
                {rows.map((row) => (
                  <KvRow key={row.label} label={row.label}>
                    <span className="feedback-preview-value">{row.value}</span>
                  </KvRow>
                ))}
              </dl>
              <div>
                <div className="field-label">完整外发报文（只读）</div>
                <pre className="feedback-preview-json">
                  {JSON.stringify(preview.payload, null, 2)}
                </pre>
              </div>
              {problem && (
                <InlineNote tone={problem.tone}>
                  <div role="alert">
                    <strong>{problem.heading}</strong>
                    <p>{problem.hint}</p>
                  </div>
                </InlineNote>
              )}
              <label className="checkbox feedback-confirm">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(inputEvent) => setConfirmed(inputEvent.target.checked)}
                  disabled={busy === 'submit'}
                />
                <span>
                  我已检查预览，确认其中不含敏感信息，并同意发送到{' '}
                  <span className="mono">{preview.destination}</span>。
                </span>
              </label>
              <div className="actions feedback-preview-actions">
                <button
                  type="button"
                  className="button"
                  onClick={() => {
                    setPreview(null);
                    setConfirmed(false);
                    setError(null);
                  }}
                  disabled={busy === 'submit'}
                >
                  返回修改邮箱
                </button>
                <button
                  type="button"
                  className="button primary"
                  onClick={() => void submitFeedback()}
                  disabled={!confirmed || !preview.host_removed || busy !== null}
                >
                  <Send size={15} />
                  {' '}
                  {busy === 'submit' ? '正在提交…' : '确认提交反馈'}
                </button>
              </div>
            </div>
          </div>
        </>
      )}
    </>
  );
}
