import { useEffect, useRef, useState, type FormEvent } from 'react';
import { RotateCcw, Save } from 'lucide-react';
import { useApiClient } from '../api/context';
import type { EventRetentionResponse } from '../api/types';
import { useAsyncAction } from '../hooks/useAsyncAction';
import {
  EVENT_RETENTION_MAX_DAYS,
  EVENT_RETENTION_MIN_DAYS,
  eventRetentionSourceLabel,
  formatEventRetentionDays,
  validateEventRetentionForm,
  type EventRetentionFieldErrors,
} from '../lib/eventsRetention';
import { formatDateTime } from '../lib/format';
import { useToast } from '../state/ToastContext';
import { ResourceProblem } from './ResourceProblem';
import {
  Field,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
  fieldClass,
  humanizeProblem,
} from './ui';

type EventRetentionAction = 'save' | 'reset';

export function EventRetentionPanel({
  refreshToken,
}: {
  refreshToken: number;
}) {
  const client = useApiClient();
  const toast = useToast();
  const action = useAsyncAction<EventRetentionAction>();
  const [snapshot, setSnapshot] = useState<EventRetentionResponse | null>(null);
  const [retentionDays, setRetentionDays] = useState('');
  const [archiveRetentionDays, setArchiveRetentionDays] = useState('');
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const [fieldErrors, setFieldErrors] = useState<EventRetentionFieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const lastRefreshToken = useRef(refreshToken);

  const applySnapshot = (next: EventRetentionResponse, syncForm: boolean) => {
    setSnapshot(next);
    if (syncForm) {
      setRetentionDays(String(next.config.retention_days));
      setArchiveRetentionDays(String(next.config.archive_retention_days));
      setDirty(false);
      setFieldErrors({});
      setFormError(null);
    }
  };

  useEffect(() => {
    let active = true;
    setLoading(true);
    void client.getEventRetention().then(
      (data) => {
        if (!active) return;
        setSnapshot(data);
        setRetentionDays(String(data.config.retention_days));
        setArchiveRetentionDays(String(data.config.archive_retention_days));
        setDirty(false);
        setFieldErrors({});
        setFormError(null);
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
      const data = await client.getEventRetention();
      applySnapshot(data, syncForm);
      setLoadError(null);
    } catch (caught) {
      if (snapshot) {
        toast.error('刷新攻击日志保留设置失败', caught);
      } else {
        setLoadError(caught);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (refreshToken === lastRefreshToken.current) return;
    lastRefreshToken.current = refreshToken;
    void refresh(!dirty);
  }, [refreshToken]);

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!snapshot || action.isBusy()) return;
    const validation = validateEventRetentionForm({
      retentionDays,
      archiveRetentionDays,
    });
    setFieldErrors(validation.errors);
    setFormError(null);
    const values = validation.values;
    if (!values) return;
    await action.run('save', async () => {
      try {
        const next = await client.updateEventRetention(values);
        applySnapshot(next, true);
        toast.success(
          '攻击日志保留设置已保存并应用',
          '新的保留天数已立即应用到 logd。',
        );
      } catch (caught) {
        setFormError(humanizeProblem(caught).hint);
        toast.error('保存攻击日志保留设置失败', caught);
        throw caught;
      }
    });
  };

  const reset = async () => {
    if (!snapshot || action.isBusy()) return;
    const confirmed = window.confirm(
      '确认恢复为配置文件默认的攻击日志保留设置？\n\n'
        + '当前控制台覆盖将被删除，并立即重新应用到 logd。',
    );
    if (!confirmed) return;
    await action.run('reset', async () => {
      try {
        const next = await client.resetEventRetention();
        applySnapshot(next, true);
        toast.success('已恢复配置文件默认的攻击日志保留设置');
      } catch (caught) {
        setFormError(humanizeProblem(caught).hint);
        toast.error('恢复攻击日志保留默认设置失败', caught);
        throw caught;
      }
    });
  };

  if (loading && !snapshot) {
    return (
      <Panel title="保留设置">
        <LoadingBlock rows={6} label="正在加载攻击日志保留设置" />
      </Panel>
    );
  }
  if (loadError && !snapshot) {
    return (
      <Panel title="保留设置">
        <div className="panel-body">
          <ResourceProblem
            error={loadError}
            onReload={() => void refresh(true)}
            reloadLabel="重新加载"
          />
        </div>
      </Panel>
    );
  }
  if (!snapshot) return null;

  const busy = action.busy !== null;

  return (
    <Panel
      title="保留设置"
      subtitle="配置事件库与 JSONL.zst 归档的保留天数；保存后立即应用到 logd。"
    >
      <div className="panel-body stack gap-14">
        {snapshot.override_error && (
          <InlineNote tone="danger">
            <span>
              <strong>已保存的控制台覆盖配置无效：</strong>
              {snapshot.override_error}
            </span>
          </InlineNote>
        )}
        {!snapshot.runtime.available && (
          <InlineNote tone="warn">
            无法读取 logd 运行状态，保存与恢复默认可能不可用。
            {snapshot.runtime.last_error ? `（${snapshot.runtime.last_error}）` : ''}
          </InlineNote>
        )}

        <dl className="kv">
          <KvRow label="配置来源">
            <Tag
              tone={
                snapshot.source === 'override_invalid'
                  ? 'danger'
                  : snapshot.has_override
                    ? 'info'
                    : 'neutral'
              }
            >
              {eventRetentionSourceLabel(snapshot.source)}
            </Tag>
          </KvRow>
          <KvRow label="当前生效">
            <span>
              事件库 {formatEventRetentionDays(snapshot.config.retention_days)}
              {' · '}
              归档 {formatEventRetentionDays(snapshot.config.archive_retention_days)}
            </span>
          </KvRow>
          <KvRow label="配置文件默认">
            <span>
              事件库 {formatEventRetentionDays(snapshot.baseline.retention_days)}
              {' · '}
              归档 {formatEventRetentionDays(snapshot.baseline.archive_retention_days)}
            </span>
          </KvRow>
          {snapshot.updated_at && (
            <KvRow label="上次修改">
              <span>{formatDateTime(snapshot.updated_at)}</span>
            </KvRow>
          )}
          {snapshot.runtime.available && (
            <KvRow label="logd 运行值">
              <span>
                事件库 {formatEventRetentionDays(snapshot.runtime.retention_days)}
                {' · '}
                归档 {formatEventRetentionDays(snapshot.runtime.archive_retention_days)}
              </span>
            </KvRow>
          )}
        </dl>

        {formError && (
          <InlineNote tone="danger"><span>{formError}</span></InlineNote>
        )}

        <form className="stack gap-14" noValidate onSubmit={(event) => void save(event)}>
          <div className="form-grid">
            <Field
              label="事件库保留天数"
              htmlFor="event-retention-days"
              hint="events.db 中攻击日志的保留天数；0 表示不按时间清理，仅受行数和容量上限约束。"
              error={fieldErrors.retentionDays}
            >
              <input
                id="event-retention-days"
                className={fieldClass('input mono', fieldErrors.retentionDays)}
                type="number"
                min={EVENT_RETENTION_MIN_DAYS}
                max={EVENT_RETENTION_MAX_DAYS}
                step={1}
                value={retentionDays}
                disabled={busy}
                onChange={(event) => {
                  setRetentionDays(event.target.value);
                  setDirty(true);
                  setFieldErrors((current) => ({
                    ...current,
                    retentionDays: undefined,
                  }));
                  setFormError(null);
                }}
              />
            </Field>
            <Field
              label="归档保留天数"
              htmlFor="event-archive-retention-days"
              hint="JSONL.zst 归档文件保留天数；按 UTC 日期整文件清理，0 表示不按时间清理。"
              error={fieldErrors.archiveRetentionDays}
            >
              <input
                id="event-archive-retention-days"
                className={fieldClass('input mono', fieldErrors.archiveRetentionDays)}
                type="number"
                min={EVENT_RETENTION_MIN_DAYS}
                max={EVENT_RETENTION_MAX_DAYS}
                step={1}
                value={archiveRetentionDays}
                disabled={busy}
                onChange={(event) => {
                  setArchiveRetentionDays(event.target.value);
                  setDirty(true);
                  setFieldErrors((current) => ({
                    ...current,
                    archiveRetentionDays: undefined,
                  }));
                  setFormError(null);
                }}
              />
            </Field>
          </div>

          <div className="form-actions">
            <button
              type="submit"
              className="button primary"
              disabled={busy || loading || !dirty}
            >
              <Save size={14} aria-hidden="true" />
              {action.isBusy('save') ? '保存中…' : '保存保留设置'}
            </button>
            <button
              type="button"
              className="button"
              disabled={busy || loading || !snapshot.has_override}
              onClick={() => void reset()}
            >
              <RotateCcw size={14} aria-hidden="true" />
              {action.isBusy('reset') ? '恢复中…' : '恢复默认'}
            </button>
            <span className="toolbar-meta">保存和恢复默认操作会写入审计日志。</span>
          </div>
        </form>
      </div>
    </Panel>
  );
}
