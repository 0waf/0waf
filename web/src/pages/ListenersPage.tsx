import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Network, Pencil, Plus, RefreshCw, Trash2, X } from 'lucide-react';
import type {
  CreateListenerInput,
  Listener,
  ListenerProtocol,
  ListenerRecord,
} from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useAsyncData } from '../hooks/useAsyncData';
import { formatDateTime } from '../lib/format';
import { missingETagError } from '../lib/problemPresentation';
import {
  BIND_ADDRESS_HINT,
  formatListenerEndpoint,
  normalizeBindAddress,
  parsePort,
} from '../lib/resources';
import {
  EmptyState,
  Field,
  InlineNote,
  LoadingBlock,
  Panel,
  Tag,
  Toggle,
  humanizeProblem, fieldClass } from '../components/ui';
import { ResourceProblem } from '../components/ResourceProblem';
import { useToast } from '../state/ToastContext';

interface ListenerFormState {
  bind_address: string;
  port: string;
  protocol: ListenerProtocol;
  http2: boolean;
}

type FieldErrors = Partial<Record<keyof ListenerFormState, string>>;

const EMPTY_FORM: ListenerFormState = {
  bind_address: '',
  port: '80',
  protocol: 'http',
  http2: false,
};

function formFromRecord(record: ListenerRecord): ListenerFormState {
  return {
    bind_address: record.bind_address,
    port: String(record.port),
    protocol: record.protocol,
    http2: record.http2,
  };
}

export function validateListenerForm(
  form: ListenerFormState,
  _editing: ListenerRecord | null = null,
): {
  input: CreateListenerInput | null;
  errors: FieldErrors;
} {
  const errors: FieldErrors = {};
  const bindCandidate = form.bind_address.trim();
  const bindAddress = bindCandidate === '' ? '' : normalizeBindAddress(bindCandidate);
  if (bindAddress === null) {
    errors.bind_address = '请输入裸 IPv4 或 IPv6 地址，IPv6 不要加方括号。';
  }
  const port = parsePort(form.port);
  if (port === null) {
    errors.port = '端口必须为 1-65535 的整数。';
  }
  if (Object.keys(errors).length > 0 || bindAddress === null || port === null) {
    return { input: null, errors };
  }
  return {
    input: {
      bind_address: bindAddress,
      port,
      protocol: form.protocol,
      http2: form.http2,
    },
    errors,
  };
}

export function ListenersPage() {
  const client = useApiClient();
  const toast = useToast();
  const listeners = useAsyncData('listeners', () => client.listListeners());
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<ListenerRecord | null>(null);
  const [form, setForm] = useState<ListenerFormState>(EMPTY_FORM);
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const action = useAsyncAction<'detail' | 'submit' | 'delete'>();
  const busy = action.busy;
  const submitError = action.error;

  const update = <K extends keyof ListenerFormState>(
    key: K,
    value: ListenerFormState[K],
  ) => {
    setForm((current) => ({ ...current, [key]: value }));
    setFieldErrors((current) => ({ ...current, [key]: undefined }));
    action.clearError();
  };

  const closeForm = () => {
    setShowForm(false);
    setEditing(null);
    setForm(EMPTY_FORM);
    setFieldErrors({});
    action.clearError();
  };

  const openCreate = () => {
    setEditing(null);
    setForm(EMPTY_FORM);
    setFieldErrors({});
    action.clearError();
    setShowForm(true);
  };

  const openEdit = async (listener: Listener) => {
    await action.run('detail', async () => {
      const record = await client.getListener(listener.id);
      setEditing(record);
      setForm(formFromRecord(record));
      setFieldErrors({});
      setShowForm(true);
    });
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const { input, errors } = validateListenerForm(form, editing);
    setFieldErrors(errors);
    if (!input) return;

    setForm((current) => ({ ...current, bind_address: input.bind_address }));
    await action.run('submit', async () => {
      try {
        if (editing) {
          if (!editing.etag) throw missingETagError();
          const updated = await client.updateListener(editing.id, input, editing.etag);
          toast.success('监听器已保存并生效', formatListenerEndpoint(updated));
        } else {
          const created = await client.createListener(input);
          toast.success('监听器已创建并生效', formatListenerEndpoint(created));
        }
        closeForm();
        listeners.reload();
      } catch (error) {
        toast.error(
          editing ? '保存监听器失败' : '创建监听器失败',
          new Error(humanizeProblem(error).hint),
        );
        throw error;
      }
    });
  };

  const remove = async (listener: Listener) => {
    if (!window.confirm(`确定删除监听器 ${formatListenerEndpoint(listener)}？`)) {
      return;
    }
    await action.run('delete', async () => {
      try {
        const current = await client.getListener(listener.id);
        if (!current.etag) throw missingETagError();
        await client.deleteListener(listener.id, current.etag);
        toast.success('监听器已删除并生效', formatListenerEndpoint(listener));
        if (editing?.id === listener.id) closeForm();
        listeners.reload();
      } catch (error) {
        toast.error('删除监听器失败', new Error(humanizeProblem(error).hint));
        throw error;
      }
    });
  };

  const reloadListOrDetail = () => {
    if (editing) {
      void openEdit(editing);
    } else {
      listeners.reload();
    }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <p className="eyebrow">数据面入口</p>
          <h1 className="page-title">监听器</h1>
          <p className="page-subtitle">
            监听器是全局共享入口，保存后立即生效；无站点绑定时端口返回 404。
          </p>
        </div>
        <div className="actions">
          <button
            type="button"
            className={`button ${showForm && !editing ? '' : 'primary'}`}
            onClick={() => (showForm ? closeForm() : openCreate())}
            disabled={busy !== null}
          >
            {showForm ? <X size={15} /> : <Plus size={15} />}
            {showForm ? '收起表单' : '新建监听器'}
          </button>
        </div>
      </div>

      <InlineNote tone="info">
        监听器只定义可选绑定地址、端口和协议；绑定地址留空时生成 NGINX
        <code>listen &lt;端口&gt;;</code>。TLS 证书在
        <Link to="/sites"> 防护站点 </Link>
        中配置，并且只有选择 HTTPS 监听器的站点才需要选择证书。
      </InlineNote>

      {showForm && (
        <Panel
          title={editing ? '编辑监听器' : '新建监听器'}
          subtitle={editing
            ? '修改后保存立即生效；失败会保持原配置。'
            : '创建后立即监听；可以稍后在防护站点中绑定。'}
          className="create-panel top-gap"
        >
          <form className="panel-body stack gap-16" onSubmit={(event) => void submit(event)}>
            <div className="form-grid three">
              <Field
                label="绑定地址"
                htmlFor="listener-bind-address"
                hint={BIND_ADDRESS_HINT}
                error={fieldErrors.bind_address}
              >
                <input
                  id="listener-bind-address"
                  className={fieldClass('input mono', fieldErrors.bind_address)}
                  value={form.bind_address}
                  autoComplete="off"
                  placeholder="留空监听所有地址，或填写 192.0.2.10 / 2001:db8::10"
                  onChange={(event) => update('bind_address', event.target.value)}
                />
              </Field>
              <Field label="端口" htmlFor="listener-port" required error={fieldErrors.port}>
                <input
                  id="listener-port"
                  className={fieldClass('input', fieldErrors.port)}
                  type="number"
                  min={1}
                  max={65535}
                  value={form.port}
                  onChange={(event) => update('port', event.target.value)}
                />
              </Field>
              <Field label="协议" htmlFor="listener-protocol" required>
                <select
                  id="listener-protocol"
                  className="select"
                  value={form.protocol}
                  onChange={(event) => update('protocol', event.target.value as ListenerProtocol)}
                >
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </select>
              </Field>
              <div className="form-switch-cell">
                <Toggle
                  label="启用 HTTP/2"
                  description="为支持的客户端启用 HTTP/2。"
                  checked={form.http2}
                  onChange={(checked) => update('http2', checked)}
                />
              </div>
            </div>

            {form.protocol === 'http' ? (
              <InlineNote tone="info">
                HTTP 监听器无需证书。同一站点的所有路径都会转发到该站点的上游池。
              </InlineNote>
            ) : (
              <InlineNote tone="info">
                HTTPS 监听器保存后立即绑定端口（未关联站点时返回 404）。
                请到防护站点中为绑定此监听器的站点选择 TLS 证书。
              </InlineNote>
            )}

            {submitError ? (
              <ResourceProblem
                error={submitError}
                onReload={reloadListOrDetail}
                reloadLabel={editing ? '重新加载资源' : '刷新列表'}
              />
            ) : null}

            <div className="form-actions">
              <button type="submit" className="button primary" disabled={busy !== null}>
                {busy === 'submit' && <span className="spinner" aria-hidden="true" />}
                {busy === 'submit'
                  ? '正在生效…'
                  : editing ? '保存并生效' : '创建并生效'}
              </button>
              <button type="button" className="button" onClick={closeForm} disabled={busy !== null}>
                取消
              </button>
            </div>
          </form>
        </Panel>
      )}

      {!showForm && submitError ? (
        <div className="top-gap">
          <ResourceProblem error={submitError} onReload={listeners.reload} />
        </div>
      ) : null}

      <Panel className="top-gap">
        <div className="toolbar">
          <span className="toolbar-meta">
            <Network size={14} aria-hidden="true" />
            {listeners.data ? `${listeners.data.length} 个监听器` : '正在加载'}
          </span>
          <button
            type="button"
            className="button small"
            onClick={listeners.reload}
            disabled={listeners.loading}
          >
            <RefreshCw size={13} /> 刷新
          </button>
        </div>

        {listeners.loading && <LoadingBlock rows={6} label="正在加载监听器列表" />}
        {Boolean(listeners.error) && (
          <div className="panel-body">
            <ResourceProblem error={listeners.error} onReload={listeners.reload} />
          </div>
        )}
        {listeners.data && listeners.data.length === 0 && (
          <EmptyState
            title="还没有监听器"
            description="监听器是全局共享入口，保存后立即生效；可以稍后在防护站点中绑定，或回到已有站点补绑。"
            action={<button type="button" className="button primary" onClick={openCreate}><Plus size={15} /> 新建监听器</button>}
          />
        )}
        {listeners.data && listeners.data.length > 0 && (
          <div className="table-scroll" role="region" aria-label="监听器表格" tabIndex={0}>
            <table className="data-table">
              <caption className="sr-only">监听器列表</caption>
              <thead>
                <tr>
                  <th scope="col">监听地址</th>
                  <th scope="col">协议</th>
                  <th scope="col">HTTP/2</th>
                  <th scope="col">更新时间</th>
                  <th scope="col"><span className="sr-only">操作</span></th>
                </tr>
              </thead>
              <tbody>
                {listeners.data.map((listener) => (
                  <tr key={listener.id}>
                    <td>
                      <div className="site-name mono">
                        {formatListenerEndpoint(listener)}
                      </div>
                    </td>
                    <td>
                      <Tag tone={listener.protocol === 'https' ? 'ok' : 'info'}>
                        {listener.protocol.toUpperCase()}
                      </Tag>
                    </td>
                    <td>
                      <Tag tone={listener.http2 ? 'ok' : 'neutral'}>
                        {listener.http2 ? '启用' : '关闭'}
                      </Tag>
                    </td>
                    <td><span className="micro">{formatDateTime(listener.updated_at)}</span></td>
                    <td className="row-action">
                      <div className="row-actions">
                        <button
                          type="button"
                          className="button small"
                          disabled={busy !== null}
                          onClick={() => void openEdit(listener)}
                        >
                          <Pencil size={13} /> 编辑
                        </button>
                        <button
                          type="button"
                          className="button small ghost"
                          disabled={busy !== null}
                          onClick={() => void remove(listener)}
                        >
                          <Trash2 size={13} /> 删除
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
