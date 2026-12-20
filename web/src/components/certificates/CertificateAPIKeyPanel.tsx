import { useState, type FormEvent } from 'react';
import { useApiClient } from '../../api/context';
import type { CertificateAPIKeyStatus } from '../../api/types';
import { formatDateTime } from '../../lib/format';
import { useToast } from '../../state/ToastContext';
import { ResourceProblem } from '../ResourceProblem';
import { Field, InlineNote, Panel, Tag, fieldClass } from '../ui';

function generateAPIKey(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return `waf_${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

export function CertificateAPIKeyPanel() {
  const client = useApiClient();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [status, setStatus] = useState<CertificateAPIKeyStatus | null>(null);
  const [key, setKey] = useState('');
  const [fieldError, setFieldError] = useState<string | undefined>(undefined);
  const [error, setError] = useState<unknown>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const next = await client.getCertificateAPIKey();
      setStatus(next);
      setLoaded(true);
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  };

  const handleOpen = () => {
    setOpen(true);
    if (!loaded && !loading) void load();
  };

  const handleSave = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = key.trim();
    if (!trimmed) {
      setFieldError('请输入或生成 API Key。');
      return;
    }
    setSaving(true);
    setFieldError(undefined);
    setError(null);
    try {
      const next = await client.setCertificateAPIKey(trimmed);
      setStatus(next);
      setLoaded(true);
      setKey('');
      toast.success('外部 API Key 已保存', '服务端仅保存哈希，不会回显明文。');
    } catch (err) {
      setError(err);
      toast.error('保存外部 API Key 失败');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    setClearing(true);
    setError(null);
    try {
      await client.deleteCertificateAPIKey();
      setStatus({ configured: false });
      setLoaded(true);
      setKey('');
      toast.success('外部 API Key 已清除');
    } catch (err) {
      setError(err);
      toast.error('清除外部 API Key 失败');
    } finally {
      setClearing(false);
    }
  };

  return (
    <Panel
      title="外部 API Key"
      subtitle="用于外部证书创建与更新接口的 X-API-Key 请求头认证。"
      action={
        !open ? (
          <button type="button" className="button" onClick={handleOpen}>
            配置外部 API Key
          </button>
        ) : undefined
      }
    >
      {!open ? (
        <div className="micro muted">仅保存哈希，不显示明文；展开后可生成、更新或清除。</div>
      ) : (
        <div className="stack gap-14">
          {loading && !status ? (
            <InlineNote tone="info">正在加载外部 API Key 状态…</InlineNote>
          ) : (
            <div className="row gap-10" style={{ alignItems: 'center' }}>
              <Tag tone={status?.configured ? 'ok' : 'neutral'}>
                {status?.configured ? '已配置' : '未配置'}
              </Tag>
              {status?.updated_at && (
                <span className="micro muted">更新于 {formatDateTime(status.updated_at)}</span>
              )}
            </div>
          )}

          {Boolean(error) && (
            <ResourceProblem
              error={error}
              onReload={() => void load()}
              reloadLabel="刷新状态"
            />
          )}

          <form className="stack gap-14" onSubmit={(event) => void handleSave(event)}>
            <Field
              label="API Key"
              htmlFor="certificate-api-key"
              hint="1-256 个字符；可手动填写或生成随机值。保存后只保留哈希。"
              error={fieldError}
            >
              <div className="row gap-10">
                <input
                  id="certificate-api-key"
                  name="api_key"
                  className={fieldClass('input mono', fieldError)}
                  value={key}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="输入新的 API Key"
                  onChange={(event) => {
                    setKey(event.target.value);
                    setFieldError(undefined);
                  }}
                />
                <button
                  type="button"
                  className="button"
                  disabled={saving || clearing}
                  onClick={() => {
                    setKey(generateAPIKey());
                    setFieldError(undefined);
                  }}
                >
                  生成
                </button>
              </div>
            </Field>
            <div className="form-actions">
              <button
                type="submit"
                className="button primary"
                disabled={saving || clearing || !key.trim()}
              >
                {saving ? '保存中…' : '保存 API Key'}
              </button>
              <button
                type="button"
                className="button"
                disabled={saving || clearing || !status?.configured}
                onClick={() => void handleDelete()}
              >
                {clearing ? '清除中…' : '清除 API Key'}
              </button>
            </div>
          </form>

          <InlineNote tone="info">
            外部证书接口使用 X-API-Key 请求头认证；证书更新只接受到期时间晚于当前证书的新证书。
          </InlineNote>
        </div>
      )}
    </Panel>
  );
}
