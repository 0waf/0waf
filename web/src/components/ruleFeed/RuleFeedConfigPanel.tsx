import { KeyRound, Save, Trash2 } from 'lucide-react';
import type { RuleFeedStatus } from '../../api/types';
import { redactURLSecrets } from '../../lib/ruleFeed';
import {
  Field,
  InlineNote,
  Panel,
} from '../ui';

export function RuleFeedConfigPanel({
  status,
  urlInput,
  tokenInput,
  urlDirty,
  saving,
  clearing,
  disabled,
  error,
  onUrlChange,
  onTokenChange,
  onSave,
  onClearToken,
}: {
  status: RuleFeedStatus;
  urlInput: string;
  tokenInput: string;
  urlDirty: boolean;
  saving: boolean;
  clearing: boolean;
  disabled: boolean;
  error: string | null;
  onUrlChange: (value: string) => void;
  onTokenChange: (value: string) => void;
  onSave: () => void;
  onClearToken: () => void;
}) {
  const busy = saving || clearing;
  const tokenDirty = tokenInput.length > 0;
  const canSave = !busy && !disabled && (urlDirty || tokenDirty);
  const defaultHint = status.url && !status.url_override
    ? `；当前默认地址：${redactURLSecrets(status.url)}`
    : '';

  return (
    <Panel
      title="规则源配置"
      subtitle="配置在线规则源地址与订阅 token"
      action={<KeyRound size={16} aria-hidden="true" />}
    >
      <form
        className="panel-body stack gap-14"
        onSubmit={(event) => {
          event.preventDefault();
          onSave();
        }}
      >
        <Field
          label="规则源 URL"
          htmlFor="rule-feed-url"
          hint={`留空保存将清除控制台覆盖地址，恢复环境变量或配置文件默认值${defaultHint}。`}
        >
          <input
            id="rule-feed-url"
            name="rule_feed_url"
            type="text"
            inputMode="url"
            className="input mono"
            value={urlInput}
            autoComplete="off"
            spellCheck={false}
            placeholder="https://rules.example.com/api/v1/feed/latest"
            disabled={busy || disabled}
            onChange={(event) => onUrlChange(event.target.value)}
          />
        </Field>

        <Field
          label="订阅 token"
          htmlFor="rule-feed-token"
          hint={`只写不回显；留空保持不变，保存后仅显示掩码。当前：${
            status.has_token ? (status.token_masked || '****') : '未配置'
          }。`}
        >
          <input
            id="rule-feed-token"
            name="rule_feed_token"
            type="password"
            className="input mono"
            value={tokenInput}
            autoComplete="off"
            spellCheck={false}
            placeholder="留空保持不变"
            disabled={busy || disabled}
            onChange={(event) => onTokenChange(event.target.value)}
          />
        </Field>

        <InlineNote tone="info">
          订阅 token 只写不回显；清除 token 不会删除已安装的规则。
        </InlineNote>

        {error && (
          <InlineNote tone="danger">
            <span role="alert"><strong>配置失败：</strong>{error}</span>
          </InlineNote>
        )}

        <div className="form-actions">
          <button
            type="submit"
            className="button primary"
            disabled={!canSave}
          >
            {saving && <span className="spinner" aria-hidden="true" />}
            <Save size={14} aria-hidden="true" />
            {saving ? '保存中…' : '保存配置'}
          </button>
          <button
            type="button"
            className="button"
            disabled={busy || disabled || !status.has_token}
            onClick={onClearToken}
          >
            {clearing ? (
              <span className="spinner" aria-hidden="true" />
            ) : (
              <Trash2 size={14} aria-hidden="true" />
            )}
            {clearing ? '清除中…' : '清除 token'}
          </button>
        </div>
      </form>
    </Panel>
  );
}
