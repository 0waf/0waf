import { useEffect, useState } from 'react';
import { RefreshCw, RotateCw, ShieldCheck } from 'lucide-react';
import { useApiClient } from '../api/context';
import type {
  RuleFeedCheckResult,
  RuleFeedHistoryEntry,
  RuleFeedUpdateInput,
} from '../api/types';
import { EmptyRulesBanner } from '../components/EmptyRulesBanner';
import { RuleFeedConfigPanel } from '../components/ruleFeed/RuleFeedConfigPanel';
import { RuleFeedHistoryPanel } from '../components/ruleFeed/RuleFeedHistoryPanel';
import { RuleFeedImportPanel } from '../components/ruleFeed/RuleFeedImportPanel';
import { RuleFeedStatusPanel } from '../components/ruleFeed/RuleFeedStatusPanel';
import {
  ErrorState,
  InlineNote,
  LoadingBlock,
  Panel,
} from '../components/ui';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useRuleFeed } from '../hooks/useRuleFeed';
import { usePageSubtitle } from '../components/PageChrome';
import { PageNotices, PageToolbar } from '../components/PageToolbar';
import {
  isRuleHistoryActive,
  ruleImportFailureMessage,
  sanitizeRuleFeedError,
} from '../lib/ruleFeed';
import { useToast } from '../state/ToastContext';

type RuleFeedAction = 'save' | 'clear-token' | 'check' | 'rollback' | 'import';

export function RuleFeedPage() {
  const client = useApiClient();
  const toast = useToast();
  const {
    status,
    catalog,
    loading,
    catalogLoading,
    error,
    catalogError,
    reload,
    updateStatus,
    updateCatalog,
  } = useRuleFeed();
  const action = useAsyncAction<RuleFeedAction>();

  const [urlInput, setUrlInput] = useState('');
  const [tokenInput, setTokenInput] = useState('');
  const [configError, setConfigError] = useState<string | null>(null);
  const [checkResult, setCheckResult] = useState<RuleFeedCheckResult | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [rollbackError, setRollbackError] = useState<string | null>(null);
  const [importError, setImportError] = useState<string | null>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);

  const urlOverride = status?.url_override ?? '';
  useEffect(() => {
    setUrlInput(urlOverride);
  }, [urlOverride]);

  const saving = action.isBusy('save');
  const clearing = action.isBusy('clear-token');
  const checking = action.isBusy('check');
  const importing = action.isBusy('import');
  const actionBusy = action.isBusy();
  const urlDirty = Boolean(status) && urlInput.trim() !== (status?.url_override ?? '');
  usePageSubtitle('配置在线规则源与订阅 token，立即检查更新，导入离线规则包，并回滚到最近保留版本。');

  const saveConfig = async () => {
    if (!status || saving || actionBusy) return;
    const tokenValue = tokenInput.trim();
    if (tokenInput.length > 0 && !tokenValue) {
      setConfigError('订阅 token 不能为空；如需清除已保存的 token，请使用“清除 token”按钮。');
      return;
    }
    if (tokenValue && /\s/.test(tokenValue)) {
      setConfigError('订阅 token 不能包含空白字符。');
      return;
    }

    const payload: RuleFeedUpdateInput = {};
    if (urlDirty) payload.url = urlInput.trim();
    if (tokenInput.length > 0) payload.token = tokenValue;
    if (payload.url === undefined && payload.token === undefined) return;

    await action.run('save', async () => {
      try {
        const next = await client.updateRuleFeed(payload);
        updateStatus(next);
        if (payload.url !== undefined) setUrlInput(next.url_override);
        if (payload.token !== undefined) setTokenInput('');
        setConfigError(null);
        toast.success(
          '规则源配置已保存',
          payload.url === ''
            ? '已清除控制台覆盖地址，将使用默认规则源配置'
            : '配置已更新',
        );
        await reload();
      } catch (caught) {
        const message = sanitizeRuleFeedError(
          caught,
          tokenValue ? [tokenValue] : [],
        );
        setConfigError(message);
        toast.error('保存规则源配置失败', message);
        throw caught;
      }
    });
  };

  const clearToken = async () => {
    if (!status?.has_token || clearing || actionBusy) return;
    await action.run('clear-token', async () => {
      try {
        const next = await client.clearRuleFeedToken();
        updateStatus(next);
        setTokenInput('');
        setConfigError(null);
        toast.success('订阅 token 已清除', '已安装的规则保持不变');
        await reload();
      } catch (caught) {
        const message = sanitizeRuleFeedError(caught);
        setConfigError(message);
        toast.error('清除订阅 token 失败', message);
        throw caught;
      }
    });
  };

  const checkNow = async () => {
    if (!status || checking || actionBusy) return;
    setCheckError(null);
    setCheckResult(null);
    await action.run('check', async () => {
      try {
        const result = await client.checkRuleFeed();
        setCheckResult(result);
        setCheckError(null);
        toast.success(
          result.changed ? '规则检查完成并已应用更新' : '规则检查完成',
          result.changed
            ? `序列 ${result.sequence}，共 ${result.rule_count} 条规则`
            : '当前规则已是最新版本',
        );
        await reload();
      } catch (caught) {
        const message = sanitizeRuleFeedError(caught);
        setCheckError(message);
        toast.error('检查规则更新失败', message);
        await reload();
        throw caught;
      }
    });
  };

  const rollback = async (entry: RuleFeedHistoryEntry) => {
    if (!status || actionBusy) return;
    if (isRuleHistoryActive(entry, status.active_history_id)) return;
    const label = entry.ruleset_version || `序列 ${entry.sequence}`;
    const confirmed = window.confirm(
      `确认回滚到 ${label}（序列 ${entry.sequence}，${entry.rule_count} 条规则）？\n\n`
      + '回滚会重新校验并立即应用该历史版本；当前版本仍会保留在历史记录中。',
    );
    if (!confirmed) return;

    setRollbackError(null);
    await action.run('rollback', async () => {
      try {
        const result = await client.rollbackRuleFeed({ history_id: entry.id });
        updateStatus(result.status);
        setRollbackError(null);
        toast.success(
          '已回滚到历史版本',
          `${result.restored.ruleset_version || label} · 序列 ${result.restored.sequence}`,
        );
        await reload();
      } catch (caught) {
        const message = sanitizeRuleFeedError(caught);
        setRollbackError(message);
        toast.error('回滚规则版本失败', message);
        throw caught;
      }
    });
  };

  const importPackage = async (packageJson: string): Promise<boolean> => {
    if (actionBusy) {
      setImportError('正在处理其他规则更新操作，请稍后再试。');
      return false;
    }
    let succeeded = false;
    setImportError(null);
    setImportSuccess(null);
    await action.run('import', async () => {
      try {
        const result = await client.importRuleCatalog(packageJson);
        updateCatalog(result);
        setImportSuccess(
          `已应用 ${result.rule_count} 条规则（规则集 ${result.ruleset_version || '—'}）。`,
        );
        toast.success(
          '离线规则包已导入',
          `当前共 ${result.rule_count} 条漏洞规则`,
        );
        await reload();
        succeeded = true;
      } catch (caught) {
        const message = ruleImportFailureMessage(caught);
        setImportError(message);
        toast.error('导入离线规则包失败', message);
        throw caught;
      }
    });
    return succeeded;
  };

  return (
    <div className="page">
      <h1 className="sr-only">规则更新</h1>

      {status && (Boolean(error) || catalog?.rule_count === 0) && (
        <PageNotices>
          {Boolean(error) && (
            <InlineNote tone="danger">
              <span role="alert">
                <strong>刷新规则更新状态失败：</strong>
                {sanitizeRuleFeedError(error)}
              </span>
            </InlineNote>
          )}
          {catalog?.rule_count === 0 && (
            <EmptyRulesBanner
              action={(
                <a className="button small" href="#rule-feed-import">
                  上传离线规则包
                </a>
              )}
            />
          )}
        </PageNotices>
      )}

      <PageToolbar
        leading={(
          <span className="toolbar-meta">
            <ShieldCheck size={14} aria-hidden="true" />
            {catalog
              ? `共 ${catalog.rule_count} 条漏洞规则`
              : loading || catalogLoading
                ? '正在加载规则状态'
                : '规则目录不可用'}
          </span>
        )}
        actions={(
          <>
            <button
              type="button"
              className="button small"
              onClick={() => { void reload(); }}
              disabled={loading || actionBusy}
            >
              <RotateCw size={14} aria-hidden="true" />
              {loading ? '刷新中…' : '刷新状态'}
            </button>
            <button
              type="button"
              className="button small primary"
              onClick={() => { void checkNow(); }}
              disabled={!status || actionBusy}
            >
              {checking ? (
                <span className="spinner" aria-hidden="true" />
              ) : (
                <RefreshCw size={14} aria-hidden="true" />
              )}
              {checking ? '检查中…' : '立即检查'}
            </button>
          </>
        )}
        actionsLabel="规则更新操作"
      />

      {loading && !status ? (
        <Panel>
          <LoadingBlock rows={8} label="正在加载规则更新状态" />
        </Panel>
      ) : error && !status ? (
        <Panel>
          <ErrorState error={error} onRetry={() => { void reload(); }} />
        </Panel>
      ) : status ? (
        <div className="stack gap-18">
          <div className="layout-main">
            <RuleFeedStatusPanel
              status={status}
              catalog={catalog}
              catalogError={catalogError}
              catalogLoading={catalogLoading}
              checkResult={checkResult}
              checkError={checkError}
            />
            <div className="stack">
              <RuleFeedConfigPanel
                status={status}
                urlInput={urlInput}
                tokenInput={tokenInput}
                urlDirty={urlDirty}
                saving={saving}
                clearing={clearing}
                disabled={actionBusy}
                error={configError}
                onUrlChange={(value) => {
                  setUrlInput(value);
                  setConfigError(null);
                }}
                onTokenChange={(value) => {
                  setTokenInput(value);
                  setConfigError(null);
                }}
                onSave={() => { void saveConfig(); }}
                onClearToken={() => { void clearToken(); }}
              />
              <div id="rule-feed-import">
                <RuleFeedImportPanel
                  busy={importing}
                  disabled={actionBusy}
                  error={importError}
                  success={importSuccess}
                  onImport={importPackage}
                  onClearFeedback={() => {
                    setImportError(null);
                    setImportSuccess(null);
                  }}
                />
              </div>
            </div>
          </div>

          <RuleFeedHistoryPanel
            status={status}
            busy={actionBusy}
            error={rollbackError}
            onRollback={(entry) => { void rollback(entry); }}
          />
        </div>
      ) : (
        <Panel>
          <ErrorState
            error={error}
            onRetry={() => { void reload(); }}
          />
        </Panel>
      )}
    </div>
  );
}
