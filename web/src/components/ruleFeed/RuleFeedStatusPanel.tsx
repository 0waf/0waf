import { RefreshCw } from 'lucide-react';
import type {
  RuleCatalogSnapshot,
  RuleFeedCheckResult,
  RuleFeedStatus,
} from '../../api/types';
import { formatDateTime, formatNumber } from '../../lib/format';
import {
  channelLabel,
  checkStatusPresentation,
  isRuleHistoryActive,
  redactURLSecrets,
  sanitizeRuleFeedError,
  sourceLabel,
} from '../../lib/ruleFeed';
import {
  AdvancedDetails,
  InlineNote,
  KvRow,
  Panel,
  Tag,
} from '../ui';

function sourceTone(
  source: RuleFeedStatus['source'],
): 'ok' | 'warn' | 'danger' | 'info' | 'neutral' {
  if (source === 'feed') return 'info';
  if (source === 'offline') return 'warn';
  return 'neutral';
}

function channelTone(
  channel: RuleFeedStatus['channel'],
): 'ok' | 'warn' | 'danger' | 'info' | 'neutral' {
  if (channel === 'subscription') return 'ok';
  if (channel === 'free') return 'info';
  if (channel === 'offline') return 'warn';
  return 'neutral';
}

export function RuleFeedStatusPanel({
  status,
  catalog,
  catalogError,
  catalogLoading,
  checkResult,
  checkError,
}: {
  status: RuleFeedStatus;
  catalog?: RuleCatalogSnapshot;
  catalogError?: unknown;
  catalogLoading: boolean;
  checkResult: RuleFeedCheckResult | null;
  checkError: string | null;
}) {
  const check = checkStatusPresentation(status.last_status);
  const activeHistory = (status.history ?? []).find(
    (entry) => isRuleHistoryActive(entry, status.active_history_id),
  );
  const currentHash = catalog?.sha256 || activeHistory?.package_sha256 || '';
  const ruleCount = catalog?.rule_count ?? activeHistory?.rule_count;
  const lastErrorText = status.last_error
    ? sanitizeRuleFeedError(status.last_error)
    : '';
  const tokenError = status.has_token && !status.token_available && status.token_error
    ? sanitizeRuleFeedError(status.token_error)
    : '';
  const tokenHint = status.has_token && !status.token_available && !tokenError
    ? '已保存的订阅 token 当前不可用，检查时将按免费规则处理。'
    : tokenError
      ? `已保存的订阅 token 当前不可用：${tokenError}`
      : '';

  return (
    <Panel
      title="当前规则状态"
      subtitle="当前生效规则包、规则源与最近一次检查结果"
      action={<RefreshCw size={16} aria-hidden="true" />}
    >
      <div className="panel-body stack gap-14">
        {status.last_status === '' && (
          <InlineNote tone="info">
            尚未执行过规则检查；配置规则源后可点击“立即检查”，也可直接导入离线规则包。
          </InlineNote>
        )}
        <dl className="kv">
          <KvRow label="规则源状态">
            <span className="row gap-6">
              <Tag tone={status.configured ? 'ok' : 'warn'}>
                {status.configured ? '已配置' : '未配置'}
              </Tag>
              {status.url_override && <Tag tone="info">控制台覆盖</Tag>}
            </span>
          </KvRow>
          <KvRow label="规则源地址">
            {status.url ? (
              <code className="hash-cell">{redactURLSecrets(status.url)}</code>
            ) : (
              <span className="muted">未配置规则源地址</span>
            )}
          </KvRow>
          <KvRow label="订阅 token">
            <span className="rule-token-mask">
              <Tag tone={status.has_token ? 'ok' : 'neutral'}>
                {status.has_token ? '已配置' : '未配置'}
              </Tag>
              {status.has_token && (
                <code>{status.token_masked || '****'}</code>
              )}
            </span>
          </KvRow>
          <KvRow label="当前规则版本">
            <span className="mono">
              {status.current_ruleset_version || '未加载'}
            </span>
          </KvRow>
          <KvRow label="当前序列">
            <span>{status.current_sequence}</span>
          </KvRow>
          <KvRow label="规则来源">
            <Tag tone={sourceTone(status.source)}>
              {sourceLabel(status.source)}
            </Tag>
          </KvRow>
          <KvRow label="更新渠道">
            <Tag tone={channelTone(status.channel)}>
              {channelLabel(status.channel)}
            </Tag>
          </KvRow>
          <KvRow label="漏洞规则数">
            {ruleCount !== undefined ? (
              <span>{formatNumber(ruleCount)} 条</span>
            ) : catalogLoading ? (
              <span className="muted">正在读取规则目录…</span>
            ) : (
              <span>—</span>
            )}
          </KvRow>
          <KvRow label="当前规则包哈希">
            {currentHash ? (
              <code className="hash-cell">{currentHash}</code>
            ) : (
              <span>—</span>
            )}
          </KvRow>
          <KvRow label="上次检查时间">
            <span>
              {status.last_check_at
                ? formatDateTime(status.last_check_at)
                : '尚未检查'}
            </span>
          </KvRow>
          <KvRow label="上次检查状态">
            <Tag tone={check.tone}>{check.label}</Tag>
          </KvRow>
          <KvRow label="上次应用时间">
            <span>
              {status.last_applied_at
                ? formatDateTime(status.last_applied_at)
                : '尚未应用'}
            </span>
          </KvRow>
          <KvRow label="订阅提示">
            <span className={status.subscription_hint ? 'warn-text' : 'muted'}>
              {status.subscription_hint || '无'}
            </span>
          </KvRow>
        </dl>

        {tokenHint && (
          <InlineNote tone="warn">
            <span role="alert">{tokenHint}</span>
          </InlineNote>
        )}
        {Boolean(catalogError) && (
          <InlineNote tone="warn">
            <span role="alert">
              <strong>无法读取当前规则目录：</strong>
              {sanitizeRuleFeedError(catalogError)}
            </span>
          </InlineNote>
        )}
        {lastErrorText && (
          <InlineNote tone="danger">
            <span role="alert">
              <strong>最近一次检查错误：</strong>
              {lastErrorText}
              {status.last_error_at && (
                <span className="micro muted">
                  {' '}（记录于 {formatDateTime(status.last_error_at)}）
                </span>
              )}
            </span>
          </InlineNote>
        )}
        {checkError && checkError !== lastErrorText && (
          <InlineNote tone="danger">
            <span role="alert">
              <strong>立即检查失败：</strong>
              {checkError}
            </span>
          </InlineNote>
        )}
        {checkResult && (
          <InlineNote tone={checkResult.changed ? 'ok' : 'info'}>
            <span role="status">
              <strong>检查完成：</strong>
              {checkResult.changed ? '已应用新版本' : '当前已是最新版本'}
              {' '}· 序列 {checkResult.sequence} · {formatNumber(checkResult.rule_count)} 条规则
            </span>
          </InlineNote>
        )}

        <AdvancedDetails>
          <dl className="kv">
            <KvRow label="控制台覆盖地址">
              <code>
                {status.url_override
                  ? redactURLSecrets(status.url_override)
                  : '未设置（使用默认配置）'}
              </code>
            </KvRow>
            <KvRow label="自动检查间隔">
              <span className="mono">{status.interval || '—'}</span>
            </KvRow>
            <KvRow label="允许不安全地址">
              <span className="mono">{String(status.allow_insecure)}</span>
            </KvRow>
            <KvRow label="验签公钥">
              <span className="mono">
                {status.public_key_configured ? '已配置' : '未配置'}
                {status.key_ids.length > 0 ? `（${status.key_ids.join(', ')}）` : ''}
              </span>
            </KvRow>
            <KvRow label="生效序列">
              <span className="mono">{status.active_sequence}</span>
            </KvRow>
            {status.accepted_ruleset_version && (
              <KvRow label="已接受版本">
                <span className="mono">{status.accepted_ruleset_version}</span>
              </KvRow>
            )}
            {status.active_history_id && (
              <KvRow label="生效历史条目">
                <span className="mono">{status.active_history_id}</span>
              </KvRow>
            )}
            {status.last_error_at && (
              <KvRow label="错误记录时间">
                <span className="mono">{status.last_error_at}</span>
              </KvRow>
            )}
          </dl>
        </AdvancedDetails>
      </div>
    </Panel>
  );
}
