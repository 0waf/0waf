import type { RuleFeedHistoryEntry, RuleFeedStatus } from '../../api/types';
import { formatDateTime, formatNumber } from '../../lib/format';
import {
  channelLabel,
  isRuleHistoryActive,
  sourceLabel,
} from '../../lib/ruleFeed';
import {
  InlineNote,
  Panel,
  Tag,
} from '../ui';

const MAX_VISIBLE_HISTORY = 5;

function channelTone(
  channel: RuleFeedHistoryEntry['channel'],
): 'ok' | 'warn' | 'info' | 'neutral' {
  if (channel === 'subscription') return 'ok';
  if (channel === 'free') return 'info';
  if (channel === 'offline') return 'warn';
  return 'neutral';
}

export function RuleFeedHistoryPanel({
  status,
  busy,
  error,
  onRollback,
}: {
  status: RuleFeedStatus;
  busy: boolean;
  error: string | null;
  onRollback: (entry: RuleFeedHistoryEntry) => void;
}) {
  const history = (status.history ?? []).slice(0, MAX_VISIBLE_HISTORY);

  return (
    <Panel
      title="版本历史"
      subtitle="保留最近 5 个已应用版本；回滚前需要二次确认。"
      action={<Tag tone="neutral">最近 {history.length} / {MAX_VISIBLE_HISTORY}</Tag>}
    >
      <div className="panel-body stack gap-12">
        {error && (
          <InlineNote tone="danger">
            <span role="alert"><strong>回滚失败：</strong>{error}</span>
          </InlineNote>
        )}
        {history.length === 0 ? (
          <div className="empty-inline">
            暂无已应用的规则版本。成功检查更新或导入离线规则包后会记录在此。
          </div>
        ) : (
          <div
            className="table-scroll"
            role="region"
            aria-label="规则版本历史"
            tabIndex={0}
          >
            <table className="data-table compact-table">
              <caption className="sr-only">规则版本历史</caption>
              <thead>
                <tr>
                  <th scope="col">应用时间</th>
                  <th scope="col">规则版本</th>
                  <th scope="col">序列</th>
                  <th scope="col">来源 / 渠道</th>
                  <th scope="col">规则数</th>
                  <th scope="col">规则包哈希</th>
                  <th scope="col">操作</th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry) => {
                  const active = isRuleHistoryActive(entry, status.active_history_id);
                  return (
                    <tr key={entry.id} className={active ? 'is-selected' : undefined}>
                      <td>
                        <span className="event-time">
                          {entry.applied_at ? formatDateTime(entry.applied_at) : '—'}
                        </span>
                      </td>
                      <td>
                        <code>{entry.ruleset_version || '—'}</code>
                      </td>
                      <td className="figure">{entry.sequence}</td>
                      <td>
                        <div className="stack gap-4">
                          <span>{sourceLabel(entry.source)}</span>
                          <span>
                            <Tag tone={channelTone(entry.channel)}>
                              {channelLabel(entry.channel)}
                            </Tag>
                          </span>
                        </div>
                      </td>
                      <td className="figure">{formatNumber(entry.rule_count)} 条</td>
                      <td>
                        {entry.package_sha256 ? (
                          <code className="hash-cell">{entry.package_sha256}</code>
                        ) : (
                          <span>—</span>
                        )}
                      </td>
                      <td className="row-action">
                        <div className="row-actions">
                          {active && <Tag tone="ok">当前版本</Tag>}
                          <button
                            type="button"
                            className="button small"
                            disabled={active || busy}
                            title={active
                              ? '当前版本不可重复回滚'
                              : busy
                                ? '正在处理其他规则更新操作'
                                : undefined}
                            onClick={() => onRollback(entry)}
                          >
                            回滚到此版本
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Panel>
  );
}
