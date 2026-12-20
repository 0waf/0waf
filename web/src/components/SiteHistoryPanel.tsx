import { useEffect } from 'react';
import { RefreshCw } from 'lucide-react';
import { siteWriteProblem } from '../lib/problemPresentation';
import type { SiteRecord, SiteRevision } from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncAction } from '../hooks/useAsyncAction';
import { useToast } from '../state/ToastContext';
import { SiteRevisionCard } from './SiteRevisionCard';
import { InlineNote, Panel } from './ui';

function friendlyRestoreError(error: unknown): string {
  return siteWriteProblem(error, {
    fallbackHeading: '恢复版本失败',
    fallbackHint: '恢复版本失败，当前配置未改变，请稍后重试。',
    overrides: {
      409: { hint: '当前无法恢复此版本，请检查配置后重试。' },
      412: { hint: '站点配置已被其他操作更新，请先重新加载后再恢复。' },
    },
  });
}

export function SiteHistoryPanel({
  siteId,
  activeRevision,
  revisions,
  etag,
  dirty,
  onRestored,
  onReload,
}: {
  siteId: string;
  activeRevision: number;
  revisions: SiteRevision[];
  etag: string | null;
  dirty: boolean;
  onRestored: (record: SiteRecord) => void;
  onReload: () => void;
}) {
  const client = useApiClient();
  const toast = useToast();
  const restoreAction = useAsyncAction<string>();
  const restoreError = restoreAction.error;
  const restoring = restoreAction.busy === null ? null : Number(restoreAction.busy);

  useEffect(() => {
    restoreAction.clearError();
  }, [siteId, activeRevision, restoreAction.clearError]);

  const ordered = [...revisions].sort((a, b) => b.revision - a.revision);

  const restoreRevision = async (revision: number) => {
    if (!etag || restoring !== null) return;
    const confirmed = window.confirm(
      `确认将站点恢复到版本 ${revision} 并立即生效？\n\n`
        + '系统会生成一个新的配置版本并立即更新线上配置；'
        + '如果校验或生效失败，当前生效版本保持不变。'
        + (dirty ? '\n\n当前未保存的修改将被丢弃。' : ''),
    );
    if (!confirmed) return;
    await restoreAction.run(String(revision), async () => {
      try {
        const restored = await client.activateSiteRevision(siteId, revision, etag);
        toast.success(
          `已恢复到版本 ${revision} 并生效`,
          `当前生效版本为 ${restored.active_revision}`,
        );
        onRestored(restored);
      } catch (error) {
        toast.error('恢复版本失败', new Error(friendlyRestoreError(error)));
        throw error;
      }
    });
  };

  return (
    <Panel
      title="配置版本"
      subtitle="每次保存或回滚都会生成一个版本；恢复历史版本会立即生效。"
      action={(
        <button
          type="button"
          className="button small"
          onClick={onReload}
          disabled={restoring !== null}
        >
          <RefreshCw size={14} /> 刷新
        </button>
      )}
    >
      <div className="panel-body stack gap-12">
        {restoreError !== null && (
          <InlineNote tone="danger">
            <div className="stack gap-8">
              <span>
                <strong>恢复失败：</strong>
                {friendlyRestoreError(restoreError)}
              </span>
              <div>
                <button type="button" className="button small" onClick={onReload}>
                  重新加载当前配置
                </button>
              </div>
            </div>
          </InlineNote>
        )}

        {ordered.length === 0 && (
          <div className="empty-inline">还没有配置版本。</div>
        )}

        {ordered.map((revision) => (
          <SiteRevisionCard
            key={`${siteId}:${revision.revision}:${activeRevision}`}
            siteId={siteId}
            revision={revision}
            active={revision.revision === activeRevision}
            restoring={restoring === revision.revision}
            restoreDisabled={!etag || restoring !== null}
            onRestore={restoreRevision}
          />
        ))}
      </div>
    </Panel>
  );
}
