export interface CursorPaginationBarProps {
  ariaLabel: string;
  hasMore: boolean;
  nextCursor?: string;
  currentCursor: string | null;
  historyLength: number;
  onPrevious: () => void;
  onNext: () => void;
  onReturnToLatest: () => void;
  moreLabel: string;
  lastLabel: string;
  statusSuffix?: string;
}

/** Shared cursor pagination controls for event and audit lists. */
export function CursorPaginationBar({
  ariaLabel,
  hasMore,
  nextCursor,
  currentCursor,
  historyLength,
  onPrevious,
  onNext,
  onReturnToLatest,
  moreLabel,
  lastLabel,
  statusSuffix = '',
}: CursorPaginationBarProps) {
  return (
    <div className="pagination-bar" role="navigation" aria-label={ariaLabel}>
      <span className="toolbar-meta">
        {hasMore ? moreLabel : lastLabel}{statusSuffix}
      </span>
      <div className="actions">
        <button
          type="button"
          className="button small"
          onClick={onPrevious}
          disabled={!currentCursor || historyLength === 0}
        >
          上一页
        </button>
        <button
          type="button"
          className="button small primary"
          onClick={onNext}
          disabled={!hasMore || !nextCursor}
        >
          下一页
        </button>
        <button
          type="button"
          className="button small"
          onClick={onReturnToLatest}
          disabled={!currentCursor}
        >
          返回最新
        </button>
      </div>
    </div>
  );
}
