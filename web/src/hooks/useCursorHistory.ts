import { useLocation, useSearchParams } from 'react-router-dom';

export interface CursorPage {
  has_more: boolean;
  next_cursor?: string;
}

export interface UseCursorHistoryOptions {
  onCursorChange?: () => void;
}

export interface CursorHistoryState {
  currentCursor: string;
  cursorHistory: string[];
  goNext: (page: CursorPage | undefined) => void;
  goPrevious: () => void;
  returnToLatest: () => void;
  /** Clear the cursor stack and remove the cursor from the current URL. */
  resetCursorHistory: () => void;
}

function readCursorStack(state: unknown): string[] {
  if (!state || typeof state !== 'object') return [];
  const stack = (state as { cursorStack?: unknown }).cursorStack;
  if (!Array.isArray(stack) || !stack.every((item) => typeof item === 'string')) {
    return [];
  }
  return stack;
}

function withCursorStack(state: unknown, stack: string[]): Record<string, unknown> {
  return state && typeof state === 'object' && !Array.isArray(state)
    ? { ...(state as Record<string, unknown>), cursorStack: stack }
    : { cursorStack: stack };
}

/**
 * Cursor stack for newest-first lists. Cursor changes update the current URL
 * search params without dropping the applied filters. The stack is stored in
 * history state so browser back/forward restores the exact previous path and
 * filter/direct URL changes reset pagination instead of leaving a stale stack.
 */
export function useCursorHistory({
  onCursorChange,
}: UseCursorHistoryOptions = {}): CursorHistoryState {
  const [searchParams, setSearchParams] = useSearchParams();
  const location = useLocation();
  const currentCursor = searchParams.get('cursor') ?? '';
  const cursorHistory = readCursorStack(location.state);

  const updateCursor = (
    cursor: string,
    stack: string[],
    options: { replace?: boolean } = {},
  ) => {
    const next = new URLSearchParams(searchParams);
    if (cursor) next.set('cursor', cursor);
    else next.delete('cursor');
    onCursorChange?.();
    setSearchParams(next, {
      replace: options.replace,
      state: withCursorStack(location.state, stack),
    });
  };

  const goNext = (page: CursorPage | undefined) => {
    if (!page?.has_more || !page.next_cursor) return;
    updateCursor(page.next_cursor, [...cursorHistory, currentCursor]);
  };

  const goPrevious = () => {
    if (cursorHistory.length === 0) return;
    const previousCursor = cursorHistory[cursorHistory.length - 1];
    updateCursor(previousCursor, cursorHistory.slice(0, -1));
  };

  const returnToLatest = () => {
    updateCursor('', []);
  };

  const resetCursorHistory = () => {
    if (!currentCursor && cursorHistory.length === 0) return;
    updateCursor('', [], { replace: true });
  };

  return {
    currentCursor,
    cursorHistory,
    goNext,
    goPrevious,
    returnToLatest,
    resetCursorHistory,
  };
}
