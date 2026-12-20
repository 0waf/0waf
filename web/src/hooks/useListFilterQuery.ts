import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  inferTimeRangePreset,
  resolveTimeRangeForApply,
  type TimeRangePreset,
} from '../lib/timeRange';

export interface ListFilterValues {
  from: string;
  to: string;
}

export interface UseListFilterQueryOptions<T extends ListFilterValues> {
  readFilters: (params: URLSearchParams) => T;
  buildSearchParams: (filters: T) => URLSearchParams;
  emptyFilters: T;
  /** Reset page-owned state such as cursor history or a selected row. */
  onReset?: () => void;
}

export interface ListFilterQueryState<T extends ListFilterValues> {
  searchParams: URLSearchParams;
  appliedKey: string;
  appliedFilters: T;
  currentFilterKey: string;
  draft: T;
  timePreset: TimeRangePreset;
  updateDraft: (key: keyof T, value: string) => void;
  changeTimePreset: (preset: TimeRangePreset) => void;
  applyFilters: (event: FormEvent<HTMLFormElement>) => void;
  clearFilters: () => void;
}

/**
 * Snapshot of list-page filter URL state plus the editable draft form state.
 * Apply and clear write canonical filter params through the page-provided
 * builder; external URL changes resync the draft and time preset.
 */
export function useListFilterQuery<T extends ListFilterValues>({
  readFilters,
  buildSearchParams,
  emptyFilters,
  onReset,
}: UseListFilterQueryOptions<T>): ListFilterQueryState<T> {
  const [searchParams, setSearchParams] = useSearchParams();
  const appliedKey = searchParams.toString();
  const appliedFilters = readFilters(searchParams);
  const currentFilterKey = buildSearchParams(appliedFilters).toString();

  const [draft, setDraft] = useState<T>(() => readFilters(searchParams));
  const [timePreset, setTimePreset] = useState<TimeRangePreset>(() => {
    const initial = readFilters(searchParams);
    return inferTimeRangePreset(initial.from, initial.to);
  });
  const syncedFilterKey = useRef(currentFilterKey);
  const pendingPresetRef = useRef<{ key: string; preset: TimeRangePreset } | null>(null);
  const onResetRef = useRef(onReset);
  onResetRef.current = onReset;

  useEffect(() => {
    if (syncedFilterKey.current === currentFilterKey) return;
    syncedFilterKey.current = currentFilterKey;
    const nextDraft = readFilters(searchParams);
    setDraft(nextDraft);
    const pending = pendingPresetRef.current;
    if (pending && pending.key === currentFilterKey) {
      setTimePreset(pending.preset);
      pendingPresetRef.current = null;
    } else {
      setTimePreset(inferTimeRangePreset(nextDraft.from, nextDraft.to));
    }
  }, [currentFilterKey, searchParams, readFilters]);

  const updateDraft = (key: keyof T, value: string) => {
    setDraft((current) => ({ ...current, [key]: value }) as T);
  };

  const changeTimePreset = (next: TimeRangePreset) => {
    setTimePreset(next);
    if (next === 'custom') return;
    const bounds = resolveTimeRangeForApply(next, draft.from, draft.to);
    setDraft((current) => ({ ...current, ...bounds }) as T);
  };

  const applyFilters = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const bounds = resolveTimeRangeForApply(timePreset, draft.from, draft.to);
    const nextDraft = { ...draft, ...bounds } as T;
    const nextParams = buildSearchParams(nextDraft);
    const nextKey = nextParams.toString();
    onResetRef.current?.();
    setDraft(nextDraft);
    pendingPresetRef.current = nextKey === currentFilterKey
      ? null
      : { key: nextKey, preset: timePreset };
    setSearchParams(nextParams);
  };

  const clearFilters = () => {
    onResetRef.current?.();
    setDraft(emptyFilters);
    setTimePreset('all');
    pendingPresetRef.current = currentFilterKey === ''
      ? null
      : { key: '', preset: 'all' };
    setSearchParams(new URLSearchParams());
  };

  return {
    searchParams,
    appliedKey,
    appliedFilters,
    currentFilterKey,
    draft,
    timePreset,
    updateDraft,
    changeTimePreset,
    applyFilters,
    clearFilters,
  };
}
