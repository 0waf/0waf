import { useCallback, useRef, useState } from 'react';

export interface AsyncActionState<K extends string = string> {
  busy: K | null;
  error: unknown;
  run: (key: K, action: () => Promise<void>) => Promise<boolean>;
  clearError: () => void;
  isBusy: (key?: K) => boolean;
}

/**
 * Single-flight async action state for form submissions and row mutations.
 * Only one action runs at a time; errors are captured and optionally reported
 * through the caller-supplied callback.
 */
export function useAsyncAction<K extends string = string>(
  onError?: (error: unknown, key: K) => void,
): AsyncActionState<K> {
  const [busy, setBusy] = useState<K | null>(null);
  const [error, setError] = useState<unknown>(null);
  const busyRef = useRef(false);
  const onErrorRef = useRef(onError);
  onErrorRef.current = onError;

  const run = useCallback(async (key: K, action: () => Promise<void>) => {
    if (busyRef.current) return false;
    busyRef.current = true;
    setBusy(key);
    setError(null);
    try {
      await action();
      return true;
    } catch (caught) {
      setError(caught);
      onErrorRef.current?.(caught, key);
      return false;
    } finally {
      busyRef.current = false;
      setBusy(null);
    }
  }, []);

  const clearError = useCallback(() => setError(null), []);
  const isBusy = useCallback(
    (key?: K) => (key === undefined ? busy !== null : busy === key),
    [busy],
  );
  return { busy, error, run, clearError, isBusy };
}
