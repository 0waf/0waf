import { useCallback, useEffect, useRef, useState } from 'react';

export interface AsyncData<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
}

/**
 * Loads async page data and exposes reload state. The key controls reloads;
 * the loader is kept in a ref so callers do not need to memoize closures.
 */
export function useAsyncData<T>(key: string, load: () => Promise<T>): AsyncData<T> {
  const loader = useRef(load);
  loader.current = load;
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<{ data: T | undefined; error: unknown; loading: boolean }>({
    data: undefined,
    error: null,
    loading: true,
  });

  useEffect(() => {
    let active = true;
    setState({ data: undefined, error: null, loading: true });
    void loader.current().then(
      (data) => {
        if (active) setState({ data, error: null, loading: false });
      },
      (error: unknown) => {
        if (active) setState({ data: undefined, error, loading: false });
      },
    );
    return () => {
      active = false;
    };
  }, [key, revision]);

  const reload = useCallback(() => {
    setRevision((current) => current + 1);
  }, []);

  return { ...state, reload };
}
