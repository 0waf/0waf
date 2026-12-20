import { useCallback, useEffect, useRef, useState } from 'react';
import { useApiClient } from '../api/context';
import type {
  RuleCatalogSnapshot,
  RuleFeedStatus,
} from '../api/types';

export interface RuleFeedData {
  status: RuleFeedStatus | undefined;
  catalog: RuleCatalogSnapshot | undefined;
  loading: boolean;
  catalogLoading: boolean;
  error: unknown;
  catalogError: unknown;
  reload: () => Promise<void>;
  updateStatus: (status: RuleFeedStatus) => void;
  updateCatalog: (catalog: RuleCatalogSnapshot) => void;
}

/**
 * Loads feed status and runtime rule catalog together, preserving the last
 * successful values while a refresh is in flight so mutations do not blank
 * the page.
 */
export function useRuleFeed(): RuleFeedData {
  const client = useApiClient();
  const mounted = useRef(true);
  const generation = useRef(0);
  const [status, setStatus] = useState<RuleFeedStatus | undefined>(undefined);
  const [catalog, setCatalog] = useState<RuleCatalogSnapshot | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [catalogLoading, setCatalogLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [catalogError, setCatalogError] = useState<unknown>(null);

  const reload = useCallback(async () => {
    const current = ++generation.current;
    setLoading(true);
    setCatalogLoading(true);
    setError(null);
    setCatalogError(null);
    const [statusResult, catalogResult] = await Promise.allSettled([
      client.getRuleFeed(),
      client.getRuleCatalogSnapshot(),
    ]);
    if (!mounted.current || current !== generation.current) return;

    if (statusResult.status === 'fulfilled') {
      setStatus(statusResult.value);
    } else {
      setError(statusResult.reason);
    }
    if (catalogResult.status === 'fulfilled') {
      setCatalog(catalogResult.value);
    } else {
      setCatalogError(catalogResult.reason);
    }
    setLoading(false);
    setCatalogLoading(false);
  }, [client]);

  useEffect(() => {
    mounted.current = true;
    void reload();
    return () => {
      mounted.current = false;
      generation.current += 1;
    };
  }, [reload]);

  const updateStatus = useCallback((next: RuleFeedStatus) => {
    setStatus(next);
    setError(null);
  }, []);

  const updateCatalog = useCallback((next: RuleCatalogSnapshot) => {
    setCatalog(next);
    setCatalogError(null);
  }, []);

  return {
    status,
    catalog,
    loading,
    catalogLoading,
    error,
    catalogError,
    reload,
    updateStatus,
    updateCatalog,
  };
}
