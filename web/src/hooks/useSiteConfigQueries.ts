import type { Listener, SiteRevision } from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncData } from './useAsyncData';

const EMPTY_LISTENERS: Listener[] = [];
const EMPTY_REVISIONS: SiteRevision[] = [];

export function useSiteConfigQueries(siteId?: string) {
  const client = useApiClient();
  const isNew = !siteId;

  const catalogQuery = useAsyncData('rule-catalog', () => client.getRuleCatalog());
  const rulePolicyQuery = useAsyncData('rule-policy', () => client.getRulePolicy());
  const listenersQuery = useAsyncData('site-listeners', () => client.listListeners());
  const certificatesQuery = useAsyncData('site-certificates', () => client.listCertificates());
  const siteQuery = useAsyncData(`site:${siteId ?? 'new'}`, async () => {
    if (!siteId) return null;
    return client.getSite(siteId);
  });
  const revisionsQuery = useAsyncData(`site-revisions:${siteId ?? 'new'}`, async () => {
    if (!siteId) return null;
    return client.listSiteRevisions(siteId);
  });

  const listeners = listenersQuery.data ?? EMPTY_LISTENERS;
  const revisions = revisionsQuery.data?.revisions ?? EMPTY_REVISIONS;
  const siteName = siteQuery.data?.name ?? (isNew ? '新建防护站点' : '当前站点');

  return {
    isNew,
    catalogQuery,
    rulePolicyQuery,
    listenersQuery,
    certificatesQuery,
    siteQuery,
    revisionsQuery,
    listeners,
    revisions,
    siteName,
  };
}
