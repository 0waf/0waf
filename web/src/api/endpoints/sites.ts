import type {
  CreateSiteInput,
  Site,
  SiteDetail,
  SiteNginxConfig,
  SiteRecord,
  SiteRevisionDetail,
  SiteRevisionList,
  SiteWriteInput,
} from '../types';
import { requireStrongETag, type Transport } from '../transport';
import { policyForWrite } from '../../lib/policy';

export interface SiteEndpoints {
  listSites(): Promise<Site[]>;
  getSite(id: string): Promise<SiteRecord>;
  createSite(input: CreateSiteInput): Promise<SiteRecord>;
  updateSite(id: string, input: SiteWriteInput, etag: string): Promise<SiteRecord>;
  deleteSite(id: string, etag: string): Promise<void>;
  listSiteRevisions(siteId: string): Promise<SiteRevisionList>;
  getSiteRevision(siteId: string, revision: number): Promise<SiteRevisionDetail>;
  getSiteNginxConfig(siteId: string): Promise<SiteNginxConfig>;
  getSiteRevisionNginxConfig(
    siteId: string,
    revision: number,
  ): Promise<SiteNginxConfig>;
  activateSiteRevision(
    siteId: string,
    revision: number,
    etag: string,
  ): Promise<SiteRecord>;
}

export function createSiteEndpoints(transport: Transport): SiteEndpoints {
  return {
    async listSites() {
      const { body } = await transport.request<Site[]>('/sites');
      return body;
    },

    async createSite(input) {
      const { body, etag } = await transport.jsonRequest<SiteDetail>(
        '/sites',
        'POST',
        {
          name: input.name,
          listener_ids: input.listener_ids,
          host: input.host,
          ...(input.upstream_host ? { upstream_host: input.upstream_host } : {}),
          ...(input.certificate_id ? { certificate_id: input.certificate_id } : {}),
          ...(input.custom_config ? { custom_config: input.custom_config } : {}),
          ...(input.request_headers !== undefined
            ? { request_headers: input.request_headers }
            : {}),
          ...(input.client_max_body_size !== undefined
            ? { client_max_body_size: input.client_max_body_size }
            : {}),
          ...(input.block_page ? { block_page: input.block_page } : {}),
          upstream: input.upstream,
          policy: policyForWrite(input.policy),
        },
      );
      return { ...body, etag };
    },

    async getSite(id) {
      const { body, etag } = await transport.request<SiteDetail>(
        `/sites/${encodeURIComponent(id)}`,
      );
      return { ...body, etag };
    },

    async updateSite(id, input, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<SiteDetail>(
        `/sites/${encodeURIComponent(id)}`,
        'PUT',
        {
          ...(input.name !== undefined ? { name: input.name } : {}),
          listener_ids: input.listener_ids,
          host: input.host,
          ...(input.upstream_host ? { upstream_host: input.upstream_host } : {}),
          ...(input.certificate_id ? { certificate_id: input.certificate_id } : {}),
          ...(input.custom_config ? { custom_config: input.custom_config } : {}),
          ...(input.request_headers !== undefined
            ? { request_headers: input.request_headers }
            : {}),
          ...(input.client_max_body_size !== undefined
            ? { client_max_body_size: input.client_max_body_size }
            : {}),
          ...(input.block_page ? { block_page: input.block_page } : {}),
          upstream: input.upstream,
          policy: policyForWrite(input.policy),
        },
        { etag: requireStrongETag(etag, '保存站点配置') },
      );
      return { ...body, etag: responseEtag };
    },

    async deleteSite(id, etag) {
      await transport.request<void>(
        `/sites/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
        { etag: requireStrongETag(etag, '删除站点'), allowEmpty: true },
      );
    },

    async listSiteRevisions(siteId) {
      const { body } = await transport.request<SiteRevisionList>(
        `/sites/${encodeURIComponent(siteId)}/revisions`,
      );
      return body;
    },

    async getSiteRevision(siteId, revision) {
      const { body } = await transport.request<SiteRevisionDetail>(
        `/sites/${encodeURIComponent(siteId)}/revisions/${encodeURIComponent(String(revision))}`,
      );
      return body;
    },

    async getSiteNginxConfig(siteId) {
      const { body } = await transport.request<SiteNginxConfig>(
        `/sites/${encodeURIComponent(siteId)}/nginx-config`,
      );
      return body;
    },

    async getSiteRevisionNginxConfig(siteId, revision) {
      const { body } = await transport.request<SiteNginxConfig>(
        `/sites/${encodeURIComponent(siteId)}/revisions/${encodeURIComponent(String(revision))}/nginx-config`,
      );
      return body;
    },

    async activateSiteRevision(siteId, revision, etag) {
      const { body, etag: responseEtag } = await transport.request<SiteDetail>(
        `/sites/${encodeURIComponent(siteId)}/revisions/${encodeURIComponent(String(revision))}/activate`,
        { method: 'POST' },
        { etag: requireStrongETag(etag, '回滚站点配置') },
      );
      return { ...body, etag: responseEtag };
    },
  };
}
