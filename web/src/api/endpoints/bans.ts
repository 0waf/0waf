import type {
  ActiveBanList,
  ActiveBanQuery,
  BanPolicy,
  BanPolicyRecord,
  BanRule,
  BanRuleRecord,
  CreateBanInput,
  EventBanInput,
  PatchBanInput,
  UnbanAutoInput,
  UpdateBanPolicyInput,
} from '../types';
import { requireStrongETag, type Transport } from '../transport';

export interface BanEndpoints {
  listBans(query?: { scope?: string; site_id?: string }): Promise<BanRule[]>;
  getBan(id: string): Promise<BanRuleRecord>;
  createBan(input: CreateBanInput): Promise<BanRuleRecord>;
  updateBan(id: string, input: PatchBanInput, etag: string): Promise<BanRuleRecord>;
  deleteBan(id: string, etag: string): Promise<void>;
  listActiveBans(query?: ActiveBanQuery): Promise<ActiveBanList>;
  unbanAuto(input: UnbanAutoInput): Promise<void>;
  getBanPolicy(): Promise<BanPolicyRecord>;
  updateBanPolicy(input: UpdateBanPolicyInput, etag: string): Promise<BanPolicyRecord>;
  createEventBan(eventId: string, input: EventBanInput): Promise<BanRuleRecord>;
}

function banQueryString(query: ActiveBanQuery = {}): string {
  const params = new URLSearchParams();
  const entries: Array<[string, string | number | undefined]> = [
    ['scope', query.scope],
    ['site_id', query.site_id],
    ['kind', query.kind],
    ['status', query.status],
    ['cursor', query.cursor],
    ['limit', query.limit],
  ];
  for (const [key, value] of entries) {
    if (value !== undefined && value !== '') {
      params.set(key, String(value));
    }
  }
  const encoded = params.toString();
  return encoded ? `?${encoded}` : '';
}

export function createBanEndpoints(transport: Transport): BanEndpoints {
  return {
    async listBans(query = {}) {
      const params = new URLSearchParams();
      if (query.scope) params.set('scope', query.scope);
      if (query.site_id) params.set('site_id', query.site_id);
      const encoded = params.toString();
      const { body } = await transport.request<BanRule[]>(
        `/bans${encoded ? `?${encoded}` : ''}`,
      );
      return body;
    },

    async getBan(id) {
      const { body, etag } = await transport.request<BanRule>(
        `/bans/${encodeURIComponent(id)}`,
      );
      return { ...body, etag };
    },

    async createBan(input) {
      const { body, etag } = await transport.jsonRequest<BanRule>(
        '/bans',
        'POST',
        input,
      );
      return { ...body, etag };
    },

    async updateBan(id, input, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<BanRule>(
        `/bans/${encodeURIComponent(id)}`,
        'PATCH',
        input,
        { etag: requireStrongETag(etag) },
      );
      return { ...body, etag: responseEtag };
    },

    async deleteBan(id, etag) {
      await transport.request<void>(
        `/bans/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
        { etag: requireStrongETag(etag), allowEmpty: true },
      );
    },

    async listActiveBans(query = {}) {
      const { body } = await transport.request<ActiveBanList>(
        `/bans/active${banQueryString(query)}`,
      );
      return body;
    },

    async unbanAuto(input) {
      await transport.jsonRequest<void>(
        '/bans/active/unban',
        'POST',
        input,
        { allowEmpty: true },
      );
    },

    async getBanPolicy() {
      const { body, etag } = await transport.request<BanPolicy>('/ban-policy');
      return { ...body, etag };
    },

    async updateBanPolicy(input, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<BanPolicy>(
        '/ban-policy',
        'PUT',
        input,
        { etag: requireStrongETag(etag) },
      );
      return { ...body, etag: responseEtag };
    },

    async createEventBan(eventId, input) {
      const { body, etag } = await transport.jsonRequest<BanRule>(
        `/events/${encodeURIComponent(eventId)}/ban`,
        'POST',
        input,
      );
      return { ...body, etag };
    },
  };
}
