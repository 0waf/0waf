import type {
  CreateListenerInput,
  Listener,
  ListenerRecord,
  PatchListenerInput,
} from '../types';
import { requireStrongETag, type Transport } from '../transport';

export interface ListenerEndpoints {
  listListeners(): Promise<Listener[]>;
  getListener(id: string): Promise<ListenerRecord>;
  createListener(input: CreateListenerInput): Promise<ListenerRecord>;
  updateListener(id: string, input: PatchListenerInput, etag: string): Promise<ListenerRecord>;
  deleteListener(id: string, etag: string): Promise<void>;
}

export function createListenerEndpoints(transport: Transport): ListenerEndpoints {
  return {
    async listListeners() {
      const { body } = await transport.request<Listener[]>('/listeners');
      return body;
    },

    async getListener(id) {
      const { body, etag } = await transport.request<Listener>(
        `/listeners/${encodeURIComponent(id)}`,
      );
      return { ...body, etag };
    },

    async createListener(input) {
      const { body, etag } = await transport.jsonRequest<Listener>(
        '/listeners',
        'POST',
        input,
      );
      return { ...body, etag };
    },

    async updateListener(id, input, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<Listener>(
        `/listeners/${encodeURIComponent(id)}`,
        'PATCH',
        input,
        { etag: requireStrongETag(etag) },
      );
      return { ...body, etag: responseEtag };
    },

    async deleteListener(id, etag) {
      await transport.request<void>(
        `/listeners/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
        { etag: requireStrongETag(etag), allowEmpty: true },
      );
    },
  };
}
