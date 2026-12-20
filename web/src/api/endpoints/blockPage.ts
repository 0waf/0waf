import type {
  BlockPageDocument,
  BlockPageRecord,
} from '../types';
import { requireStrongETag, type Transport } from '../transport';

export interface BlockPageEndpoints {
  getBlockPage(): Promise<BlockPageRecord>;
  updateBlockPage(
    document: BlockPageDocument,
    etag: string,
  ): Promise<BlockPageRecord>;
}

export function createBlockPageEndpoints(transport: Transport): BlockPageEndpoints {
  return {
    async getBlockPage() {
      const { body, etag } = await transport.request<BlockPageDocument>('/block-page');
      return { document: body, etag };
    },

    async updateBlockPage(document, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<BlockPageDocument>(
        '/block-page',
        'PUT',
        document,
        { etag: requireStrongETag(etag, '保存拦截页面') },
      );
      return { document: body, etag: responseEtag };
    },
  };
}
