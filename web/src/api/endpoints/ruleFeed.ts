import type {
  RuleCatalogSnapshot,
  RuleFeedCheckResult,
  RuleFeedRollbackInput,
  RuleFeedRollbackResult,
  RuleFeedStatus,
  RuleFeedUpdateInput,
} from '../types';
import type { Transport } from '../transport';

export interface RuleFeedEndpoints {
  getRuleFeed(): Promise<RuleFeedStatus>;
  updateRuleFeed(input: RuleFeedUpdateInput): Promise<RuleFeedStatus>;
  clearRuleFeedToken(): Promise<RuleFeedStatus>;
  checkRuleFeed(): Promise<RuleFeedCheckResult>;
  rollbackRuleFeed(input: RuleFeedRollbackInput): Promise<RuleFeedRollbackResult>;
  getRuleCatalogSnapshot(): Promise<RuleCatalogSnapshot>;
  importRuleCatalog(packageJson: string): Promise<RuleCatalogSnapshot>;
}

export function createRuleFeedEndpoints(transport: Transport): RuleFeedEndpoints {
  return {
    async getRuleFeed() {
      const { body } = await transport.request<RuleFeedStatus>('/rule-feed');
      return body;
    },

    async updateRuleFeed(input) {
      const { body } = await transport.jsonRequest<RuleFeedStatus>(
        '/rule-feed',
        'PUT',
        input,
      );
      return body;
    },

    async clearRuleFeedToken() {
      const { body } = await transport.request<RuleFeedStatus>(
        '/rule-feed/token',
        { method: 'DELETE' },
      );
      return body;
    },

    async checkRuleFeed() {
      const { body } = await transport.request<RuleFeedCheckResult>(
        '/rule-feed/check',
        { method: 'POST' },
      );
      return body;
    },

    async rollbackRuleFeed(input) {
      const { body } = await transport.jsonRequest<RuleFeedRollbackResult>(
        '/rule-feed/rollback',
        'POST',
        input,
      );
      return body;
    },

    async getRuleCatalogSnapshot() {
      const { body } = await transport.request<RuleCatalogSnapshot>('/rule-catalog');
      return body;
    },

    async importRuleCatalog(packageJson) {
      // Send the uploaded JSON document verbatim; do not parse/re-stringify it
      // and never log or echo its contents.
      const { body } = await transport.request<RuleCatalogSnapshot>(
        '/rule-catalog',
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: packageJson,
        },
      );
      return body;
    },
  };
}
