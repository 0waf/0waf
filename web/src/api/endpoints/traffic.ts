import type { TrafficStats, TrafficStatsQuery } from '../types';
import type { Transport } from '../transport';

export interface TrafficEndpoints {
  getTrafficStats(query?: TrafficStatsQuery): Promise<TrafficStats>;
}

function trafficStatsQueryString(query: TrafficStatsQuery): string {
  const params = new URLSearchParams();
  if (query.from) params.set('from', query.from);
  if (query.to) params.set('to', query.to);
  if (query.bucket) params.set('bucket', query.bucket);
  const encoded = params.toString();
  return encoded ? `?${encoded}` : '';
}

export function createTrafficEndpoints(transport: Transport): TrafficEndpoints {
  return {
    async getTrafficStats(query = {}) {
      const { body } = await transport.request<TrafficStats>(
        `/traffic/stats${trafficStatsQueryString(query)}`,
      );
      return body;
    },
  };
}
