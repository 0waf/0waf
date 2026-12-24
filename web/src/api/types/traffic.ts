export type TrafficStatsBucketSize = 'hour' | 'day';

/** Query parameters accepted by `GET /api/v1/traffic/stats`. */
export interface TrafficStatsQuery {
  /** RFC3339 lower bound; defaults to to-24h. */
  from?: string;
  /** RFC3339 exclusive upper bound; defaults to server now. */
  to?: string;
  /** UTC bucket size; defaults to hour. */
  bucket?: TrafficStatsBucketSize;
}

export interface TrafficStatsPrevious {
  from: string;
  to: string;
  total_requests: number;
  blocked: number;
  observed: number;
  allowed: number;
  /** Number of successful sampled deltas in the previous window. */
  samples: number;
}

export interface TrafficSamplerStatus {
  /** `ok`, `degraded`, `starting`, or a future server status. */
  status: string;
  interval_seconds: number;
  retention_seconds: number;
  first_success_at: string;
  last_sample_at: string;
  last_success_at: string;
  last_error: string;
  consecutive_failures: number;
}

export interface TrafficStatsBucket {
  /** UTC-aligned bucket start (RFC3339). */
  start: string;
  requests: number;
  blocked: number;
  observed: number;
  allowed: number;
  /** Successful sampled deltas contributing to this bucket; 0 means no coverage. */
  samples: number;
}

/**
 * Sampled data-plane request statistics from loopback `/__waf/metrics`.
 * Counts are final request decisions, unlike stored attack events.
 */
export interface TrafficStats {
  from: string;
  to: string;
  bucket: TrafficStatsBucketSize | string;
  metric_source: string;
  notice: string;
  total_requests: number;
  blocked: number;
  observed: number;
  allowed: number;
  samples: number;
  previous: TrafficStatsPrevious;
  sampler: TrafficSamplerStatus;
  buckets: TrafficStatsBucket[];
}
