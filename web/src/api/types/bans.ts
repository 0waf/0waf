export type BanScope = 'global' | 'site';

export interface BanRule {
  id: string;
  scope: BanScope;
  site_id?: string;
  cidr: string;
  note: string;
  enabled: boolean;
  expires_at: string | null;
  created_at: string;
  updated_at: string;
  expired?: boolean;
}

export interface BanRuleRecord extends BanRule {
  etag: string | null;
}

export interface BanPolicy {
  enabled: boolean;
  threshold: number;
  window_seconds: number;
  tiers_seconds: number[];
  ban_scope: BanScope;
  updated_at?: string;
}

export interface BanPolicyRecord extends BanPolicy {
  etag: string | null;
}

export interface CreateBanInput {
  scope: BanScope;
  site_id?: string;
  cidr: string;
  note?: string;
  enabled?: boolean;
  expires_at?: string | null;
}

export interface PatchBanInput {
  scope?: BanScope;
  site_id?: string;
  cidr?: string;
  note?: string;
  enabled?: boolean;
  expires_at?: string | null;
}

export interface UpdateBanPolicyInput {
  enabled?: boolean;
  threshold?: number;
  window_seconds?: number;
  tiers_seconds?: number[];
  ban_scope?: BanScope;
}

export interface ActiveBanEntry {
  scope: BanScope;
  site_id?: string;
  ip: string;
  family: number;
  daily_ban_count: number;
  tier_index: number;
  ban_started_at: string | null;
  ban_started_unix: number;
  ban_until: string | null;
  ban_until_unix: number;
  remaining_seconds: number;
  active: boolean;
}

export interface ActiveBanList {
  manual: BanRule[];
  auto: ActiveBanEntry[];
  next_cursor: number;
  auto_total: number;
}

export interface ActiveBanQuery {
  scope?: BanScope | '';
  site_id?: string;
  kind?: 'manual' | 'auto' | '';
  status?: 'active' | 'all';
  cursor?: number;
  limit?: number;
}

export interface UnbanAutoInput {
  scope: BanScope;
  site_id?: string;
  ip: string;
}

export interface EventBanInput {
  scope?: BanScope;
  site_id?: string;
  note?: string;
  expires_at?: string | null;
}
