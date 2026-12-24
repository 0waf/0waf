import { describe, expect, it } from 'vitest';
import type { ActiveBanEntry } from '../api/types';
import { remainingBanSeconds, visibleActiveAutoBans } from './banDisplay';

function entry(overrides: Partial<ActiveBanEntry>): ActiveBanEntry {
  return {
    scope: 'site',
    site_id: 'site_1',
    ip: '198.51.100.5',
    family: 4,
    daily_ban_count: 1,
    tier_index: 0,
    ban_started_at: '2026-12-19T03:30:00Z',
    ban_started_unix: 1797651000,
    ban_until: '2026-12-19T04:15:00Z',
    ban_until_unix: 1797653700,
    remaining_seconds: 900,
    active: true,
    ...overrides,
  };
}

describe('automatic ban display helpers', () => {
  it('keeps only active bans with a valid expiry and positive remaining time', () => {
    const visible = visibleActiveAutoBans([
      entry({ ip: '198.51.100.5' }),
      entry({ ip: '198.51.100.6', active: false, remaining_seconds: 0 }),
      entry({ ip: '198.51.100.7', ban_until: null, ban_until_unix: 0, remaining_seconds: 0 }),
    ]);
    expect(visible.map((item) => item.ip)).toEqual(['198.51.100.5']);
  });

  it('hides bans whose countdown elapsed while the page stayed open', () => {
    const active = entry({ remaining_seconds: 5 });
    expect(remainingBanSeconds(active, 3)).toBe(2);
    expect(visibleActiveAutoBans([active], 3)).toHaveLength(1);
    expect(remainingBanSeconds(active, 5)).toBe(0);
    expect(visibleActiveAutoBans([active], 5)).toHaveLength(0);
  });
});
