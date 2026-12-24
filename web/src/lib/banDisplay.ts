import type { ActiveBanEntry } from '../api/types';

export function remainingBanSeconds(
  entry: ActiveBanEntry,
  elapsedSeconds = 0,
): number {
  return Math.max(0, entry.remaining_seconds - Math.max(0, elapsedSeconds));
}

export function visibleActiveAutoBans(
  entries: ActiveBanEntry[],
  elapsedSeconds = 0,
): ActiveBanEntry[] {
  return entries.filter((entry) => (
    entry.active
    && entry.ban_until !== null
    && remainingBanSeconds(entry, elapsedSeconds) > 0
  ));
}
