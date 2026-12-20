export type TimeRangePreset =
  | 'all'
  | '15m'
  | '1h'
  | '24h'
  | '7d'
  | '30d'
  | 'custom';

export interface TimeRangeOption {
  value: TimeRangePreset;
  label: string;
}

export interface TimeRangeBounds {
  from: string;
  to: string;
}

export const TIME_RANGE_PRESET_OPTIONS: TimeRangeOption[] = [
  { value: 'all', label: '全部时间' },
  { value: '15m', label: '最近 15 分钟' },
  { value: '1h', label: '最近 1 小时' },
  { value: '24h', label: '最近 24 小时' },
  { value: '7d', label: '最近 7 天' },
  { value: '30d', label: '最近 30 天' },
  { value: 'custom', label: '自定义时间' },
];

const PRESET_DURATION_MS: Record<
  Exclude<TimeRangePreset, 'all' | 'custom'>,
  number
> = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

function formatUtcSeconds(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Compute fixed UTC bounds for a relative time preset at the supplied instant. */
export function timeRangePresetBounds(
  preset: TimeRangePreset,
  now: Date = new Date(),
): TimeRangeBounds | null {
  if (preset === 'all' || preset === 'custom') return null;
  const endMs = Math.floor(now.getTime() / 1000) * 1000;
  const end = new Date(endMs);
  const start = new Date(endMs - PRESET_DURATION_MS[preset]);
  return { from: formatUtcSeconds(start), to: formatUtcSeconds(end) };
}

/** Infer the control preset from persisted absolute from/to URL values. */
export function inferTimeRangePreset(from: string, to: string): TimeRangePreset {
  return from.trim() || to.trim() ? 'custom' : 'all';
}

/** Resolve the values to send when applying the current filter form. */
export function resolveTimeRangeForApply(
  preset: TimeRangePreset,
  from: string,
  to: string,
  now: Date = new Date(),
): TimeRangeBounds {
  if (preset === 'all') return { from: '', to: '' };
  if (preset === 'custom') return { from, to };
  return timeRangePresetBounds(preset, now) ?? { from, to };
}

/** Convert an RFC3339 timestamp to the local value consumed by datetime-local. */
export function toDateTimeLocalInput(iso: string): string {
  if (!iso.trim()) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`
    + `T${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
}

/** Convert a datetime-local value to a whole-second RFC3339 UTC timestamp. */
export function fromDateTimeLocalInput(value: string): string | null {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return formatUtcSeconds(date);
}
