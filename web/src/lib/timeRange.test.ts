import { describe, expect, it } from 'vitest';
import {
  TIME_RANGE_PRESET_OPTIONS,
  fromDateTimeLocalInput,
  inferTimeRangePreset,
  resolveTimeRangeForApply,
  timeRangePresetBounds,
  toDateTimeLocalInput,
} from './timeRange';

describe('compact time range helpers', () => {
  it('computes fixed whole-second UTC bounds for relative presets', () => {
    const now = new Date('2026-12-15T12:34:56.789Z');
    expect(timeRangePresetBounds('15m', now)).toEqual({
      from: '2026-12-15T12:19:56Z',
      to: '2026-12-15T12:34:56Z',
    });
    expect(timeRangePresetBounds('1h', now)).toEqual({
      from: '2026-12-15T11:34:56Z',
      to: '2026-12-15T12:34:56Z',
    });
    expect(timeRangePresetBounds('24h', now)).toEqual({
      from: '2026-12-14T12:34:56Z',
      to: '2026-12-15T12:34:56Z',
    });
    expect(timeRangePresetBounds('7d', now)).toEqual({
      from: '2026-12-08T12:34:56Z',
      to: '2026-12-15T12:34:56Z',
    });
    expect(timeRangePresetBounds('30d', now)).toEqual({
      from: '2026-11-15T12:34:56Z',
      to: '2026-12-15T12:34:56Z',
    });
    expect(timeRangePresetBounds('all', now)).toBeNull();
    expect(timeRangePresetBounds('custom', now)).toBeNull();
  });

  it('infers persisted custom timestamps and resolves apply bounds', () => {
    expect(inferTimeRangePreset('', '')).toBe('all');
    expect(inferTimeRangePreset('2026-12-15T00:00:00Z', '')).toBe('custom');

    const now = new Date('2026-12-15T12:00:00Z');
    expect(
      resolveTimeRangeForApply(
        'all',
        '2026-12-15T00:00:00Z',
        '2026-12-15T01:00:00Z',
        now,
      ),
    ).toEqual({ from: '', to: '' });
    expect(
      resolveTimeRangeForApply('custom', 'from-input', 'to-input', now),
    ).toEqual({ from: 'from-input', to: 'to-input' });
    expect(resolveTimeRangeForApply('1h', '', '', now)).toEqual({
      from: '2026-12-15T11:00:00Z',
      to: '2026-12-15T12:00:00Z',
    });
  });

  it('round-trips datetime-local values to UTC RFC3339 seconds', () => {
    expect(TIME_RANGE_PRESET_OPTIONS.map((option) => option.value)).toEqual([
      'all',
      '15m',
      '1h',
      '24h',
      '7d',
      '30d',
      'custom',
    ]);
    expect(toDateTimeLocalInput('')).toBe('');
    expect(toDateTimeLocalInput('not-a-date')).toBe('');
    expect(fromDateTimeLocalInput('')).toBe('');
    expect(fromDateTimeLocalInput('not-a-date')).toBeNull();

    const local = '2026-12-15T08:09:10';
    const utc = new Date(local).toISOString().replace(/\.\d{3}Z$/, 'Z');
    expect(fromDateTimeLocalInput(local)).toBe(utc);
    expect(toDateTimeLocalInput(utc)).toBe(local);
  });
});
