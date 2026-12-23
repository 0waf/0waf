import { describe, expect, it } from 'vitest';
import { formatDateTime } from './format';

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

describe('formatDateTime', () => {
  it('formats timestamps in the browser local timezone with an offset label', () => {
    const iso = '2026-12-15T10:03:00Z';
    const date = new Date(iso);
    const formatted = formatDateTime(iso);
    expect(formatted).toContain(
      `${date.getFullYear()}/${pad(date.getMonth() + 1)}/${pad(date.getDate())}`,
    );
    expect(formatted).toContain(
      `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`,
    );
    expect(formatted).toMatch(/(?:GMT|UTC)(?:[+-]\d+(?::\d+)?)?$/);
  });

  it('returns invalid values unchanged', () => {
    expect(formatDateTime('not-a-timestamp')).toBe('not-a-timestamp');
  });
});
