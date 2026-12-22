export const EVENT_RETENTION_MIN_DAYS = 0;
export const EVENT_RETENTION_MAX_DAYS = 3650;

export interface EventRetentionFormValues {
  retentionDays: string;
  archiveRetentionDays: string;
}

export interface EventRetentionFieldErrors {
  retentionDays?: string;
  archiveRetentionDays?: string;
}

function parseRetentionDays(value: string): number | null {
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (
    !Number.isSafeInteger(parsed)
    || parsed < EVENT_RETENTION_MIN_DAYS
    || parsed > EVENT_RETENTION_MAX_DAYS
  ) {
    return null;
  }
  return parsed;
}

export function validateEventRetentionForm(
  form: EventRetentionFormValues,
): {
  values?: { retention_days: number; archive_retention_days: number };
  errors: EventRetentionFieldErrors;
} {
  const errors: EventRetentionFieldErrors = {};
  const retentionDays = parseRetentionDays(form.retentionDays);
  if (retentionDays === null) {
    errors.retentionDays = `必须为 ${EVENT_RETENTION_MIN_DAYS}-${EVENT_RETENTION_MAX_DAYS} 之间的整数（0 表示不按时间清理）。`;
  }
  const archiveRetentionDays = parseRetentionDays(form.archiveRetentionDays);
  if (archiveRetentionDays === null) {
    errors.archiveRetentionDays = `必须为 ${EVENT_RETENTION_MIN_DAYS}-${EVENT_RETENTION_MAX_DAYS} 之间的整数（0 表示不按时间清理）。`;
  }
  if (retentionDays === null || archiveRetentionDays === null) {
    return { errors };
  }
  return {
    values: {
      retention_days: retentionDays,
      archive_retention_days: archiveRetentionDays,
    },
    errors,
  };
}

export function formatEventRetentionDays(value: number): string {
  return value === 0 ? '不按时间清理' : `${value} 天`;
}

export function eventRetentionSourceLabel(source: string): string {
  if (source === 'override') return '控制台覆盖';
  if (source === 'override_invalid') return '覆盖配置无效';
  return '配置文件默认';
}
