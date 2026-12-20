import type {
  AuditExportFormat,
  AuditExportResult,
  AuditLogPage,
  AuditQuery,
} from '../types';
import {
  AUDIT_EXPORT_DEFAULT_LIMIT,
  AUDIT_EXPORT_LIMIT_MAX,
  AUDIT_EXPORT_LIMIT_MIN,
  AUDIT_EXPORT_QUERY_FIELDS,
  AUDIT_LIST_QUERY_FIELDS,
  auditQueryEntries,
} from '../../lib/auditQuery';
import type { Transport } from '../transport';
import {
  resolveExportFormat,
  resolveExportLimit,
  sendExportRequest,
} from '../exportResponse';

export interface AuditEndpoints {
  listAuditLogs(query?: AuditQuery): Promise<AuditLogPage>;
  exportAuditLogs(
    format: AuditExportFormat,
    query?: AuditQuery,
  ): Promise<AuditExportResult>;
}

function auditQueryString(query: AuditQuery): string {
  const encoded = new URLSearchParams(
    auditQueryEntries(query, AUDIT_LIST_QUERY_FIELDS),
  ).toString();
  return encoded ? `?${encoded}` : '';
}

function auditExportPath(
  format: AuditExportFormat,
  query: AuditQuery,
  limit: number,
): string {
  const params = new URLSearchParams(
    auditQueryEntries(
      { ...query, format, limit },
      AUDIT_EXPORT_QUERY_FIELDS,
    ),
  );
  return `/audit-logs/export?${params.toString()}`;
}

export function createAuditEndpoints(transport: Transport): AuditEndpoints {
  return {
    async listAuditLogs(query = {}) {
      const { body } = await transport.request<AuditLogPage>(
        `/audit-logs${auditQueryString(query)}`,
      );
      return body;
    },

    async exportAuditLogs(format, query = {}) {
      const exportFormat = resolveExportFormat(format, {
        title: '导出格式无效',
        detail: '审计导出格式只支持 csv 或 jsonl。',
      });
      const limit = resolveExportLimit(query.limit, {
        min: AUDIT_EXPORT_LIMIT_MIN,
        max: AUDIT_EXPORT_LIMIT_MAX,
        defaultLimit: AUDIT_EXPORT_DEFAULT_LIMIT,
      }, '审计');
      return sendExportRequest(transport, {
        path: auditExportPath(exportFormat, query, limit),
        format: exportFormat,
        fallbackFilename: `audit-logs.${exportFormat}`,
        readErrorTitle: '读取审计导出响应失败',
      });
    },
  };
}
