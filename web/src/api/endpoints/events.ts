import type {
  EventArchiveDownload,
  EventArchivePage,
  EventArchiveQuery,
  EventExportFormat,
  EventExportResult,
  EventFeedbackPreview,
  EventFeedbackResult,
  EventPage,
  EventQuery,
  EventRetentionConfig,
  EventRetentionResponse,
  EventStats,
  EventStatsQuery,
  SiteDetail,
  SiteEventQuery,
  SiteRecord,
  WafEvent,
} from '../types';
import {
  EVENT_EXPORT_DEFAULT_LIMIT,
  EVENT_EXPORT_LIMIT_MAX,
  EVENT_EXPORT_LIMIT_MIN,
  EVENT_EXPORT_QUERY_FIELDS,
  EVENT_LIST_QUERY_FIELDS,
  EVENT_SITE_EXPORT_QUERY_FIELDS,
  EVENT_SITE_LIST_QUERY_FIELDS,
  EVENT_STATS_QUERY_FIELDS,
  eventQueryEntries,
} from '../../lib/eventQuery';
import { parseContentDispositionFilename } from '../exportResponse';
import { ApiError, optionalStrongETag, type Transport } from '../transport';
import {
  resolveExportFormat,
  resolveExportLimit,
  sendExportRequest,
} from '../exportResponse';

export interface EventEndpoints {
  listEvents(query?: EventQuery): Promise<EventPage>;
  listSiteEvents(siteId: string, query?: SiteEventQuery): Promise<EventPage>;
  exportEvents(
    format: EventExportFormat,
    query?: EventQuery,
  ): Promise<EventExportResult>;
  exportSiteEvents(
    siteId: string,
    format: EventExportFormat,
    query?: SiteEventQuery,
  ): Promise<EventExportResult>;
  getEventStats(query?: EventStatsQuery): Promise<EventStats>;
  getSiteEventStats(siteId: string, query?: EventStatsQuery): Promise<EventStats>;
  getEvent(id: string): Promise<WafEvent>;
  createEventException(
    siteId: string,
    eventId: string,
    expiresAt?: string,
    etag?: string | null,
  ): Promise<SiteRecord>;
  createEventAllowlist(
    siteId: string,
    eventId: string,
    expiresAt?: string,
    etag?: string | null,
  ): Promise<SiteRecord>;
  previewEventFeedback(
    siteId: string,
    eventId: string,
    email?: string,
  ): Promise<EventFeedbackPreview>;
  submitEventFeedback(
    siteId: string,
    eventId: string,
    input: {
      email?: string;
      previewDigest: string;
      idempotencyKey: string;
      confirmed: boolean;
    },
  ): Promise<EventFeedbackResult>;
  listEventArchives(query?: EventArchiveQuery): Promise<EventArchivePage>;
  downloadEventArchive(siteId: string, filename: string): Promise<EventArchiveDownload>;
  getEventRetention(): Promise<EventRetentionResponse>;
  updateEventRetention(config: EventRetentionConfig): Promise<EventRetentionResponse>;
  resetEventRetention(): Promise<EventRetentionResponse>;
}

function eventQueryString(
  query: EventQuery | SiteEventQuery,
  options: { omitSite?: boolean } = {},
): string {
  const fields = options.omitSite
    ? EVENT_SITE_LIST_QUERY_FIELDS
    : EVENT_LIST_QUERY_FIELDS;
  const encoded = new URLSearchParams(eventQueryEntries(query, fields)).toString();
  return encoded ? `?${encoded}` : '';
}

function eventExportPath(
  format: EventExportFormat,
  query: EventQuery | SiteEventQuery,
  limit: number,
  siteId?: string,
): string {
  const fields = siteId
    ? EVENT_SITE_EXPORT_QUERY_FIELDS
    : EVENT_EXPORT_QUERY_FIELDS;
  const params = new URLSearchParams(
    eventQueryEntries(
      { ...query, format, limit },
      fields,
    ),
  );
  const path = siteId
    ? `/sites/${encodeURIComponent(siteId)}/events/export`
    : '/events/export';
  const encoded = params.toString();
  return encoded ? `${path}?${encoded}` : path;
}

function eventStatsQueryString(query: EventStatsQuery): string {
  const encoded = new URLSearchParams(
    eventQueryEntries(query, EVENT_STATS_QUERY_FIELDS),
  ).toString();
  return encoded ? `?${encoded}` : '';
}

function eventArchiveQueryString(query: EventArchiveQuery): string {
  const params = new URLSearchParams();
  if (query.site_id) params.set('site_id', query.site_id);
  if (query.page !== undefined) params.set('page', String(query.page));
  if (query.limit !== undefined) params.set('limit', String(query.limit));
  const encoded = params.toString();
  return encoded ? `?${encoded}` : '';
}

export function createEventEndpoints(transport: Transport): EventEndpoints {
  return {
    async listEvents(query = {}) {
      const { body } = await transport.request<EventPage>(`/events${eventQueryString(query)}`);
      return body;
    },

    async listSiteEvents(siteId, query = {}) {
      const { body } = await transport.request<EventPage>(
        `/sites/${encodeURIComponent(siteId)}/events${eventQueryString(query, { omitSite: true })}`,
      );
      return body;
    },

    async exportEvents(format, query = {}) {
      const exportFormat = resolveExportFormat(format, {
        title: '事件导出格式无效',
        detail: '事件导出格式只支持 csv 或 jsonl。',
      });
      const limit = resolveExportLimit(query.limit, {
        min: EVENT_EXPORT_LIMIT_MIN,
        max: EVENT_EXPORT_LIMIT_MAX,
        defaultLimit: EVENT_EXPORT_DEFAULT_LIMIT,
      }, '事件');
      return sendExportRequest(transport, {
        path: eventExportPath(exportFormat, query, limit),
        format: exportFormat,
        fallbackFilename: `waf-events.${exportFormat}`,
        readErrorTitle: '读取事件导出响应失败',
      });
    },

    async exportSiteEvents(siteId, format, query = {}) {
      const exportFormat = resolveExportFormat(format, {
        title: '事件导出格式无效',
        detail: '事件导出格式只支持 csv 或 jsonl。',
      });
      const limit = resolveExportLimit(query.limit, {
        min: EVENT_EXPORT_LIMIT_MIN,
        max: EVENT_EXPORT_LIMIT_MAX,
        defaultLimit: EVENT_EXPORT_DEFAULT_LIMIT,
      }, '事件');
      return sendExportRequest(transport, {
        path: eventExportPath(exportFormat, query, limit, siteId),
        format: exportFormat,
        fallbackFilename: `waf-events.${exportFormat}`,
        readErrorTitle: '读取事件导出响应失败',
      });
    },

    async getEventStats(query = {}) {
      const { body } = await transport.request<EventStats>(
        `/events/stats${eventStatsQueryString(query)}`,
      );
      return body;
    },

    async getSiteEventStats(siteId, query = {}) {
      const { body } = await transport.request<EventStats>(
        `/sites/${encodeURIComponent(siteId)}/events/stats${eventStatsQueryString(query)}`,
      );
      return body;
    },

    async getEvent(id) {
      const { body } = await transport.request<WafEvent>(
        `/events/${encodeURIComponent(id)}`,
      );
      return body;
    },

    async createEventException(siteId, eventId, expiresAt, etag) {
      const expiry = expiresAt?.trim();
      const { body, etag: responseEtag } = await transport.jsonRequest<SiteDetail>(
        `/sites/${encodeURIComponent(siteId)}/events/${encodeURIComponent(eventId)}/exception`,
        'POST',
        expiry ? { expires_at: expiry } : {},
        { etag: optionalStrongETag(etag, '添加例外') },
      );
      return { ...body, etag: responseEtag };
    },

    async createEventAllowlist(siteId, eventId, expiresAt, etag) {
      const expiry = expiresAt?.trim();
      const { body, etag: responseEtag } = await transport.jsonRequest<SiteDetail>(
        `/sites/${encodeURIComponent(siteId)}/events/${encodeURIComponent(eventId)}/allowlist`,
        'POST',
        expiry ? { expires_at: expiry } : {},
        { etag: optionalStrongETag(etag, '添加白名单') },
      );
      return { ...body, etag: responseEtag };
    },

    async previewEventFeedback(siteId, eventId, email) {
      const { body } = await transport.jsonRequest<EventFeedbackPreview>(
        `/sites/${encodeURIComponent(siteId)}/events/${encodeURIComponent(eventId)}/feedback/preview`,
        'POST',
        email?.trim() ? { email: email.trim() } : {},
      );
      return body;
    },

    async submitEventFeedback(siteId, eventId, input) {
      const { body } = await transport.jsonRequest<EventFeedbackResult>(
        `/sites/${encodeURIComponent(siteId)}/events/${encodeURIComponent(eventId)}/feedback`,
        'POST',
        {
          email: input.email?.trim() || undefined,
          preview_digest: input.previewDigest,
          idempotency_key: input.idempotencyKey,
          confirmed: input.confirmed,
        },
      );
      return body;
    },

    async listEventArchives(query = {}) {
      const { body } = await transport.request<EventArchivePage>(
        `/events/archives${eventArchiveQueryString(query)}`,
      );
      return body;
    },

    async downloadEventArchive(siteId, filename) {
      const response = await transport.sendRequest(
        `/events/archives/${encodeURIComponent(siteId)}/${encodeURIComponent(filename)}`,
        {},
        { accept: 'application/zstd, application/octet-stream' },
      );
      let content: Blob;
      try {
        content = await response.blob();
      } catch (error) {
        throw new ApiError({
          type: 'about:blank',
          title: '读取归档文件失败',
          status: 0,
          detail: error instanceof Error ? error.message : '无法读取归档下载内容。',
        });
      }
      return {
        filename: parseContentDispositionFilename(
          response.headers.get('content-disposition'),
          `${siteId}-${filename}`,
        ),
        contentType: response.headers.get('content-type') || 'application/zstd',
        content,
      };
    },

    async getEventRetention() {
      const { body } = await transport.request<EventRetentionResponse>(
        '/events/retention',
      );
      return body;
    },

    async updateEventRetention(config) {
      const { body } = await transport.jsonRequest<EventRetentionResponse>(
        '/events/retention',
        'PUT',
        config,
      );
      return body;
    },

    async resetEventRetention() {
      const { body } = await transport.request<EventRetentionResponse>(
        '/events/retention',
        { method: 'DELETE' },
      );
      return body;
    },
  };
}
