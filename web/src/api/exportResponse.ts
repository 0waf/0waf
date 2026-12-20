import { ApiError, type Transport } from './transport';

function sanitizeDownloadFilename(value: string): string {
  const base = value.split(/[\\/]/).pop() ?? '';
  return base.replace(/[\u0000-\u001F\u007F]/g, '').trim();
}

export function parseContentDispositionFilename(
  header: string | null,
  fallback: string,
): string {
  if (!header) return fallback;

  // RFC 6266 filename* takes precedence over filename when both are present.
  const extended = /(?:^|;)\s*filename\*\s*=\s*("[^"]*"|[^;]*)/i.exec(header);
  if (extended) {
    const raw = extended[1].trim().replace(/^"|"$/g, '');
    const encoded = /^[^']*'[^']*'(.*)$/.exec(raw)?.[1] ?? raw;
    let decoded = encoded;
    try {
      decoded = decodeURIComponent(encoded);
    } catch {
      // Keep the raw header value when percent-encoding is malformed.
    }
    const cleaned = sanitizeDownloadFilename(decoded);
    if (cleaned) return cleaned;
  }

  const plain = /(?:^|;)\s*filename\s*=\s*(?:"((?:\\.|[^"])*)"|([^;]*))/i.exec(header);
  if (plain) {
    const raw = plain[1] !== undefined
      ? plain[1].replace(/\\(.)/g, '$1')
      : plain[2];
    const cleaned = sanitizeDownloadFilename(raw.trim());
    if (cleaned) return cleaned;
  }
  return fallback;
}

export type ExportFormat = 'csv' | 'jsonl';

export function exportAcceptHeader(format: ExportFormat): string {
  return format === 'csv' ? 'text/csv' : 'application/x-ndjson';
}

export function resolveExportFormat(
  format: string,
  messages: { title: string; detail: string },
): ExportFormat {
  if (format === 'csv' || format === 'jsonl') return format;
  throw new ApiError({
    type: 'about:blank',
    title: messages.title,
    status: 0,
    detail: messages.detail,
  });
}

export function resolveExportLimit(
  limit: number | undefined,
  bounds: { min: number; max: number; defaultLimit: number },
  subject: string,
): number {
  if (limit === undefined) return bounds.defaultLimit;
  if (
    !Number.isInteger(limit)
    || limit < bounds.min
    || limit > bounds.max
  ) {
    throw new ApiError({
      type: 'about:blank',
      title: '导出条数无效',
      status: 0,
      detail: `${subject}导出 limit 必须是 ${bounds.min}–${bounds.max} 之间的整数。`,
    });
  }
  return limit;
}

export interface ExportResponseOptions<TFormat extends string> {
  format: TFormat;
  fallbackFilename: string;
  readErrorTitle: string;
}

export interface ExportResponseResult<TFormat extends string> {
  format: TFormat;
  content: string;
  contentType: string;
  filename: string;
}

/** Reads a bounded text export response shared by event and audit exports. */
export async function readExportResponse<TFormat extends string>(
  response: Response,
  options: ExportResponseOptions<TFormat>,
): Promise<ExportResponseResult<TFormat>> {
  let content: string;
  try {
    content = await response.text();
  } catch (error) {
    throw new ApiError({
      type: 'about:blank',
      title: options.readErrorTitle,
      status: 0,
      detail: error instanceof Error ? error.message : '无法读取导出响应内容。',
    });
  }
  const contentType = response.headers.get('content-type') ?? '';
  const filename = parseContentDispositionFilename(
    response.headers.get('content-disposition'),
    options.fallbackFilename,
  );
  return {
    format: options.format,
    content,
    contentType,
    filename,
  };
}

export async function sendExportRequest<TFormat extends ExportFormat>(
  transport: Transport,
  options: ExportResponseOptions<TFormat> & { path: string },
): Promise<ExportResponseResult<TFormat>> {
  const response = await transport.sendRequest(options.path, {
    headers: { Accept: exportAcceptHeader(options.format) },
  });
  return readExportResponse(response, {
    format: options.format,
    fallbackFilename: options.fallbackFilename,
    readErrorTitle: options.readErrorTitle,
  });
}
