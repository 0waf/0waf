import { useEffect, useRef, useState } from 'react';
import {
  browserDownloadUnavailableReason,
  triggerBlobDownload,
} from '../lib/download';
import { resolveExportLimit } from '../lib/listQuery';

export interface ExportDownloadResult {
  content: string;
  contentType: string;
  filename: string;
}

export type BrowserExportFailure =
  | { kind: 'browser'; reason: string }
  | { kind: 'download'; error: unknown };

export type ListExportFailure =
  | BrowserExportFailure
  | { kind: 'problem'; error: unknown };

export interface ListExportResult<F extends string> {
  format: F;
  filename: string;
  bytes: number;
}

export interface UseListExportOptions<F extends string> {
  limitBounds: { min: number; max: number; defaultLimit: number };
  fallbackContentType: (format: F) => string;
  requestExport: (format: F, limit: number) => Promise<ExportDownloadResult>;
  filterKey?: string;
}

export interface ListExportState<F extends string> {
  exportLimit: string;
  updateExportLimit: (value: string) => void;
  exportLimitError: string | null;
  exportBusy: F | null;
  exportFailure: ListExportFailure | null;
  exportResult: ListExportResult<F> | null;
  runExport: (format: F) => Promise<void>;
}

/**
 * Shared list export state: limit validation, single-flight busy guard,
 * browser download capability check, download trigger, result sizing, and
 * failure/result state. Page callbacks supply the applied filter query and
 * page-specific failure messages and MIME fallbacks.
 */
export function useListExport<F extends string>({
  limitBounds,
  fallbackContentType,
  requestExport,
  filterKey,
}: UseListExportOptions<F>): ListExportState<F> {
  const [exportLimit, setExportLimit] = useState(String(limitBounds.defaultLimit));
  const [exportLimitError, setExportLimitError] = useState<string | null>(null);
  const [exportBusy, setExportBusy] = useState<F | null>(null);
  const exportBusyRef = useRef(false);
  const [exportFailure, setExportFailure] = useState<ListExportFailure | null>(null);
  const [exportResult, setExportResult] = useState<ListExportResult<F> | null>(null);
  const syncedFilterKey = useRef(filterKey);

  useEffect(() => {
    if (filterKey === undefined || syncedFilterKey.current === filterKey) return;
    syncedFilterKey.current = filterKey;
    setExportFailure(null);
    setExportResult(null);
    setExportLimitError(null);
  }, [filterKey]);

  const updateExportLimit = (value: string) => {
    setExportLimit(value);
    setExportLimitError(null);
  };

  const runExport = async (format: F) => {
    if (exportBusyRef.current) return;
    const resolution = resolveExportLimit(exportLimit, limitBounds);
    if ('error' in resolution) {
      setExportLimitError(resolution.error);
      setExportFailure(null);
      setExportResult(null);
      return;
    }
    setExportLimitError(null);
    setExportFailure(null);
    setExportResult(null);

    const unsupported = browserDownloadUnavailableReason();
    if (unsupported) {
      setExportFailure({ kind: 'browser', reason: unsupported });
      return;
    }

    exportBusyRef.current = true;
    setExportBusy(format);
    try {
      const result = await requestExport(format, resolution.limit);
      try {
        triggerBlobDownload({
          content: result.content,
          contentType: result.contentType || fallbackContentType(format),
          filename: result.filename,
        });
      } catch (downloadError) {
        setExportFailure({ kind: 'download', error: downloadError });
        return;
      }
      setExportResult({
        format,
        filename: result.filename,
        bytes: new TextEncoder().encode(result.content).length,
      });
    } catch (caught) {
      setExportFailure({ kind: 'problem', error: caught });
    } finally {
      exportBusyRef.current = false;
      setExportBusy(null);
    }
  };

  return {
    exportLimit,
    updateExportLimit,
    exportLimitError,
    exportBusy,
    exportFailure,
    exportResult,
    runExport,
  };
}
