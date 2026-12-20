import { Download } from 'lucide-react';
import type {
  ListExportFailure,
  ListExportResult,
} from '../hooks/useListExport';
import { formatBytes } from '../lib/format';
import {
  ExportFailureNote,
  type ExportFailureNoteCopy,
} from './ExportFailureNote';
import { Field, fieldClass, InlineNote, Panel } from './ui';

export interface ExportFormatOption<F extends string> {
  value: F;
  label: string;
}

export interface ListExportPanelProps<F extends string> {
  title: string;
  subtitle?: string;
  inputId: string;
  limitHint: string;
  monoInput?: boolean;
  note: string;
  formats: readonly ExportFormatOption<F>[];
  exportLimit: string;
  onLimitChange: (value: string) => void;
  exportLimitError: string | null;
  exportBusy: F | null;
  onExport: (format: F) => void;
  exportResult: ListExportResult<F> | null;
  resultSuffix?: string;
  codeFilename?: boolean;
  exportFailure: ListExportFailure | null;
  failureCopy: ExportFailureNoteCopy;
}

/** Shared export limit field, format buttons, result note, and failure copy. */
export function ListExportPanel<F extends string>({
  title,
  subtitle,
  inputId,
  limitHint,
  monoInput = false,
  note,
  formats,
  exportLimit,
  onLimitChange,
  exportLimitError,
  exportBusy,
  onExport,
  exportResult,
  resultSuffix = '',
  codeFilename = false,
  exportFailure,
  failureCopy,
}: ListExportPanelProps<F>) {
  return (
    <Panel title={title} subtitle={subtitle}>
      <div className="panel-body stack gap-14">
        <div className="form-grid">
          <Field
            label="导出条数"
            htmlFor={inputId}
            hint={limitHint}
            error={exportLimitError ?? undefined}
          >
            <input
              id={inputId}
              className={fieldClass(`input ${monoInput ? 'mono' : ''}`, exportLimitError)}
              inputMode="numeric"
              value={exportLimit}
              autoComplete="off"
              placeholder="1000"
              onChange={(event) => onLimitChange(event.target.value)}
            />
          </Field>
        </div>

        <div className="form-actions">
          {formats.map((format) => (
            <button
              key={format.value}
              type="button"
              className="button"
              onClick={() => onExport(format.value)}
              disabled={exportBusy !== null}
            >
              <Download size={15} />
              {' '}
              {exportBusy === format.value
                ? `正在导出 ${format.label}…`
                : `导出 ${format.label}`}
            </button>
          ))}
          <span className="toolbar-meta">{note}</span>
        </div>

        {exportResult && (
          <InlineNote tone="ok">
            <span role="status">
              已导出 {exportResult.format.toUpperCase()}：
              {codeFilename
                ? <code>{exportResult.filename}</code>
                : exportResult.filename}
              （{formatBytes(exportResult.bytes)}）{resultSuffix}
            </span>
          </InlineNote>
        )}

        {exportFailure && (
          <ExportFailureNote failure={exportFailure} copy={failureCopy} />
        )}
      </div>
    </Panel>
  );
}
