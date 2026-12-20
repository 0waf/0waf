import type { ReactNode } from 'react';

/** Shared read-only preview of a generated site Nginx config. */
export function NginxConfigPreview({
  filename,
  sha256,
  content,
  meta,
  ariaLabel,
}: {
  filename: string;
  sha256: string;
  content: string;
  meta?: ReactNode;
  ariaLabel: string;
}) {
  return (
    <div className="stack gap-6">
      <div className="micro muted">
        <code>sites/{filename}</code>
        {meta}
        {' · '}<code>{sha256}</code>
      </div>
      <pre className="revision-document" aria-label={ariaLabel}>
        {content}
      </pre>
    </div>
  );
}
