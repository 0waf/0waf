import type { ReactNode } from 'react';

/** Shared top row for page-level context, tabs, and right-aligned actions. */
export function PageToolbar({
  leading,
  actions,
  actionsLabel,
  className = '',
}: {
  leading?: ReactNode;
  actions?: ReactNode;
  actionsLabel?: string;
  className?: string;
}) {
  if (!leading && !actions) return null;
  return (
    <div className={`page-toolbar${className ? ` ${className}` : ''}`}>
      {leading && <div className="page-toolbar-leading">{leading}</div>}
      {actions && (
        <div
          className="page-toolbar-actions"
          role={actionsLabel ? 'group' : undefined}
          aria-label={actionsLabel}
        >
          {actions}
        </div>
      )}
    </div>
  );
}

/** Standard placement for page-level inline notes below the toolbar. */
export function PageNotices({ children }: { children: ReactNode }) {
  return <div className="page-notices">{children}</div>;
}
