import type { ReactNode } from 'react';
import { ProblemNote } from './ui';
import type {
  BrowserExportFailure,
  ListExportFailure,
} from '../hooks/useListExport';

export type ExportFailureTone = 'danger' | 'warn';

export interface ExportFailureAlertCopy {
  tone?: ExportFailureTone;
  title: string;
  message: string;
  detail?: string;
  icon?: boolean;
}

export type ExportFailureProblemPresentation =
  | ({ kind: 'alert' } & ExportFailureAlertCopy)
  | { kind: 'content'; content: ReactNode };

export interface ExportFailureNoteCopy {
  browser: {
    title?: string;
    message: string | ((failure: BrowserExportFailure) => string);
    detail?: string;
    icon?: boolean;
    tone?: ExportFailureTone;
  };
  problem: (error: unknown) => ExportFailureProblemPresentation;
}

export function ExportFailureNote({
  failure,
  copy,
}: {
  failure: ListExportFailure;
  copy: ExportFailureNoteCopy;
}) {
  if (failure.kind === 'browser' || failure.kind === 'download') {
    const browser = copy.browser;
    const message = typeof browser.message === 'function'
      ? browser.message(failure)
      : browser.message;
    return (
      <ExportFailureAlert
        tone={browser.tone}
        title={browser.title ?? '无法触发浏览器下载'}
        message={message}
        detail={browser.detail}
        icon={browser.icon}
      />
    );
  }

  const problem = copy.problem(failure.error);
  if (problem.kind === 'content') return <>{problem.content}</>;
  return (
    <ExportFailureAlert
      tone={problem.tone}
      title={problem.title}
      message={problem.message}
      detail={problem.detail}
      icon={problem.icon}
    />
  );
}

function ExportFailureAlert({
  tone = 'danger',
  title,
  message,
  detail,
  icon = false,
}: ExportFailureAlertCopy) {
  return (
    <ProblemNote
      tone={tone}
      title={title}
      message={message}
      icon={icon}
      role="alert"
    >
      {detail ? <p className="micro">{detail}</p> : null}
    </ProblemNote>
  );
}
