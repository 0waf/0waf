import { RotateCw } from 'lucide-react';
import { toProblem } from '../api/client';
import { ProblemPanel } from './ui';

/** Explicit 404/409/412/transport error presentation for resource pages. */
export function ResourceProblem({
  error,
  onReload,
  reloadLabel = '重新加载',
}: {
  error: unknown;
  onReload?: () => void;
  reloadLabel?: string;
}) {
  const problem = toProblem(error);
  const tone = problem.status === 409 || problem.status === 412 ? 'warn' : 'danger';
  return (
    <ProblemPanel
      error={error}
      context={{
        fallbackHeading: '操作未完成',
        fallbackHint: '请稍后重试。',
      }}
      tone={tone}
      action={onReload ? (
        <button type="button" className="button small" onClick={onReload}>
          <RotateCw size={13} /> {reloadLabel}
        </button>
      ) : undefined}
    />
  );
}
