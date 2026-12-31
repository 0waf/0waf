import { toProblem } from '../../api/client';
import type { Problem } from '../../api/types';
import { describeProblem } from '../problemPresentation';

export interface DetailOperationNotice {
  title: string;
  detail: string;
}

export interface CertificateToast {
  error: (title: string, message?: unknown) => void;
}

export function operationErrorHint(status: number): string {
  return describeProblem(
    { status, detail: '', title: '', type: 'about:blank' },
    {
      fallbackHeading: '证书操作失败',
      fallbackHint: '请稍后重试。',
      overrides: {
        400: { hint: '证书或私钥内容校验未通过。' },
        404: { hint: '证书不存在或已被删除。' },
        409: { hint: '证书文件存在冲突或仍被引用。' },
        412: { hint: '证书信息已更新，请刷新后重试。' },
        503: { hint: '证书服务暂时不可用。' },
      },
    },
  ).hint;
}

/** Records a failed certificate operation and shows the shared status-aware toast. */
export function reportCertificateFailure(
  error: unknown,
  setError: (error: unknown) => void,
  toast: CertificateToast,
  title: string,
): Problem {
  const problem = toProblem(error);
  setError(error);
  toast.error(title, operationErrorHint(problem.status));
  return problem;
}

/** Shared 412 reload-list+detail and 404 clear-selection+reload recovery. */
export function recoverCertificateMutation(
  problem: Problem,
  targetId: string,
  reloadList: () => void,
  reloadDetail: (id: string) => Promise<unknown>,
  clearSelection: () => void,
): Promise<unknown> | undefined {
  if (problem.status === 412) {
    reloadList();
    return reloadDetail(targetId);
  }
  if (problem.status === 404) {
    clearSelection();
    reloadList();
  }
  return undefined;
}
