import { useState } from 'react';
import type { CertificateRecord } from '../api/types';
import {
  recoverCertificateMutation,
  reportCertificateFailure,
} from '../lib/certificates/operations';
import { useToast } from '../state/ToastContext';

export type CertificateDetailMutation = 'rotate' | 'rematerialize' | 'delete';

export interface DetailMutationRun<T> {
  action: CertificateDetailMutation;
  target: CertificateRecord;
  confirmText: string;
  execute: (target: CertificateRecord) => Promise<T>;
  onSuccess: (result: T, target: CertificateRecord) => void;
  onFailureError: (error: unknown) => void;
  failureTitle: string;
  recoverSelection: () => void;
  clearBefore?: () => void;
}

export function useCertificateDetailMutation({
  actionsDisabled,
  reloadList,
  reloadDetail,
}: {
  actionsDisabled: boolean;
  reloadList: () => void;
  reloadDetail: (id: string) => Promise<unknown>;
}) {
  const toast = useToast();
  const [activeMutation, setActiveMutation] = useState<CertificateDetailMutation | null>(null);

  const run = async <T,>(options: DetailMutationRun<T>): Promise<void> => {
    if (actionsDisabled || activeMutation !== null) return;
    const { target } = options;
    if (!window.confirm(options.confirmText)) return;
    options.clearBefore?.();
    setActiveMutation(options.action);
    try {
      const result = await options.execute(target);
      options.onSuccess(result, target);
    } catch (error) {
      const problem = reportCertificateFailure(
        error,
        options.onFailureError,
        toast,
        options.failureTitle,
      );
      const recovery = recoverCertificateMutation(
        problem,
        target.id,
        reloadList,
        reloadDetail,
        options.recoverSelection,
      );
      if (recovery) await recovery;
    } finally {
      setActiveMutation(null);
    }
  };

  return { activeMutation, run };
}
