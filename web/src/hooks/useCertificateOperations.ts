import { useCallback, useReducer } from 'react';
import { toProblem } from '../api/client';
import type { CertificateRecord } from '../api/types';
import {
  EMPTY_CERTIFICATE_FORM,
  EMPTY_ROTATE_FORM,
  type CertificateFieldErrors,
  type CertificateFormState,
  type RotateFieldErrors,
  type RotateFormState,
} from '../lib/certificates/forms';
import type { DetailOperationNotice } from '../lib/certificates/operations';

interface ImportOperation {
  form: CertificateFormState;
  fieldErrors: CertificateFieldErrors;
  error: unknown;
  busy: boolean;
}

interface DetailOperation {
  busy: boolean;
  error: unknown;
}

interface RotateOperation {
  open: boolean;
  form: RotateFormState;
  fieldErrors: RotateFieldErrors;
  error: unknown;
  notice: DetailOperationNotice | null;
}

interface RematerializeOperation {
  error: unknown;
  notice: DetailOperationNotice | null;
}

interface DeleteOperation {
  error: unknown;
}

interface CertificateOperationsState {
  selected: CertificateRecord | null;
  detailTargetId: string | null;
  importOp: ImportOperation;
  detailOp: DetailOperation;
  rotateOp: RotateOperation;
  rematerializeOp: RematerializeOperation;
  deleteOp: DeleteOperation;
}

type CertificateOperationsAction =
  | { type: 'detail/load-start'; id: string }
  | { type: 'detail/load-success'; record: CertificateRecord }
  | { type: 'detail/load-error'; error: unknown }
  | { type: 'detail/load-end' }
  | { type: 'detail/apply'; record: CertificateRecord }
  | { type: 'detail/open' }
  | { type: 'detail/clear-feedback' }
  | { type: 'detail/clear-selection-rotate-state' }
  | { type: 'detail/clear-selection-for-delete' }
  | { type: 'import/update-field'; key: keyof CertificateFormState; value: string }
  | { type: 'import/set-errors'; errors: CertificateFieldErrors }
  | { type: 'import/begin' }
  | { type: 'import/failed'; error: unknown }
  | { type: 'import/succeeded'; record: CertificateRecord }
  | { type: 'import/reset' }
  | { type: 'rotate/update-field'; key: keyof RotateFormState; value: string }
  | { type: 'rotate/set-errors'; errors: RotateFieldErrors }
  | { type: 'rotate/open' }
  | { type: 'rotate/close' }
  | { type: 'rotate/failed'; error: unknown }
  | { type: 'rotate/succeeded'; record: CertificateRecord }
  | { type: 'rematerialize/failed'; error: unknown }
  | { type: 'rematerialize/succeeded'; record: CertificateRecord }
  | { type: 'delete/clear-error' }
  | { type: 'delete/failed'; error: unknown }
  | { type: 'delete/succeeded' };

const INITIAL_STATE: CertificateOperationsState = {
  selected: null,
  detailTargetId: null,
  importOp: {
    form: EMPTY_CERTIFICATE_FORM,
    fieldErrors: {},
    error: null,
    busy: false,
  },
  detailOp: { busy: false, error: null },
  rotateOp: {
    open: false,
    form: EMPTY_ROTATE_FORM,
    fieldErrors: {},
    error: null,
    notice: null,
  },
  rematerializeOp: { error: null, notice: null },
  deleteOp: { error: null },
};

function applyDetailRecord(
  state: CertificateOperationsState,
  record: CertificateRecord,
): CertificateOperationsState {
  return {
    ...state,
    selected: record,
    detailTargetId: record.id,
    detailOp: { ...state.detailOp, error: null },
    deleteOp: { error: null },
  };
}

function resetRotateActions(
  state: CertificateOperationsState,
): CertificateOperationsState {
  return {
    ...state,
    rotateOp: {
      ...state.rotateOp,
      open: false,
      form: EMPTY_ROTATE_FORM,
      fieldErrors: {},
      error: null,
      notice: null,
    },
    rematerializeOp: { error: null, notice: null },
  };
}

function clearSelection(
  state: CertificateOperationsState,
): CertificateOperationsState {
  return { ...state, selected: null, detailTargetId: null };
}

function reducer(
  state: CertificateOperationsState,
  action: CertificateOperationsAction,
): CertificateOperationsState {
  switch (action.type) {
  case 'detail/load-start':
    return {
      ...state,
      detailTargetId: action.id,
      selected: null,
      detailOp: { busy: true, error: null },
    };
  case 'detail/load-success':
    return { ...state, selected: action.record };
  case 'detail/load-error':
    return { ...state, detailOp: { ...state.detailOp, error: action.error } };
  case 'detail/load-end':
    return { ...state, detailOp: { ...state.detailOp, busy: false } };
  case 'detail/apply':
    return applyDetailRecord(state, action.record);
  case 'detail/open':
    return resetRotateActions({ ...state, deleteOp: { error: null } });
  case 'detail/clear-feedback':
    return {
      ...state,
      rotateOp: { ...state.rotateOp, error: null, notice: null },
      rematerializeOp: { error: null, notice: null },
    };
  case 'detail/clear-selection-rotate-state': {
    const cleared = clearSelection(state);
    return {
      ...cleared,
      rotateOp: {
        ...cleared.rotateOp,
        open: false,
        form: EMPTY_ROTATE_FORM,
        fieldErrors: {},
      },
    };
  }
  case 'detail/clear-selection-for-delete':
    return resetRotateActions(clearSelection(state));
  case 'import/update-field':
    return {
      ...state,
      importOp: {
        ...state.importOp,
        form: { ...state.importOp.form, [action.key]: action.value },
        fieldErrors: { ...state.importOp.fieldErrors, [action.key]: undefined },
        error: null,
      },
    };
  case 'import/set-errors':
    return { ...state, importOp: { ...state.importOp, fieldErrors: action.errors } };
  case 'import/begin':
    return { ...state, importOp: { ...state.importOp, busy: true, error: null } };
  case 'import/failed':
    return { ...state, importOp: { ...state.importOp, busy: false, error: action.error } };
  case 'import/succeeded': {
    const applied = applyDetailRecord(state, action.record);
    return resetRotateActions({
      ...applied,
      importOp: {
        form: EMPTY_CERTIFICATE_FORM,
        fieldErrors: {},
        error: null,
        busy: false,
      },
    });
  }
  case 'import/reset':
    if (state.importOp.busy) return state;
    return {
      ...state,
      importOp: {
        ...state.importOp,
        form: EMPTY_CERTIFICATE_FORM,
        fieldErrors: {},
        error: null,
      },
    };
  case 'rotate/update-field':
    return {
      ...state,
      rotateOp: {
        ...state.rotateOp,
        form: { ...state.rotateOp.form, [action.key]: action.value },
        fieldErrors: { ...state.rotateOp.fieldErrors, [action.key]: undefined },
        error: null,
      },
    };
  case 'rotate/set-errors':
    return { ...state, rotateOp: { ...state.rotateOp, fieldErrors: action.errors } };
  case 'rotate/open':
  {
    const cleared = resetRotateActions(state);
    return {
      ...cleared,
      rotateOp: { ...cleared.rotateOp, open: true },
    };
  }
  case 'rotate/close':
    return {
      ...state,
      rotateOp: {
        ...state.rotateOp,
        open: false,
        form: EMPTY_ROTATE_FORM,
        fieldErrors: {},
        error: null,
      },
    };
  case 'rotate/failed':
    return { ...state, rotateOp: { ...state.rotateOp, error: action.error } };
  case 'rotate/succeeded': {
    const applied = applyDetailRecord(state, action.record);
    return {
      ...applied,
      rotateOp: {
        ...applied.rotateOp,
        form: EMPTY_ROTATE_FORM,
        fieldErrors: {},
        notice: {
          title: '轮换完成',
          detail: '证书材料已更新；被站点引用时已重新应用生效。',
        },
      },
    };
  }
  case 'rematerialize/failed':
    return {
      ...state,
      rematerializeOp: { ...state.rematerializeOp, error: action.error },
    };
  case 'rematerialize/succeeded': {
    const applied = applyDetailRecord(state, action.record);
    return {
      ...applied,
      rematerializeOp: {
        error: null,
        notice: {
          title: '证书文件已重新生成',
          detail: '证书内容未变更；被站点引用时已重新应用生效。',
        },
      },
    };
  }
  case 'delete/clear-error':
    return { ...state, deleteOp: { error: null } };
  case 'delete/failed':
    return { ...state, deleteOp: { error: action.error } };
  case 'delete/succeeded': {
    const applied = resetRotateActions(clearSelection(state));
    return {
      ...applied,
      detailOp: { ...applied.detailOp, error: null },
      deleteOp: { error: null },
    };
  }
  default:
    return state;
  }
}

export function useCertificateOperations({
  getCertificate,
  onDetailNotFound,
}: {
  getCertificate: (id: string) => Promise<CertificateRecord>;
  onDetailNotFound?: () => void;
}) {
  const [state, dispatch] = useReducer(reducer, INITIAL_STATE);

  const loadDetail = useCallback(async (id: string) => {
    dispatch({ type: 'detail/load-start', id });
    try {
      const record = await getCertificate(id);
      dispatch({ type: 'detail/load-success', record });
      return record;
    } catch (error) {
      dispatch({ type: 'detail/load-error', error });
      if (toProblem(error).status === 404) onDetailNotFound?.();
      return null;
    } finally {
      dispatch({ type: 'detail/load-end' });
    }
  }, [getCertificate, onDetailNotFound]);

  const openDetail = useCallback(async (certificate: { id: string }) => {
    dispatch({ type: 'detail/open' });
    return loadDetail(certificate.id);
  }, [loadDetail]);

  return {
    selected: state.selected,
    detailTargetId: state.detailTargetId,
    importOp: state.importOp,
    detailOp: state.detailOp,
    rotateOp: state.rotateOp,
    rematerializeOp: state.rematerializeOp,
    deleteOp: state.deleteOp,
    loadDetail,
    openDetail,
    applyDetailRecord: (record: CertificateRecord) => dispatch({
      type: 'detail/apply',
      record,
    }),
    clearFeedback: () => dispatch({ type: 'detail/clear-feedback' }),
    clearSelectionAndRotateState: () => dispatch({
      type: 'detail/clear-selection-rotate-state',
    }),
    clearSelectionForDelete: () => dispatch({
      type: 'detail/clear-selection-for-delete',
    }),
    updateImportField: <K extends keyof CertificateFormState>(
      key: K,
      value: CertificateFormState[K],
    ) => dispatch({ type: 'import/update-field', key, value }),
    setImportErrors: (errors: CertificateFieldErrors) => dispatch({
      type: 'import/set-errors',
      errors,
    }),
    beginImport: () => dispatch({ type: 'import/begin' }),
    importFailed: (error: unknown) => dispatch({ type: 'import/failed', error }),
    importSucceeded: (record: CertificateRecord) => dispatch({
      type: 'import/succeeded',
      record,
    }),
    resetImport: () => dispatch({ type: 'import/reset' }),
    updateRotateField: <K extends keyof RotateFormState>(
      key: K,
      value: RotateFormState[K],
    ) => dispatch({ type: 'rotate/update-field', key, value }),
    setRotateErrors: (errors: RotateFieldErrors) => dispatch({
      type: 'rotate/set-errors',
      errors,
    }),
    openRotateForm: () => dispatch({ type: 'rotate/open' }),
    closeRotateForm: () => dispatch({ type: 'rotate/close' }),
    rotateFailed: (error: unknown) => dispatch({ type: 'rotate/failed', error }),
    rotateSucceeded: (record: CertificateRecord) => dispatch({
      type: 'rotate/succeeded',
      record,
    }),
    rematerializeFailed: (error: unknown) => dispatch({
      type: 'rematerialize/failed',
      error,
    }),
    rematerializeSucceeded: (record: CertificateRecord) => dispatch({
      type: 'rematerialize/succeeded',
      record,
    }),
    clearDeleteError: () => dispatch({ type: 'delete/clear-error' }),
    deleteFailed: (error: unknown) => dispatch({ type: 'delete/failed', error }),
    deleteSucceeded: () => dispatch({ type: 'delete/succeeded' }),
  };
}
