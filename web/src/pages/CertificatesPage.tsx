import { useCallback, useState, type FormEvent } from 'react';
import { useCertificateOperations } from '../hooks/useCertificateOperations';
import { RefreshCw } from 'lucide-react';
import { toProblem } from '../api/client';
import type { Certificate } from '../api/types';
import { useApiClient } from '../api/context';
import { useAsyncData } from '../hooks/useAsyncData';
import { InlineNote } from '../components/ui';
import { CertificateAPIKeyPanel } from '../components/certificates/CertificateAPIKeyPanel';
import { CertificateAPIImportGuide } from '../components/certificates/CertificateAPIImportGuide';
import { CertificateDetailPanel } from '../components/certificates/CertificateDetailPanel';
import { CertificateImportForm } from '../components/certificates/CertificateImportForm';
import { CertificateListPanel } from '../components/certificates/CertificateListPanel';
import { CertificateProblem } from '../components/certificates/CertificateProblem';
import { usePageSubtitle } from '../components/PageChrome';
import { PageNotices, PageToolbar } from '../components/PageToolbar';
import {
  validateCertificateForm,
  validateRotateForm,
} from '../lib/certificates/forms';
import { operationErrorHint } from '../lib/certificates/operations';
import { useCertificateDetailMutation } from '../hooks/useCertificateDetailMutation';
import { useToast } from '../state/ToastContext';

export function CertificatesPage() {
  const client = useApiClient();
  const toast = useToast();
  const certificates = useAsyncData('certificates', () => client.listCertificates());
  const [tab, setTab] = useState<'list' | 'import' | 'api'>('list');
  const getCertificate = useCallback(
    (id: string) => client.getCertificate(id),
    [client],
  );
  const {
    selected,
    detailTargetId,
    importOp,
    detailOp,
    rotateOp,
    rematerializeOp,
    deleteOp,
    loadDetail,
    openDetail: requestOpenDetail,
    clearFeedback,
    clearSelectionAndRotateState,
    clearSelectionForDelete,
    updateImportField,
    setImportErrors,
    beginImport,
    importFailed,
    importSucceeded,
    resetImport,
    updateRotateField,
    setRotateErrors,
    openRotateForm: requestOpenRotateForm,
    closeRotateForm: requestCloseRotateForm,
    rotateFailed,
    rotateSucceeded,
    rematerializeFailed,
    rematerializeSucceeded,
    clearDeleteError,
    deleteFailed,
    deleteSucceeded,
  } = useCertificateOperations({
    getCertificate,
    onDetailNotFound: certificates.reload,
  });

  const { activeMutation, run: runDetailMutation } = useCertificateDetailMutation({
    actionsDisabled: detailOp.busy,
    reloadList: certificates.reload,
    reloadDetail: loadDetail,
  });
  const detailActionsDisabled = detailOp.busy || activeMutation !== null;

  const openDetail = async (certificate: Certificate) => {
    if (detailActionsDisabled) return;
    await requestOpenDetail(certificate);
  };

  const submitImport = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (importOp.busy) return;
    const { input, errors } = validateCertificateForm(importOp.form);
    setImportErrors(errors);
    if (!input) return;

    const confirmed = window.confirm(
      `确认导入证书“${input.name}”？\n\n`
        + '导入后会加密保存证书与私钥，成功后私钥输入框会立即清空。',
    );
    if (!confirmed) return;

    beginImport();
    try {
      const created = await client.importCertificate(input);
      importSucceeded(created);
      setTab('list');
      toast.success('证书已导入', created.name);
      certificates.reload();
    } catch (error) {
      importFailed(error);
      toast.error('导入证书失败', operationErrorHint(toProblem(error).status));
    }
  };

  const openRotateForm = () => {
    if (!selected || detailActionsDisabled || rotateOp.open) return;
    requestOpenRotateForm();
  };

  const closeRotateForm = () => {
    if (detailActionsDisabled) return;
    requestCloseRotateForm();
  };

  const submitRotate = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!selected || detailActionsDisabled) return;
    const target = selected;
    const { input, errors } = validateRotateForm(rotateOp.form);
    setRotateErrors(errors);
    if (!input) return;

    await runDetailMutation({
      action: 'rotate',
      target,
      confirmText: `确认轮换证书“${target.name}”的证书与私钥？\n\n`
        + '将替换当前证书材料并保留证书名称；成功后输入框会立即清空。\n'
        + '证书更新会立即保存；若被站点引用，会立即重新应用生效，失败自动回滚。',
      execute: (record) => client.rotateCertificate(record.id, input, record.etag),
      clearBefore: clearFeedback,
      onSuccess: (rotated) => {
        rotateSucceeded(rotated);
        toast.success('证书已轮换', rotated.name);
        certificates.reload();
      },
      onFailureError: rotateFailed,
      failureTitle: '轮换证书失败',
      recoverSelection: clearSelectionAndRotateState,
    });
  };

  const rematerializeCertificate = async () => {
    if (!selected || detailActionsDisabled) return;
    const target = selected;

    await runDetailMutation({
      action: 'rematerialize',
      target,
      confirmText: `确认重新生成证书“${target.name}”的证书文件？\n\n`
        + '将根据已保存的证书材料重新生成证书文件，不会更换证书；如发现文件被外部修改，操作会中止。\n'
        + '证书文件会立即重新生成；若被站点引用，会立即重新应用生效，失败自动回滚。',
      execute: (record) => client.rematerializeCertificate(record.id, record.etag),
      clearBefore: clearFeedback,
      onSuccess: (record) => {
        rematerializeSucceeded(record);
        toast.success('证书文件已重新生成', record.name);
      },
      onFailureError: rematerializeFailed,
      failureTitle: '重新生成证书文件失败',
      recoverSelection: clearSelectionAndRotateState,
    });
  };

  const removeCertificate = async () => {
    if (!selected || detailActionsDisabled) return;
    const target = selected;

    await runDetailMutation({
      action: 'delete',
      target,
      confirmText: `确认删除证书“${target.name}”？\n\n`
        + '将删除证书及其生成的文件；如果仍有 HTTPS 站点使用该证书，删除会被拒绝。',
      execute: (record) => client.deleteCertificate(record.id, record.etag),
      clearBefore: clearDeleteError,
      onSuccess: (_result, deleted) => {
        deleteSucceeded();
        toast.success('证书已删除', deleted.name);
        certificates.reload();
      },
      onFailureError: deleteFailed,
      failureTitle: '删除证书失败',
      recoverSelection: clearSelectionForDelete,
    });
  };

  const resetForm = () => {
    resetImport();
  };
  usePageSubtitle('管理站点使用的 TLS 证书，支持证书列表、证书导入和接口导入。');

  const reloadDetail = detailTargetId
    ? () => { void loadDetail(detailTargetId); }
    : undefined;

  return (
    <div className="page">
      <h1 className="sr-only">证书管理</h1>

      <PageNotices>
        <InlineNote tone="info">
          证书更新会立即保存；若被站点引用，会立即重新应用生效，失败自动回滚。
        </InlineNote>
      </PageNotices>

      <PageToolbar
        leading={(
          <div className="tab-bar" role="tablist" aria-label="证书管理分区">
            <button
              type="button"
              role="tab"
              id="certificates-tab-list"
              aria-selected={tab === 'list'}
              aria-controls="certificates-panel-list"
              className={`tab ${tab === 'list' ? 'active' : ''}`}
              onClick={() => setTab('list')}
            >
              证书列表
            </button>
            <button
              type="button"
              role="tab"
              id="certificates-tab-import"
              aria-selected={tab === 'import'}
              aria-controls="certificates-panel-import"
              className={`tab ${tab === 'import' ? 'active' : ''}`}
              onClick={() => setTab('import')}
            >
              证书导入
            </button>
            <button
              type="button"
              role="tab"
              id="certificates-tab-api"
              aria-selected={tab === 'api'}
              aria-controls="certificates-panel-api"
              className={`tab ${tab === 'api' ? 'active' : ''}`}
              onClick={() => setTab('api')}
            >
              接口导入
            </button>
          </div>
        )}
        actions={(
          <button
            type="button"
            className="button small"
            onClick={certificates.reload}
            disabled={certificates.loading}
          >
            <RefreshCw size={14} /> 刷新列表
          </button>
        )}
        actionsLabel="证书管理操作"
      />

      {tab === 'list' && (
        <div
          role="tabpanel"
          id="certificates-panel-list"
          aria-labelledby="certificates-tab-list"
        >
          {Boolean(rotateOp.error) && (
            <div className="top-gap">
              <CertificateProblem
                action="rotate"
                error={rotateOp.error}
                onReloadDetail={reloadDetail}
              />
            </div>
          )}

          {Boolean(rematerializeOp.error) && (
            <div className="top-gap">
              <CertificateProblem
                action="rematerialize"
                error={rematerializeOp.error}
                onReloadDetail={reloadDetail}
              />
            </div>
          )}

          {Boolean(deleteOp.error) && (
            <div className="top-gap">
              <CertificateProblem
                action="delete"
                error={deleteOp.error}
                onReloadDetail={reloadDetail}
              />
            </div>
          )}

          <div className="layout-main top-gap">
            <div className="stack">
              <CertificateListPanel
                certificates={certificates.data}
                loading={certificates.loading}
                error={certificates.error}
                onReload={certificates.reload}
                selectedId={selected?.id ?? null}
                actionsDisabled={detailActionsDisabled}
                onOpenDetail={openDetail}
              />
            </div>

            <div className="stack">
              <CertificateDetailPanel
                detail={{
                  selected,
                  busy: detailOp.busy,
                  error: detailOp.error,
                  onReloadDetail: reloadDetail,
                  rotateNotice: rotateOp.notice,
                  rematerializeNotice: rematerializeOp.notice,
                  actionsDisabled: detailActionsDisabled,
                }}
                operations={{
                  rotateOpen: rotateOp.open,
                  rotating: activeMutation === 'rotate',
                  rematerializing: activeMutation === 'rematerialize',
                  deleting: activeMutation === 'delete',
                  rotateForm: rotateOp.form,
                  rotateFieldErrors: rotateOp.fieldErrors,
                  onUpdateRotate: updateRotateField,
                  onOpenRotate: openRotateForm,
                  onCloseRotate: closeRotateForm,
                  onSubmitRotate: submitRotate,
                  onRematerialize: rematerializeCertificate,
                  onDelete: removeCertificate,
                }}
              />
            </div>
          </div>
        </div>
      )}

      {tab === 'import' && (
        <div
          role="tabpanel"
          id="certificates-panel-import"
          aria-labelledby="certificates-tab-import"
        >
          <div className="top-gap" style={{ maxWidth: 780 }}>
            <CertificateImportForm
              form={importOp.form}
              fieldErrors={importOp.fieldErrors}
              error={importOp.error}
              importing={importOp.busy}
              onChange={updateImportField}
              onSubmit={submitImport}
              onReset={resetForm}
            />
          </div>
        </div>
      )}

      {tab === 'api' && (
        <div
          role="tabpanel"
          id="certificates-panel-api"
          aria-labelledby="certificates-tab-api"
        >
          <div className="stack gap-18 top-gap">
            <CertificateAPIImportGuide certificates={certificates.data} />
            <CertificateAPIKeyPanel />
          </div>
        </div>
      )}
    </div>
  );
}
