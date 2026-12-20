import type { FormEvent } from 'react';
import { Copy, RefreshCcw, RotateCw, Trash2 } from 'lucide-react';
import type { CertificateRecord } from '../../api/types';
import { formatDateTime } from '../../lib/format';
import { certificateStatusLabel, certificateStatusTone } from '../../lib/resources';
import {
  AdvancedDetails,
  EmptyState,
  InlineNote,
  KvRow,
  LoadingBlock,
  Panel,
  Tag,
} from '../ui';
import { ResourceProblem } from '../ResourceProblem';
import { RotateCertificateForm } from './RotateCertificateForm';
import { SanValues } from './certificateDisplay';
import type { RotateFieldErrors, RotateFormState } from '../../lib/certificates/forms';
import type { DetailOperationNotice } from '../../lib/certificates/operations';

function DetailNotice({ notice }: { notice: DetailOperationNotice | null }) {
  if (!notice) return null;
  return (
    <InlineNote tone="ok">
      <div>
        <strong>{notice.title}</strong>
        <div>{notice.detail}</div>
      </div>
    </InlineNote>
  );
}

export interface CertificateDetailState {
  selected: CertificateRecord | null;
  busy: boolean;
  error: unknown;
  onReloadDetail?: () => void;
  rotateNotice: DetailOperationNotice | null;
  rematerializeNotice: DetailOperationNotice | null;
  actionsDisabled: boolean;
}

export interface CertificateDetailOperations {
  rotateOpen: boolean;
  rotating: boolean;
  rematerializing: boolean;
  deleting: boolean;
  rotateForm: RotateFormState;
  rotateFieldErrors: RotateFieldErrors;
  onUpdateRotate: <K extends keyof RotateFormState>(
    key: K,
    value: RotateFormState[K],
  ) => void;
  onOpenRotate: () => void;
  onCloseRotate: () => void;
  onSubmitRotate: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  onRematerialize: () => Promise<void>;
  onDelete: () => Promise<void>;
  onCopyPath: (label: string, value: string) => Promise<void>;
}

export function CertificateDetailPanel({
  detail,
  operations,
}: {
  detail: CertificateDetailState;
  operations: CertificateDetailOperations;
}) {
  const {
    selected,
    busy: detailBusy,
    error: detailError,
    onReloadDetail,
    rotateNotice,
    rematerializeNotice,
    actionsDisabled,
  } = detail;
  const {
    rotateOpen,
    rotating,
    rematerializing,
    deleting,
    rotateForm,
    rotateFieldErrors,
    onUpdateRotate,
    onOpenRotate,
    onCloseRotate,
    onSubmitRotate,
    onRematerialize,
    onDelete,
    onCopyPath,
  } = operations;
  return (
    <Panel
      title="证书详情"
      subtitle={selected ? '查看证书信息并管理证书文件。' : '选择证书或导入后查看详情。'}
    >
      {detailBusy && <LoadingBlock rows={6} label="正在加载证书详情" />}
      {!detailBusy && Boolean(detailError) && (
        <div className="panel-body">
          <ResourceProblem
            error={detailError}
            onReload={onReloadDetail}
            reloadLabel="重新加载详情"
          />
        </div>
      )}
      {!detailBusy && !detailError && !selected && (
        <EmptyState
          title="尚未选择证书"
          description="从列表点击“查看详情”，或导入证书后查看详细信息。"
        />
      )}
      {!detailBusy && !detailError && selected && (
        <div className="panel-body stack gap-14">
          <div className="actions">
            <Tag tone={certificateStatusTone(selected.status)}>
              {certificateStatusLabel(selected.status)}
            </Tag>
          </div>

          <dl className="kv">
            <KvRow label="证书名称"><strong>{selected.name}</strong></KvRow>
            <KvRow label="主域名"><span className="mono">{selected.common_name || '—'}</span></KvRow>
            <KvRow label="签发者"><span>{selected.issuer || '—'}</span></KvRow>
            <KvRow label="证书链长度"><span>{selected.chain_length} 张</span></KvRow>
            <KvRow label="生效时间"><span>{formatDateTime(selected.not_before)}</span></KvRow>
            <KvRow label="到期时间"><span>{formatDateTime(selected.not_after)}</span></KvRow>
            <KvRow label="创建时间"><span>{formatDateTime(selected.created_at)}</span></KvRow>
            <KvRow label="更新时间"><span>{formatDateTime(selected.updated_at)}</span></KvRow>
          </dl>

          <div className="stack gap-10">
            <div className="form-section-title">域名与 SAN</div>
            <dl className="kv">
              <KvRow label="域名"><SanValues values={selected.sans.dns_names} /></KvRow>
              <KvRow label="IP 地址"><SanValues values={selected.sans.ip_addresses} /></KvRow>
              <KvRow label="电子邮箱"><SanValues values={selected.sans.email_addresses} /></KvRow>
              <KvRow label="URI"><SanValues values={selected.sans.uris} /></KvRow>
            </dl>
          </div>

          <DetailNotice notice={rotateNotice} />
          <DetailNotice notice={rematerializeNotice} />

          <div className="actions">
            <button
              type="button"
              className="button small"
              disabled={actionsDisabled || rotateOpen}
              onClick={onOpenRotate}
            >
              <RotateCw size={13} /> 轮换证书
            </button>
            <button
              type="button"
              className="button small"
              disabled={actionsDisabled}
              onClick={() => void onRematerialize()}
            >
              <RefreshCcw size={13} /> {rematerializing ? '正在重新生成…' : '重新生成证书文件'}
            </button>
            <button
              type="button"
              className="button small ghost"
              disabled={actionsDisabled}
              onClick={() => void onDelete()}
            >
              <Trash2 size={13} /> {deleting ? '删除中…' : '删除证书'}
            </button>
          </div>

          <AdvancedDetails>
            <dl className="kv">
              <KvRow label="证书标识"><span className="mono">{selected.id}</span></KvRow>
              <KvRow label="序列号"><span className="mono">{selected.serial || '—'}</span></KvRow>
              <KvRow label="证书指纹"><code className="hash-cell">{selected.fingerprint_sha256}</code></KvRow>
              <KvRow label="证书摘要"><code className="hash-cell">{selected.cert_sha256}</code></KvRow>
              <KvRow label="私钥指纹"><code className="hash-cell">{selected.key_fingerprint}</code></KvRow>
              <KvRow label="密钥版本"><span className="mono">{selected.key_version}</span></KvRow>
              <KvRow label="证书文件"><code className="path-cell">{selected.certificate_path}</code></KvRow>
              <KvRow label="私钥文件"><code className="path-cell">{selected.key_path}</code></KvRow>
              <KvRow label="版本标记"><code>{selected.etag ?? '未返回'}</code></KvRow>
            </dl>
            <div className="actions">
              <button
                type="button"
                className="button small"
                onClick={() => void onCopyPath('证书路径', selected.certificate_path)}
              >
                <Copy size={13} /> 复制证书路径
              </button>
              <button
                type="button"
                className="button small"
                onClick={() => void onCopyPath('私钥路径', selected.key_path)}
              >
                <Copy size={13} /> 复制私钥路径
              </button>
            </div>
          </AdvancedDetails>

          {rotateOpen && (
            <RotateCertificateForm
              form={rotateForm}
              fieldErrors={rotateFieldErrors}
              rotating={rotating}
              disabled={actionsDisabled}
              onChange={onUpdateRotate}
              onSubmit={onSubmitRotate}
              onCancel={onCloseRotate}
            />
          )}
        </div>
      )}
    </Panel>
  );
}
