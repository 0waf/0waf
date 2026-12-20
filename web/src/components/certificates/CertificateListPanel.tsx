import type { Certificate } from '../../api/types';
import { formatDateTime } from '../../lib/format';
import { certificateStatusLabel, certificateStatusTone } from '../../lib/resources';
import { EmptyState, LoadingBlock, Panel, Tag } from '../ui';
import { ResourceProblem } from '../ResourceProblem';
import { sanSummary } from './certificateDisplay';

export function CertificateListPanel({
  certificates,
  loading,
  error,
  onReload,
  selectedId,
  actionsDisabled,
  onOpenDetail,
}: {
  certificates: Certificate[] | undefined;
  loading: boolean;
  error: unknown;
  onReload: () => void;
  selectedId: string | null;
  actionsDisabled: boolean;
  onOpenDetail: (certificate: Certificate) => Promise<void>;
}) {
  return (
    <Panel
      title="证书列表"
      subtitle="查看已导入证书的名称、域名、签发者与有效期。"
      action={<Tag tone="neutral">{certificates ? `${certificates.length} 张` : '加载中'}</Tag>}
    >
      {loading && <LoadingBlock rows={6} label="正在加载证书列表" />}
      {Boolean(error) && (
        <div className="panel-body">
          <ResourceProblem
            error={error}
            onReload={onReload}
            reloadLabel="刷新列表"
          />
        </div>
      )}
      {certificates && certificates.length === 0 && (
        <EmptyState
          title="尚未导入证书"
          description="切换到“证书导入”页粘贴 PEM 证书链与私钥，即可添加第一张证书。"
        />
      )}
      {certificates && certificates.length > 0 && (
        <div className="table-scroll" role="region" aria-label="证书列表表格" tabIndex={0}>
          <table className="data-table">
            <caption className="sr-only">已导入证书列表</caption>
            <thead>
              <tr>
                <th scope="col">证书名称</th>
                <th scope="col">域名与 SAN</th>
                <th scope="col">签发者</th>
                <th scope="col">有效期 / 状态</th>
                <th scope="col"><span className="sr-only">操作</span></th>
              </tr>
            </thead>
            <tbody>
              {certificates.map((certificate) => (
                <tr
                  key={certificate.id}
                  className={selectedId === certificate.id ? 'is-selected' : ''}
                >
                  <td>
                    <div className="site-cell-text">
                      <div className="site-name">{certificate.name}</div>
                    </div>
                  </td>
                  <td>
                    <div className="mono micro">{certificate.common_name || '—'}</div>
                    <div className="micro muted">{sanSummary(certificate.sans)}</div>
                  </td>
                  <td><span className="micro">{certificate.issuer || '—'}</span></td>
                  <td>
                    <Tag tone={certificateStatusTone(certificate.status)}>
                      {certificateStatusLabel(certificate.status)}
                    </Tag>
                    <div className="micro muted">
                      {formatDateTime(certificate.not_before)} ~ {formatDateTime(certificate.not_after)}
                    </div>
                  </td>
                  <td className="row-action">
                    <button
                      type="button"
                      className="button small"
                      disabled={actionsDisabled}
                      onClick={() => void onOpenDetail(certificate)}
                    >
                      查看详情
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}
