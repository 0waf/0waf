import { useEffect, useMemo, useRef, useState } from 'react';
import { Download } from 'lucide-react';
import { useApiClient } from '../api/context';
import type { EventArchiveFile, Site } from '../api/types';
import { useAsyncData } from '../hooks/useAsyncData';
import {
  browserDownloadUnavailableReason,
  triggerBlobDownload,
} from '../lib/download';
import { formatBytes, formatDateTime, formatNumber } from '../lib/format';
import { useToast } from '../state/ToastContext';
import { ResourceProblem } from './ResourceProblem';
import {
  EmptyState,
  Field,
  LoadingBlock,
  Panel,
} from './ui';

const ARCHIVE_PAGE_LIMIT = 20;

export function EventArchivesPanel({
  sites,
  refreshToken,
}: {
  sites: Site[];
  refreshToken: number;
}) {
  const client = useApiClient();
  const toast = useToast();
  const [siteId, setSiteId] = useState('');
  const [page, setPage] = useState(1);
  const [refreshRevision, setRefreshRevision] = useState(0);
  const [downloading, setDownloading] = useState<string | null>(null);
  const lastRefreshToken = useRef(refreshToken);

  const sitesById = useMemo(
    () => new Map(sites.map((site) => [site.id, site.name])),
    [sites],
  );

  useEffect(() => {
    if (refreshToken === lastRefreshToken.current) return;
    lastRefreshToken.current = refreshToken;
    setRefreshRevision((current) => current + 1);
  }, [refreshToken]);

  const query = useAsyncData(
    `event-archives:${siteId}:${page}:${refreshRevision}`,
    () => client.listEventArchives({
      ...(siteId ? { site_id: siteId } : {}),
      page,
      limit: ARCHIVE_PAGE_LIMIT,
    }),
  );
  const archives = query.data?.files ?? [];
  const totalPages = query.data
    ? Math.max(1, Math.ceil(query.data.total / ARCHIVE_PAGE_LIMIT))
    : 1;

  useEffect(() => {
    if (query.data && page > totalPages) {
      setPage(totalPages);
    }
  }, [page, query.data, totalPages]);

  const handleDownload = async (file: EventArchiveFile) => {
    if (downloading) return;
    const unsupported = browserDownloadUnavailableReason();
    if (unsupported) {
      toast.error('无法下载归档文件', unsupported);
      return;
    }
    const key = `${file.site_id}/${file.filename}`;
    setDownloading(key);
    try {
      const result = await client.downloadEventArchive(file.site_id, file.filename);
      triggerBlobDownload({
        content: result.content,
        contentType: result.contentType,
        filename: result.filename,
      });
      toast.success('归档文件已开始下载', result.filename);
    } catch (caught) {
      toast.error('下载归档文件失败', caught);
    } finally {
      setDownloading(null);
    }
  };

  return (
    <Panel
      title="归档文件"
      subtitle="按站点与 UTC 日期保存的 JSONL.zst 攻击日志归档，可下载后用 zstd 解压查看。"
    >
      <div className="panel-body stack gap-14">
        <div style={{ maxWidth: 320 }}>
          <Field label="站点" htmlFor="event-archive-site-filter">
            <select
              id="event-archive-site-filter"
              className="select"
              value={siteId}
              onChange={(event) => {
                setSiteId(event.target.value);
                setPage(1);
              }}
            >
              <option value="">全部站点</option>
              {sites.map((site) => (
                <option key={site.id} value={site.id}>{site.name}</option>
              ))}
            </select>
          </Field>
        </div>

        {query.loading && <LoadingBlock rows={6} label="正在加载归档文件" />}
        {Boolean(query.error) && (
          <ResourceProblem
            error={query.error}
            onReload={query.reload}
            reloadLabel="刷新归档"
          />
        )}
        {query.data && archives.length === 0 && (
          <EmptyState
            title="还没有归档文件"
            description={
              siteId
                ? '该站点尚未生成归档文件，或归档已按保留策略清理。'
                : '当攻击日志写入归档目录后，会按站点和 UTC 日期显示在这里。'
            }
          />
        )}
        {query.data && archives.length > 0 && (
          <>
            <div
              className="table-scroll"
              role="region"
              aria-label="归档文件表格"
              tabIndex={0}
            >
              <table className="data-table">
                <caption className="sr-only">按日期倒序排列的攻击日志归档文件</caption>
                <thead>
                  <tr>
                    <th scope="col">站点</th>
                    <th scope="col">UTC 日期</th>
                    <th scope="col">文件名</th>
                    <th scope="col">大小</th>
                    <th scope="col">修改时间</th>
                    <th scope="col"><span className="sr-only">操作</span></th>
                  </tr>
                </thead>
                <tbody>
                  {archives.map((file) => {
                    const key = `${file.site_id}/${file.filename}`;
                    const busy = downloading === key;
                    return (
                      <tr key={key}>
                        <td>{sitesById.get(file.site_id) ?? file.site_id}</td>
                        <td>
                          <time className="mono micro" dateTime={file.date}>
                            {file.date}
                          </time>
                        </td>
                        <td><code>{file.filename}</code></td>
                        <td>{formatBytes(file.size_bytes)}</td>
                        <td>
                          <time className="micro" dateTime={file.modified_at}>
                            {formatDateTime(file.modified_at)}
                          </time>
                        </td>
                        <td className="row-action">
                          <button
                            type="button"
                            className="button small"
                            disabled={downloading !== null}
                            onClick={() => void handleDownload(file)}
                          >
                            <Download size={13} aria-hidden="true" />
                            {busy ? '下载中…' : '下载'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div
              className="pagination-bar"
              role="navigation"
              aria-label="归档文件分页"
            >
              <span className="toolbar-meta">
                第 {page} / {totalPages} 页 · 共 {formatNumber(query.data.total)} 个归档
              </span>
              <div className="actions">
                <button
                  type="button"
                  className="button small"
                  disabled={page <= 1}
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                >
                  上一页
                </button>
                <button
                  type="button"
                  className="button small"
                  disabled={!query.data.has_more}
                  onClick={() => setPage((current) => current + 1)}
                >
                  下一页
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </Panel>
  );
}
