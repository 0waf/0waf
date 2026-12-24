import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import type { EventArchivePage } from '../api/types';
import { jsonResponse as json } from '../test/http';
import {
  fetchMock,
  installFetch,
  readBlobText,
  renderEvents,
} from './EventsPage.testUtils';

const originalCreateObjectURL = URL.createObjectURL;
const originalRevokeObjectURL = URL.revokeObjectURL;
let createdBlobs: Blob[] = [];
let clickedAnchors: HTMLAnchorElement[] = [];
let clickSpy: MockInstance;

beforeEach(() => {
  fetchMock.mockReset();
  createdBlobs = [];
  clickedAnchors = [];
  URL.createObjectURL = vi.fn((blob: Blob) => {
    createdBlobs.push(blob);
    return 'blob:event-archive';
  });
  URL.revokeObjectURL = vi.fn();
  clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(
    function (this: HTMLAnchorElement) {
      clickedAnchors.push(this);
    },
  );
});

afterEach(() => {
  clickSpy.mockRestore();
  if (originalCreateObjectURL === undefined) {
    delete (URL as unknown as Record<string, unknown>).createObjectURL;
  } else {
    URL.createObjectURL = originalCreateObjectURL;
  }
  if (originalRevokeObjectURL === undefined) {
    delete (URL as unknown as Record<string, unknown>).revokeObjectURL;
  } else {
    URL.revokeObjectURL = originalRevokeObjectURL;
  }
});

const archiveA = {
  site_id: 'site_1',
  date: '2026-12-22',
  filename: '20261222.jsonl.zst',
  size_bytes: 2048,
  modified_at: '2026-12-22T10:00:00Z',
};

const archiveB = {
  site_id: 'site_2',
  date: '2026-12-21',
  filename: '20261221.jsonl.zst',
  size_bytes: 1024,
  modified_at: '2026-12-21T10:00:00Z',
};

const archiveC = {
  site_id: 'site_1',
  date: '2026-12-20',
  filename: '20261220.jsonl.zst',
  size_bytes: 4096,
  modified_at: '2026-12-20T10:00:00Z',
};

describe('attack log archive files', () => {
  it('lists archive files, paginates, filters by site, and downloads jsonl.zst', async () => {
    installFetch({
      archives: (url) => {
        const page = url.searchParams.get('page') ?? '1';
        const siteId = url.searchParams.get('site_id') ?? '';
        if (siteId === 'site_2') {
          return json({
            files: [archiveB],
            page: 1,
            limit: 20,
            total: 1,
            has_more: false,
          } satisfies EventArchivePage);
        }
        if (page === '2') {
          return json({
            files: [archiveC],
            page: 2,
            limit: 20,
            total: 22,
            has_more: false,
          } satisfies EventArchivePage);
        }
        return json({
          files: [archiveA, archiveB],
          page: 1,
          limit: 20,
          total: 22,
          has_more: true,
        } satisfies EventArchivePage);
      },
      archiveDownload: (_siteId, filename) => {
        expect(filename).toBe('20261222.jsonl.zst');
        return new Response('zst-payload', {
          status: 200,
          headers: {
            'content-type': 'application/zstd',
            'content-disposition': 'attachment; filename="20261222.jsonl.zst"',
          },
        });
      },
    });

    renderEvents();
    await screen.findByRole('region', { name: '事件列表表格' });
    fireEvent.click(screen.getByRole('tab', { name: '归档文件' }));

    const table = await screen.findByRole('region', { name: '归档文件表格' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('shop.example');
    expect(rows[0]).toHaveTextContent('2026-12-22');
    expect(rows[0]).toHaveTextContent('20261222.jsonl.zst');
    expect(rows[0]).toHaveTextContent('2.0 KiB');
    expect(rows[1]).toHaveTextContent('api.example');
    expect(screen.getByText('第 1 / 2 页 · 共 22 个归档')).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: '下载' })[0]);
    await waitFor(() => expect(createdBlobs).toHaveLength(1));
    expect(createdBlobs[0].type).toBe('application/zstd');
    await expect(readBlobText(createdBlobs[0])).resolves.toBe('zst-payload');
    expect(clickedAnchors).toHaveLength(1);
    expect(clickedAnchors[0].download).toBe('20261222.jsonl.zst');
    expect(await screen.findByText('归档文件已开始下载')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    await waitFor(() => {
      expect(screen.getByText('第 2 / 2 页 · 共 22 个归档')).toBeInTheDocument();
    });
    expect(screen.getByRole('region', { name: '归档文件表格' }))
      .toHaveTextContent('20261220.jsonl.zst');
    expect(screen.getByRole('button', { name: '下一页' })).toBeDisabled();

    fireEvent.change(screen.getByLabelText('站点'), {
      target: { value: 'site_2' },
    });
    await waitFor(() => {
      expect(screen.getByText('第 1 / 1 页 · 共 1 个归档')).toBeInTheDocument();
    });
    const filteredTable = screen.getByRole('region', { name: '归档文件表格' });
    expect(within(filteredTable).getAllByRole('row').slice(1)).toHaveLength(1);
    expect(filteredTable).toHaveTextContent('api.example');
    expect(filteredTable).toHaveTextContent('20261221.jsonl.zst');
  });

  it('shows an empty state when no archive files exist', async () => {
    installFetch({
      archives: () => json({
        files: [],
        page: 1,
        limit: 20,
        total: 0,
        has_more: false,
      } satisfies EventArchivePage),
    });

    renderEvents();
    await screen.findByRole('region', { name: '事件列表表格' });
    fireEvent.click(screen.getByRole('tab', { name: '归档文件' }));

    expect(await screen.findByText('还没有归档文件')).toBeInTheDocument();
  });
});
