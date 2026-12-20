import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
  type MockInstance,
} from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import type { EventPage } from '../api/types';
import { jsonResponse as json, problemResponse } from '../test/http';
import {
  exportResponse,
  fetchMock,
  installFetch,
  newest,
  older,
  readBlobText,
  renderEvents,
  requestedUrls,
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
    return 'blob:event-export';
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

describe('attack log list page export', () => {
  it('exports currently applied filters as CSV through the site endpoint and cleans up the object URL', async () => {
    const csv = 'event_id,ts,action\nevt_older,2026-12-14T10:02:00Z,allow\n';
    installFetch({
      events: (url) => {
        if (url.pathname === '/api/v1/sites/site_1/events') {
          return json({ events: [older], has_more: false } satisfies EventPage);
        }
        throw new Error(`unexpected events ${url.pathname}`);
      },
      exportResult: () => exportResponse(csv, 'csv'),
    });

    const { container } = renderEvents(
      '/events?site_id=site_1&stage=waf_common&family=sqli'
        + '&client_ip=203.0.113.9&request_id=req_older'
        + '&limit=10&cursor=cursor_page_2',
    );
    expect(await screen.findByText('脚本标签注入')).toBeInTheDocument();
    expect(container.textContent).not.toContain('/api/v1');
    expect(container.textContent).not.toContain('部署 ID');
    expect(container.textContent).not.toContain('deployment_id');
    expect(container.textContent).not.toContain('request_sample');
    expect(container.textContent).not.toContain('event.export');
    expect(container.textContent).not.toContain('不导出未脱敏请求样本');

    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));

    expect(await screen.findByText(/已导出 CSV/)).toBeInTheDocument();
    expect(screen.getByText(/waf-events\.csv/)).toBeInTheDocument();
    const exportCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input), 'http://localhost').pathname
        === '/api/v1/sites/site_1/events/export',
    );
    expect(exportCall).toBeDefined();
    const exportUrl = new URL(String(exportCall![0]), 'http://localhost');
    expect(exportUrl.searchParams.get('format')).toBe('csv');
    expect(exportUrl.searchParams.has('site_id')).toBe(false);
    expect(exportUrl.searchParams.get('stage')).toBe('waf_common');
    expect(exportUrl.searchParams.get('family')).toBe('sqli');
    expect(exportUrl.searchParams.get('client_ip')).toBe('203.0.113.9');
    expect(exportUrl.searchParams.get('request_id')).toBe('req_older');
    expect(exportUrl.searchParams.get('limit')).toBe('1000');
    expect(exportUrl.searchParams.has('cursor')).toBe(false);

    const exportInit = exportCall![1] as RequestInit;
    expect(exportInit.method ?? 'GET').toBe('GET');
    expect(exportInit.credentials).toBe('same-origin');
    expect(new Headers(exportInit.headers).get('accept')).toBe('text/csv');
    expect(new Headers(exportInit.headers).get('x-csrf-token')).toBeNull();

    expect(createdBlobs).toHaveLength(1);
    expect(createdBlobs[0].type).toBe('text/csv; charset=utf-8');
    await expect(readBlobText(createdBlobs[0])).resolves.toBe(csv);
    expect(clickedAnchors).toHaveLength(1);
    expect(clickedAnchors[0].download).toBe('waf-events.csv');
    expect(clickedAnchors[0].href).toBe('blob:event-export');
    await waitFor(() => {
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:event-export');
    });
    expect(document.querySelector('a[download]')).toBeNull();

    expect(screen.getByText('脚本标签注入')).toBeInTheDocument();
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/sites/site_1/events'),
    ).toHaveLength(1);
  });

  it('exports JSONL globally with a custom bounded limit and server-provided filename', async () => {
    const jsonl = '{"event_id":"evt_newest","action":"block"}\n';
    installFetch({
      events: json({ events: [newest], has_more: false } satisfies EventPage),
      exportResult: () => exportResponse(jsonl, 'jsonl'),
    });

    renderEvents('/events?action=block&family=xss');
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('导出条数'), { target: { value: '2500' } });
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));

    expect(await screen.findByText(/已导出 JSONL/)).toBeInTheDocument();
    const exportCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input), 'http://localhost').pathname === '/api/v1/events/export',
    );
    expect(exportCall).toBeDefined();
    const exportUrl = new URL(String(exportCall![0]), 'http://localhost');
    expect(exportUrl.searchParams.get('format')).toBe('jsonl');
    expect(exportUrl.searchParams.get('action')).toBe('block');
    expect(exportUrl.searchParams.get('family')).toBe('xss');
    expect(exportUrl.searchParams.get('limit')).toBe('2500');
    expect(exportUrl.searchParams.has('cursor')).toBe(false);
    const exportInit = exportCall![1] as RequestInit;
    expect(new Headers(exportInit.headers).get('accept')).toBe('application/x-ndjson');

    expect(createdBlobs).toHaveLength(1);
    expect(createdBlobs[0].type).toBe('application/x-ndjson; charset=utf-8');
    await expect(readBlobText(createdBlobs[0])).resolves.toBe(jsonl);
    expect(clickedAnchors).toHaveLength(1);
    expect(clickedAnchors[0].download).toBe('waf-events.jsonl');
    await waitFor(() => {
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:event-export');
    });
  });

  it('exports applied URL filters instead of draft edits and clears export feedback on filter changes', async () => {
    const csv = 'event_id,ts,action\nevt_newest,2026-12-14T10:03:00Z,block\n';
    installFetch({
      events: json({ events: [newest], has_more: false } satisfies EventPage),
      exportResult: () => exportResponse(csv, 'csv'),
    });

    renderEvents('/events?action=block');
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('动作'), { target: { value: 'observe' } });
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(await screen.findByText(/已导出 CSV/)).toBeInTheDocument();

    const exportCall = fetchMock.mock.calls.find(
      ([input]) =>
        new URL(String(input), 'http://localhost').pathname === '/api/v1/events/export',
    );
    expect(exportCall).toBeDefined();
    const exportUrl = new URL(String(exportCall![0]), 'http://localhost');
    expect(exportUrl.searchParams.get('action')).toBe('block');
    expect(exportUrl.searchParams.get('limit')).toBe('1000');

    fireEvent.click(screen.getByRole('button', { name: /应用筛选/ }));
    await waitFor(() => {
      expect(screen.queryByText(/已导出 CSV/)).not.toBeInTheDocument();
    });
    const latestListCall = requestedUrls()
      .filter((url) => url.pathname === '/api/v1/events')
      .at(-1);
    expect(latestListCall?.searchParams.get('action')).toBe('observe');
  });

  it('bounds export limits and reports export errors in plain Chinese without leaking problem details', async () => {
    let exportResult = () =>
      problemResponse(
        503,
        'Service Unavailable',
        'event query is unavailable',
        'https://problems.example/events/export',
      );
    installFetch({
      events: json({ events: [newest], has_more: false } satisfies EventPage),
      exportResult: () => exportResult(),
    });

    renderEvents('/events?action=block');
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();
    const listCallCount = requestedUrls()
      .filter((url) => url.pathname === '/api/v1/events').length;

    fireEvent.change(screen.getByLabelText('导出条数'), { target: { value: '10001' } });
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(screen.getByText('导出条数必须是 1–10000 之间的整数。')).toBeInTheDocument();
    expect(
      requestedUrls().some((url) => url.pathname === '/api/v1/events/export'),
    ).toBe(false);

    fireEvent.change(screen.getByLabelText('导出条数'), { target: { value: '0' } });
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));
    expect(screen.getByText('导出条数必须是 1–10000 之间的整数。')).toBeInTheDocument();
    expect(
      requestedUrls().some((url) => url.pathname === '/api/v1/events/export'),
    ).toBe(false);

    fireEvent.change(screen.getByLabelText('导出条数'), { target: { value: '1000' } });
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(await screen.findByText('事件导出暂时不可用')).toBeInTheDocument();
    expect(screen.getByText('事件库暂时不可用，请稍后重试。')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('HTTP 503');
    expect(document.body.textContent).not.toContain('event query is unavailable');
    expect(document.body.textContent).not.toContain('problems.example');
    expect(createdBlobs).toHaveLength(0);
    expect(clickedAnchors).toHaveLength(0);

    exportResult = () =>
      problemResponse(400, 'Bad Request', 'stage must use only lowercase letters');
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(await screen.findByText('导出条件无效')).toBeInTheDocument();
    expect(
      screen.getByText('请检查筛选条件和导出条数后重试。'),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('HTTP 400');
    expect(document.body.textContent).not.toContain('stage must use only lowercase letters');

    exportResult = () => problemResponse(401, 'Unauthorized', 'authentication required');
    fireEvent.click(screen.getByRole('button', { name: '导出 JSONL' }));
    expect(await screen.findByText('会话已失效')).toBeInTheDocument();
    expect(screen.getByText('请重新登录后再导出。')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('HTTP 401');
    expect(document.body.textContent).not.toContain('authentication required');

    exportResult = () => {
      throw new TypeError('network down');
    };
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));
    expect(await screen.findByText('无法连接控制面')).toBeInTheDocument();
    expect(screen.getByText('请检查控制面状态后重试。')).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('network down');
    expect(createdBlobs).toHaveLength(0);
    expect(clickedAnchors).toHaveLength(0);
    expect(screen.getByText('联合查询注入')).toBeInTheDocument();
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/events').length,
    ).toBe(listCallCount);
  });

  it('shows a plain error and skips the export request when browser download APIs are unavailable', async () => {
    installFetch({
      events: json({ events: [newest], has_more: false } satisfies EventPage),
    });

    renderEvents();
    expect(await screen.findByText('联合查询注入')).toBeInTheDocument();

    (URL as unknown as { createObjectURL?: unknown }).createObjectURL = undefined;
    fireEvent.click(screen.getByRole('button', { name: '导出 CSV' }));

    expect(await screen.findByText('无法触发浏览器下载')).toBeInTheDocument();
    expect(
      screen.getByText('当前浏览器不支持文件下载，请更换浏览器后重试。'),
    ).toBeInTheDocument();
    expect(document.body.textContent).not.toContain('createObjectURL');
    expect(document.body.textContent).not.toContain('Blob URL');
    expect(
      requestedUrls().filter((url) => url.pathname === '/api/v1/events/export'),
    ).toHaveLength(0);
    expect(createdBlobs).toHaveLength(0);
    expect(screen.getByText('联合查询注入')).toBeInTheDocument();
  });
});
