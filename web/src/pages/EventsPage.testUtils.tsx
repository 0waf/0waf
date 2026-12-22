import { vi } from 'vitest';
import { expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { ToastProvider } from '../state/ToastContext';
import type {
  EventPage,
  RuleCatalog,
  Site,
  WafEvent,
} from '../api/types';
import { EventsPage } from './EventsPage';
import { EventDetailPage } from './EventDetailPage';
import { jsonResponse as json } from '../test/http';
import { makeRuleCatalog } from '../test/catalog';

export const catalog: RuleCatalog = makeRuleCatalog();

export const fetchMock = vi.fn();

export function exportResponse(
  content: string,
  format: 'csv' | 'jsonl',
  filename = `waf-events.${format}`,
): Response {
  return new Response(content, {
    status: 200,
    headers: {
      'content-type': format === 'csv'
        ? 'text/csv; charset=utf-8'
        : 'application/x-ndjson; charset=utf-8',
      'content-disposition': `attachment; filename="${filename}"`,
    },
  });
}

export function readBlobText(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(reader.error ?? new Error('FileReader failed'));
    reader.readAsText(blob);
  });
}

export function localDateTimeInput(iso: string): string {
  const date = new Date(iso);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
    + `T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

export const sites: Site[] = [
  {
    id: 'site_1',
    name: 'shop.example',
    active_revision: 3,
    config_sha256: 'a'.repeat(64),
    mode: 'enforce',
    fail_mode: 'open',
    block_level: 'high',
    created_at: '2026-12-14T10:00:00Z',
    updated_at: '2026-12-15T10:00:00Z',
  },
  {
    id: 'site_2',
    name: 'api.example',
    active_revision: 1,
    config_sha256: 'b'.repeat(64),
    mode: 'observe',
    fail_mode: 'open',
    block_level: 'medium',
    created_at: '2026-12-14T10:00:00Z',
    updated_at: '2026-12-15T10:00:00Z',
  },
];

export const newest: WafEvent = {
  schema_version: 1,
  event_id: 'evt_newest',
  ts: '2026-12-14T10:03:00Z',
  event_type: 'attack',
  request_id: 'req_newest',
  site_id: 'site_1',
  policy_revision: 7,
  pack_id: 'sha256:pack123',
  host: 'shop.example',
  method: 'POST',
  path: '/api/login',
  trusted_client_ip: '203.0.113.9',
  country: 'SG',
  action: 'block',
  would_block: true,
  status: 403,
  stage: 'waf_common',
  rule_set: 'common',
  rule_id: 'semantic.sqli.union_select',
  family: 'sqli',
  field: 'query_pair',
  field_offset: 12,
  confidence: 'high',
  decode_path: ['url', 'html'],
  hits_truncated: 1,
  hits: [
    {
      rule_id: 'semantic.sqli.union_select',
      family: 'sqli',
      confidence: 'high',
      field: 'query_pair',
      stage: 'waf_common',
      decode_path: ['url', 'html'],
      offset: 12,
      matched_text: "' UNION SELECT password FROM users --",
    },
    {
      rule_id: 'semantic.sqli.union_select',
      family: 'sqli',
      confidence: 'medium',
      field: 'body',
      stage: 'waf_common',
      decode_path: ['url'],
      offset: 0,
      matched_text: '',
    },
  ],
  request: {
    scheme: 'https',
    http_version: 'HTTP/1.1',
    method: 'POST',
    host: 'shop.example',
    path: '/api/login',
    query: 'next=%2Fdashboard&user=admin',
    user_agent: 'Mozilla/5.0 TestAgent',
    referer: 'https://shop.example/login',
    content_type: 'application/x-www-form-urlencoded',
    content_length: 42,
    client_ip: '203.0.113.9',
    country: 'SG',
    headers: [
      { name: 'User-Agent', value: 'Mozilla/5.0 TestAgent' },
      { name: 'Accept', value: 'application/json' },
    ],
    body_excerpt: 'user=admin&note=hello+world',
    body_bytes: 42,
    body_truncated: true,
    truncated: true,
  },
  decision_reason: 'sqli_high_confidence',
};

export const older: WafEvent = {
  schema_version: 1,
  event_id: 'evt_older',
  ts: '2026-12-14T10:02:00Z',
  event_type: 'waf_exception_hit',
  request_id: 'req_older',
  site_id: 'site_1',
  exception_id: 'exc_1',
  host: 'shop.example',
  method: 'GET',
  path: '/search',
  trusted_client_ip: '198.51.100.7',
  country: 'US',
  action: 'allow',
  would_block: true,
  status: 200,
  stage: 'waf_vuln',
  rule_id: 'vendor.xss.script',
  family: 'xss',
  field: 'query',
  confidence: 'medium',
  decode_path: ['url'],
  hits: [{
    rule_id: 'vendor.xss.script',
    family: 'xss',
    confidence: 'medium',
    field: 'query',
    stage: 'waf_vuln',
    decode_path: ['url'],
    offset: 4,
    matched_text: '<script>alert(1)</script>',
  }],
  request: {
    scheme: 'http',
    method: 'GET',
    host: 'shop.example',
    path: '/search',
    query: 'q=%3Cscript%3E',
    client_ip: '198.51.100.7',
    country: 'US',
    headers: [],
    body_excerpt: '',
  },
};

export const oldest: WafEvent = {
  schema_version: 1,
  event_id: 'evt_oldest',
  ts: '2026-12-14T10:01:00Z',
  event_type: 'request',
  request_id: 'req_oldest',
  site_id: 'site_2',
  host: 'api.example',
  method: 'GET',
  path: '/health',
  trusted_client_ip: '192.0.2.10',
  country: 'JP',
  action: 'allow',
  would_block: false,
  status: 200,
  stage: 'http',
  hits: [],
};

export type FetchOverrides = {
  events?: Response | ((url: URL, init?: RequestInit) => Response);
  detail?: (id: string, url: URL) => Response;
  exportResult?: (url: URL) => Response;
  archives?: (url: URL) => Response;
  archiveDownload?: (siteId: string, filename: string) => Response;
  retention?: () => Response;
  retentionUpdate?: (init?: RequestInit) => Response;
  retentionReset?: () => Response;
  sites?: () => Response;
  rules?: () => Response;
};

function isEventsEndpoint(pathname: string): boolean {
  return pathname === '/api/v1/events'
    || /^\/api\/v1\/sites\/[^/]+\/events$/.test(pathname);
}

export function installFetch(overrides: FetchOverrides = {}) {
  fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    if (url.pathname === '/api/v1/sites') {
      return overrides.sites ? overrides.sites() : json(sites);
    }
    if (url.pathname === '/api/v1/rules') {
      return overrides.rules ? overrides.rules() : json(catalog);
    }
    if (url.pathname.endsWith('/events/export')) {
      if (!overrides.exportResult) {
        throw new Error(`unexpected export ${url.pathname}${url.search}`);
      }
      return overrides.exportResult(url);
    }
    if (url.pathname === '/api/v1/events/archives') {
      if (!overrides.archives) {
        throw new Error(`unexpected archives ${url.pathname}${url.search}`);
      }
      return overrides.archives(url);
    }
    if (url.pathname.startsWith('/api/v1/events/archives/')) {
      if (!overrides.archiveDownload) {
        throw new Error(`unexpected archive download ${url.pathname}`);
      }
      const rest = url.pathname.slice('/api/v1/events/archives/'.length);
      const slash = rest.indexOf('/');
      if (slash <= 0) throw new Error(`invalid archive download ${url.pathname}`);
      return overrides.archiveDownload(
        decodeURIComponent(rest.slice(0, slash)),
        decodeURIComponent(rest.slice(slash + 1)),
      );
    }
    if (url.pathname === '/api/v1/events/retention') {
      if (init?.method === 'PUT') {
        if (!overrides.retentionUpdate) {
          throw new Error('unexpected retention update');
        }
        return overrides.retentionUpdate(init);
      }
      if (init?.method === 'DELETE') {
        if (!overrides.retentionReset) {
          throw new Error('unexpected retention reset');
        }
        return overrides.retentionReset();
      }
      if (!overrides.retention) {
        throw new Error('unexpected retention load');
      }
      return overrides.retention();
    }
    if (url.pathname.startsWith('/api/v1/events/')) {
      const id = decodeURIComponent(url.pathname.slice('/api/v1/events/'.length));
      if (!overrides.detail) throw new Error(`unexpected detail ${id}`);
      return overrides.detail(id, url);
    }
    if (isEventsEndpoint(url.pathname)) {
      if (!overrides.events) {
        return json({ events: [newest, older], has_more: false } satisfies EventPage);
      }
      return typeof overrides.events === 'function'
        ? overrides.events(url, init)
        : overrides.events.clone();
    }
    throw new Error(`unexpected request ${url.pathname}${url.search}`);
  });
}

export function renderEvents(entry = '/events') {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={[entry]}>
          <Routes>
            <Route path="/events" element={<EventsPage />} />
            <Route path="/events/:eventId" element={<EventDetailPage />} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

export function requestedUrls(): URL[] {
  return fetchMock.mock.calls.map(
    ([input]) => new URL(String(input), 'http://localhost'),
  );
}

export function expectOnlySafeListButtons() {
  const labels = screen.queryAllByRole('button').map((button) => button.textContent ?? '');
  for (const label of labels) {
    expect(label).not.toMatch(/创建例外|修改|删除|编辑|保存|发布|重放/);
  }
}
