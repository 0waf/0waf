import { expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type {
  PolicyDocument,
  RuleCatalog,
  Site,
  SiteRecord,
  WafEvent,
} from '../api/types';
import { EventDetailPage } from './EventDetailPage';
import {
  jsonResponse as json,
  problemResponse as sharedProblemResponse,
} from '../test/http';
import { makeRuleCatalog } from '../test/catalog';

const baseCatalog = makeRuleCatalog();

export const fetchMock = vi.fn();

export function problemResponse(
  status: number,
  title: string,
  detail: string,
  instance = 'https://problems.example/draft',
): Response {
  return sharedProblemResponse(status, title, detail, { instance });
}

export const sites: Site[] = [{
  id: 'site_1',
  name: 'shop.example',
  active_revision: 7,
  config_sha256: 'a'.repeat(64),
  mode: 'enforce',
  fail_mode: 'open',
  block_level: 'high',
  created_at: '2026-12-14T10:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
}];

export const catalog: RuleCatalog = {
  ...baseCatalog,
  vuln: [{
    ...baseCatalog.vuln[0],
    confidence: 'low',
    matcher: 'regex',
    fields: ['body'],
  }],
};

export const event: WafEvent = {
  schema_version: 1,
  event_id: 'evt_newest',
  ts: '2026-12-15T10:03:00Z',
  event_type: 'attack',
  request_id: 'req_newest',
  site_id: 'site_1',
  exception_id: 'exc_newest',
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
  hits_truncated: 2,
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
      rule_id: 'vendor.xss.script',
      family: 'xss',
      confidence: 'low',
      field: 'body',
      stage: 'waf_vuln',
      decode_path: ['html', 'json'],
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
    query: 'next=%2Fdashboard&user=admin&note=hello+world&bad=%E0%A4%A',
    user_agent: 'Mozilla/5.0 TestAgent',
    referer: 'https://shop.example/login',
    content_type: 'application/x-www-form-urlencoded',
    content_length: 4096,
    client_ip: '203.0.113.9',
    country: 'SG',
    headers: [
      { name: 'User-Agent', value: 'Mozilla/5.0 TestAgent' },
      { name: 'Accept', value: 'application/json' },
    ],
    body_excerpt: 'user=admin&password=[REDACTED]&note=hello+world',
    body_bytes: 2048,
    body_truncated: true,
    truncated: false,
  },
  decision_reason: 'sqli_high_confidence',
};

export function policyWithException(exceptionId: string): PolicyDocument {
  return {
    schema_version: 1,
    mode: 'enforce',
    fail_mode: 'open',
    allowlist: { enabled: false, rules: [] },
    http: {
      enabled: true,
      allowed_methods: ['GET', 'HEAD', 'POST'],
      max_url_bytes: 8192,
      max_header_count: 100,
      max_header_bytes: 65536,
      max_body_bytes: 16777216,
      max_upload_bytes: 16777216,
      allowed_content_types: [],
    },
    exceptions: {
      enabled: true,
      rules: [{
        id: exceptionId,
        target: { kind: 'rule_id', value: 'semantic.sqli.union_select' },
        path: { type: 'exact', value: '/api/login' },
        methods: ['POST'],
        cidrs: [],
        expires_at: '2026-12-16T10:00:00Z',
        enabled: true,
      }],
    },
    geo: { enabled: false, mode: 'block', countries: [], unknown: 'allow' },
    cc: { enabled: false, rules: [] },
    waf: {
      common: { enabled: true, block_level: 'high', family_overrides: {} },
      vuln: { enabled: false, family_overrides: {}, rule_overrides: {} },
      body: {
        mode: 'stream',
        window_bytes: 65536,
        overlap_bytes: 4096,
        stream_limit: 16777216,
        stream_forward: false,
        overflow: 'block',
      },
    },
  };
}

export function exceptionResponse(
  exceptionId = 'exc_evt_evt_newest',
  overrides: Partial<SiteRecord> = {},
): SiteRecord {
  return {
    id: 'site_1',
    name: 'shop.example',
    active_revision: 8,
    config_sha256: 'b'.repeat(64),
    mode: 'enforce',
    fail_mode: 'open',
    block_level: 'high',
    created_at: '2026-12-14T10:00:00Z',
    updated_at: '2026-12-15T12:00:00Z',
    listener_ids: [],
    host: 'shop.example',
    upstream: { algorithm: 'round_robin', servers: [] },
    policy: policyWithException(exceptionId),
    etag: `"${'b'.repeat(64)}"`,
    ...overrides,
  };
}

export function allowlistResponse(
  allowlistId = 'alw_evt_evt_newest',
  overrides: Partial<SiteRecord> = {},
): SiteRecord {
  const base = exceptionResponse(undefined, overrides);
  return {
    ...base,
    active_revision: 8,
    policy: {
      ...base.policy,
      allowlist: {
        enabled: true,
        rules: [{
          id: allowlistId,
          cidr: '203.0.113.9',
          path: { type: 'exact', value: '/api/login' },
          methods: ['POST'],
          expires_at: '2026-12-16T10:00:00Z',
          bypass_mask: 63,
          enabled: true,
        }],
      },
    },
    ...overrides,
  };
}

export type FetchOverrides = {
  event?: WafEvent | (() => Response);
  draft?: (init: RequestInit) => Response;
  allowlist?: (init: RequestInit) => Response;
  feedbackPreview?: (init: RequestInit) => Response;
  feedbackSubmit?: (init: RequestInit) => Response;
  ban?: (init: RequestInit) => Response;
  sites?: () => Response;
  rules?: () => Response;
};

export function installFetch(overrides: FetchOverrides = {}) {
  fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), 'http://localhost');
    if (url.pathname === '/api/v1/sites') {
      return overrides.sites ? overrides.sites() : json(sites);
    }
    if (url.pathname === '/api/v1/rules') {
      return overrides.rules ? overrides.rules() : json(catalog);
    }
    if (url.pathname.endsWith('/exception')) {
      if (!overrides.draft) throw new Error('unexpected exception request');
      const response = overrides.draft(init ?? {});
      if (!response.headers.has('etag')) {
        response.headers.set('etag', `"${'b'.repeat(64)}"`);
      }
      return response;
    }
    if (url.pathname.endsWith('/allowlist')) {
      if (!overrides.allowlist) throw new Error('unexpected event allowlist request');
      const response = overrides.allowlist(init ?? {});
      if (!response.headers.has('etag')) {
        response.headers.set('etag', `"${'b'.repeat(64)}"`);
      }
      return response;
    }
    if (url.pathname.endsWith('/ban')) {
      if (!overrides.ban) throw new Error('unexpected event ban request');
      return overrides.ban(init ?? {});
    }
    if (url.pathname.endsWith('/feedback/preview')) {
      if (!overrides.feedbackPreview) {
        throw new Error('unexpected event feedback preview request');
      }
      return overrides.feedbackPreview(init ?? {});
    }
    if (url.pathname.endsWith('/feedback')) {
      if (!overrides.feedbackSubmit) {
        throw new Error('unexpected event feedback submit request');
      }
      return overrides.feedbackSubmit(init ?? {});
    }
    if (url.pathname.startsWith('/api/v1/events/')) {
      if (!overrides.event) throw new Error('unexpected event request');
      return typeof overrides.event === 'function' ? overrides.event() : json(overrides.event);
    }
    throw new Error(`unexpected request ${url.pathname}${url.search}`);
  });
}

export function renderDetail(eventId = 'evt_newest') {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  client.setCsrfToken('csrf_exception_draft');
  return render(
    <ApiProvider client={client}>
      <MemoryRouter initialEntries={[`/events/${eventId}`]}>
        <Routes>
          <Route path="/events/:eventId" element={<EventDetailPage />} />
          <Route path="/sites/:siteId" element={<div>site config page</div>} />
        </Routes>
      </MemoryRouter>
    </ApiProvider>,
  );
}

export function expectNoPublishOrDestructiveButtons() {
  const labels = screen.queryAllByRole('button').map((button) => button.textContent ?? '');
  for (const label of labels) {
    expect(label).not.toMatch(/修改|删除|编辑|保存|发布|重放|导出/);
  }
}

export function requestedUrls(): URL[] {
  return fetchMock.mock.calls.map(
    ([input]) => new URL(String(input), 'http://localhost'),
  );
}
