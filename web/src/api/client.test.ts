import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  createHttpClient,
  parseContentDispositionFilename,
  parseRetryAfter,
  toProblem,
} from './client';
import type {
  AuthSession,
  Certificate,
  RuleCatalogSnapshot,
  RuleFeedCheckResult,
  RuleFeedRollbackResult,
  RuleFeedStatus,
  SiteDetail,
  SiteRevisionDetail,
  SiteRevisionList,
  WafEvent,
} from './types';
import { defaultPolicyDocument } from '../lib/policy';
import {
  jsonResponse as json,
  problemResponse as sharedProblemResponse,
} from '../test/http';

const fetchMock = vi.fn();

function problem(
  status: number,
  title: string,
  detail: string,
  headers: Record<string, string> = {},
): Response {
  return sharedProblemResponse(status, title, detail, { headers });
}

function client() {
  return createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
}

function lastCall() {
  const [input, init] = fetchMock.mock.calls.at(-1) as [RequestInfo | URL, RequestInit | undefined];
  return { url: new URL(String(input), 'http://localhost'), init: init ?? {} };
}

const siteDetail: SiteDetail = {
  id: 'site_01',
  name: 'shop.example',
  active_revision: 2,
  config_sha256: 'a'.repeat(64),
  mode: 'enforce',
  fail_mode: 'open',
  block_level: 'high',
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T10:00:00Z',
  listener_ids: ['listener_01'],
  host: 'shop.example',
  upstream: {
    algorithm: 'round_robin',
    servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
  },
  policy: defaultPolicyDocument(),
};

const listener = {
  id: 'listener_01',
  bind_address: '127.0.0.1',
  port: 18080,
  protocol: 'http',
  http2: false,
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T10:00:00Z',
};

const certificate: Certificate = {
  id: 'cert_01',
  name: 'shop',
  common_name: 'shop.example',
  sans: { dns_names: ['shop.example'], ip_addresses: [], email_addresses: [], uris: [] },
  issuer: 'CN=Test',
  serial: '01',
  not_before: '2026-12-01T00:00:00Z',
  not_after: '2027-03-01T00:00:00Z',
  fingerprint_sha256: 'a'.repeat(64),
  cert_sha256: 'b'.repeat(64),
  chain_length: 1,
  expired: false,
  not_yet_valid: false,
  status: 'valid',
  key_fingerprint: 'c'.repeat(64),
  key_version: 'v1',
  certificate_path: '/tmp/certs/cert_01/fullchain.pem',
  key_path: '/tmp/certs/cert_01/key.pem',
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T10:00:00Z',
};

beforeEach(() => {
  fetchMock.mockReset();
});

describe('HttpClient site configuration contract', () => {
  it('lists, reads, creates, updates, and lists revisions with strong ETags', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json([siteDetail]))
      .mockResolvedValueOnce(json(siteDetail, 200, { etag: `"${siteDetail.config_sha256}"` }));
    expect((await api.listSites())[0].name).toBe('shop.example');
    const fetched = await api.getSite('site_01');
    expect(fetched.etag).toBe(`"${siteDetail.config_sha256}"`);
    expect(fetched.policy.mode).toBe('observe');

    fetchMock.mockResolvedValueOnce(json(siteDetail, 201, { etag: '"etag-1"' }));
    const input = {
      name: 'shop.example',
      listener_ids: siteDetail.listener_ids,
      host: siteDetail.host,
      upstream_host: 'origin.shop.example',
      custom_config: 'add_header X-Test 1 always;',
      upstream: siteDetail.upstream,
      policy: defaultPolicyDocument(),
    };
    const created = await api.createSite(input);
    expect(created.etag).toBe('"etag-1"');
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites');
    expect(call.init.method).toBe('POST');
    const body = JSON.parse(String(call.init.body));
    expect(body.name).toBe('shop.example');
    expect(body.listener_ids).toEqual(['listener_01']);
    expect(body.host).toBe('shop.example');
    expect(body.upstream_host).toBe('origin.shop.example');
    expect(body.custom_config).toBe('add_header X-Test 1 always;');
    expect(body.upstream).toEqual(siteDetail.upstream);
    expect(body.policy.mode).toBe('observe');
    expect(body.certificate_id).toBeUndefined();

    api.setCsrfToken('csrf-site-token');
    fetchMock.mockResolvedValueOnce(json(siteDetail, 200, { etag: '"etag-2"' }));
    const updated = await api.updateSite(
      'site_01',
      {
        name: 'renamed.example',
        listener_ids: siteDetail.listener_ids,
        host: siteDetail.host,
        custom_config: 'add_header X-Updated 1 always;',
        upstream: siteDetail.upstream,
        policy: defaultPolicyDocument(),
      },
      '"etag-1"',
    );
    expect(updated.etag).toBe('"etag-2"');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01');
    expect(call.init.method).toBe('PUT');
    expect(new Headers(call.init.headers).get('if-match')).toBe('"etag-1"');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-site-token');
    expect(JSON.parse(String(call.init.body)).name).toBe('renamed.example');
    expect(JSON.parse(String(call.init.body)).custom_config).toBe(
      'add_header X-Updated 1 always;',
    );

    await expect(api.updateSite('site_01', {
      listener_ids: siteDetail.listener_ids,
      host: siteDetail.host,
      upstream: siteDetail.upstream,
      policy: defaultPolicyDocument(),
    }, 'W/"weak"')).rejects.toThrow(/强 ETag/);

    const revisions: SiteRevisionList = {
      site_id: 'site_01',
      active_revision: 2,
      revisions: [
        { revision: 1, sha256: '1'.repeat(64), created_at: '2026-12-15T09:00:00Z' },
        { revision: 2, sha256: '2'.repeat(64), created_at: '2026-12-15T10:00:00Z' },
      ],
    };
    fetchMock
      .mockResolvedValueOnce(json(revisions))
      .mockResolvedValueOnce(json({
        site_id: 'site_01',
        revision: 1,
        active: false,
        sha256: '1'.repeat(64),
        created_at: '2026-12-15T09:00:00Z',
        listener_ids: siteDetail.listener_ids,
        host: siteDetail.host,
        upstream: siteDetail.upstream,
        policy: defaultPolicyDocument(),
      } satisfies SiteRevisionDetail));
    expect((await api.listSiteRevisions('site_01')).revisions).toHaveLength(2);
    expect((await api.getSiteRevision('site_01', 1)).revision).toBe(1);

    fetchMock
      .mockResolvedValueOnce(json({
        site_id: 'site_01',
        revision: 2,
        filename: 'site_01.conf',
        sha256: `sha256:${'c'.repeat(64)}`,
        content: 'server_name shop.example;',
      }))
      .mockResolvedValueOnce(json({
        site_id: 'site_01',
        revision: 1,
        filename: 'site_01.conf',
        sha256: `sha256:${'d'.repeat(64)}`,
        content: 'server_name history.example;',
      }));
    const activeConfig = await api.getSiteNginxConfig('site_01');
    expect(activeConfig.revision).toBe(2);
    expect(activeConfig.content).toContain('shop.example');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/nginx-config');
    expect(call.init.method ?? 'GET').toBe('GET');

    const historyConfig = await api.getSiteRevisionNginxConfig('site_01', 1);
    expect(historyConfig.revision).toBe(1);
    expect(historyConfig.content).toContain('history.example');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/revisions/1/nginx-config');

    fetchMock.mockResolvedValueOnce(json({ ...siteDetail, active_revision: 3, restored_from_revision: 1 }, 200, {
      etag: '"etag-3"',
    }));
    const restored = await api.activateSiteRevision('site_01', 1, '"etag-2"');
    expect(restored.active_revision).toBe(3);
    expect(restored.restored_from_revision).toBe(1);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/revisions/1/activate');
    expect(call.init.method).toBe('POST');
    expect(new Headers(call.init.headers).get('if-match')).toBe('"etag-2"');

    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await api.deleteSite('site_01', '"etag-3"');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01');
    expect(call.init.method).toBe('DELETE');
    expect(new Headers(call.init.headers).get('if-match')).toBe('"etag-3"');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-site-token');
    await expect(api.deleteSite('site_01', 'invalid')).rejects.toThrow(/ETag/);
  });

  it('maps problem+json errors to ApiError without local fallback', async () => {
    const api = client();
    fetchMock.mockResolvedValueOnce(problem(409, 'Conflict', '保存失败，已自动恢复上一版本'));
    try {
      await api.updateSite('site_01', {
        listener_ids: siteDetail.listener_ids,
        host: siteDetail.host,
        upstream: siteDetail.upstream,
        policy: defaultPolicyDocument(),
      }, '"etag"');
      throw new Error('expected updateSite to fail');
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).problem.detail).toBe('保存失败，已自动恢复上一版本');
      expect((error as ApiError).status).toBe(409);
    }
  });
});

describe('HttpClient system, listeners, certificates, events, auth, and audit', () => {
  it('reads health, system status, deployer drift, and rules', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json({ status: 'ok', service: 'wafd', role: 'control', time: '2026-12-15T10:00:00Z' }))
      .mockResolvedValueOnce(json({
        service: 'wafd',
        role: 'control',
        version: 'dev',
        status: 'ok',
        time: '2026-12-15T10:00:00Z',
        uptime_seconds: 10,
        storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
        pack: { format_version: 2, status: 'compiler_ready' },
        deployer: { transport: 'unix', status: 'available', applying: false, drift: { state: 'in_sync', detail: '' } },
        events: { status: 'ok', detail: '' },
        publish: { status: 'automatic', applied: true, reloaded: true, detail: '' },
        auth: { enabled: false, available: true, status: 'disabled', detail: '' },
        audit: { available: true, status: 'ok', detail: '' },
        certificates: { configured: true, available: true, materialization_configured: true, status: 'ok', detail: '' },
      }))
      .mockResolvedValueOnce(json({
        transport: 'unix',
        status: 'available',
        applying: false,
        drift: {
          state: 'in_sync',
          detail: '',
          observed_config_sha256: 'a',
          observed_pack_id: 'b',
          active_apply_id: 'dep_01',
          active_config_sha256: 'a',
          active_pack_sha256: 'b',
          checked_at: '2026-12-15T10:00:00Z',
        },
      }))
      .mockResolvedValueOnce(json({ common: [], vuln: [], families: [] }));
    expect((await api.getHealth()).status).toBe('ok');
    expect((await api.getSystemStatus()).publish.status).toBe('automatic');
    expect((await api.getSystemDeployer()).drift.active_apply_id).toBe('dep_01');
    expect((await api.getRuleCatalog()).families).toEqual([]);
  });

  it('drives listener CRUD with strong ETags and explicit certificate clearing', async () => {
    const api = client();
    api.setCsrfToken('csrf-listeners');
    fetchMock
      .mockResolvedValueOnce(json([listener]))
      .mockResolvedValueOnce(json(listener, 200, { etag: '"l1"' }))
      .mockResolvedValueOnce(json(listener, 201, { etag: '"l2"' }))
      .mockResolvedValueOnce(json({ ...listener, port: 18081 }, 200, { etag: '"l3"' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    expect((await api.listListeners())[0].port).toBe(18080);
    expect((await api.getListener('listener_01')).etag).toBe('"l1"');
    expect((await api.createListener({
      bind_address: '127.0.0.1',
      port: 18080,
      protocol: 'http',
      http2: false,
    })).id).toBe('listener_01');
    const updated = await api.updateListener('listener_01', { port: 18081 }, '"l2"');
    expect(updated.port).toBe(18081);
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/listeners/listener_01');
    expect(call.init.method).toBe('PATCH');
    expect(new Headers(call.init.headers).get('if-match')).toBe('"l2"');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-listeners');
    await api.deleteListener('listener_01', '"l3"');
    call = lastCall();
    expect(call.init.method).toBe('DELETE');
    expect(new Headers(call.init.headers).get('if-match')).toBe('"l3"');

    await expect(api.updateListener('listener_01', { port: 18081 }, '')).rejects.toThrow(/强 ETag/);
    await expect(api.deleteListener('listener_01', 'invalid')).rejects.toThrow(/ETag/);
  });

  it('imports, rotates, rematerializes, and deletes certificates with optional strong ETags', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json(certificate, 201, { etag: '"c1"', location: '/api/v1/certificates/cert_01' }))
      .mockResolvedValueOnce(json({ ...certificate, common_name: 'new.example' }, 200, { etag: '"c2"' }))
      .mockResolvedValueOnce(json({ ...certificate, common_name: 'new.example' }, 200, { etag: '"c2"' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    const imported = await api.importCertificate({
      name: 'shop',
      certificate_pem: 'CERT',
      private_key_pem: 'KEY',
    });
    expect(imported.etag).toBe('"c1"');
    expect(imported.location).toBe('/api/v1/certificates/cert_01');
    const rotated = await api.rotateCertificate('cert_01', {
      certificate_pem: 'CERT2',
      private_key_pem: 'KEY2',
    }, '"c1"');
    expect(rotated.etag).toBe('"c2"');
    const remat = await api.rematerializeCertificate('cert_01', '"c2"');
    expect(remat.etag).toBe('"c2"');
    await api.deleteCertificate('cert_01', '"c2"');
    expect(fetchMock.mock.calls.at(-1)?.[1]?.method).toBe('DELETE');
  });

  it('configures and clears the external certificate API key', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json({ configured: false }))
      .mockResolvedValueOnce(json({ configured: true, updated_at: '2026-12-15T10:00:00Z' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));

    expect(await api.getCertificateAPIKey()).toEqual({ configured: false });
    const saved = await api.setCertificateAPIKey('external-key-123');
    expect(saved.configured).toBe(true);
    let call = fetchMock.mock.calls.at(-1);
    expect(call?.[0]).toBe('/api/v1/certificates/api-key');
    expect(call?.[1]?.method).toBe('PUT');
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({ api_key: 'external-key-123' });

    await api.deleteCertificateAPIKey();
    call = fetchMock.mock.calls.at(-1);
    expect(call?.[1]?.method).toBe('DELETE');
  });

  it('queries events, creates event exceptions with CSRF, and exports audit logs', async () => {
    const api = client();
    api.setCsrfToken('csrf-events');
    const event: WafEvent = {
      schema_version: 1,
      event_id: 'evt_01',
      ts: '2026-12-15T10:00:00Z',
      event_type: 'attack',
      site_id: 'site_01',
      action: 'block',
      status: 403,
    };
    fetchMock
      .mockResolvedValueOnce(json({ events: [event], has_more: false }))
      .mockResolvedValueOnce(json(event))
      .mockResolvedValueOnce(json({ ...siteDetail, active_revision: 3 }, 200, { etag: '"site-3"' }))
      .mockResolvedValueOnce(json({ ...siteDetail, active_revision: 4 }, 200, { etag: '"site-4"' }))
      .mockResolvedValueOnce(json({ audit_logs: [], has_more: false }));
    const page = await api.listSiteEvents('site_01', {
      action: 'block',
      limit: 20,
      cursor: 'cur',
    });
    expect(page.events[0].event_id).toBe('evt_01');
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/events');
    expect(call.url.searchParams.get('action')).toBe('block');
    expect(call.url.searchParams.get('limit')).toBe('20');
    expect((await api.getEvent('evt_01')).event_id).toBe('evt_01');

    const updated = await api.createEventException('site_01', 'evt_01');
    expect(updated.active_revision).toBe(3);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/events/evt_01/exception');
    expect(call.init.method).toBe('POST');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-events');
    expect(JSON.parse(String(call.init.body))).toEqual({});

    const allowlisted = await api.createEventAllowlist('site_01', 'evt_01');
    expect(allowlisted.active_revision).toBe(4);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site_01/events/evt_01/allowlist');
    expect(call.init.method).toBe('POST');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-events');
    expect(JSON.parse(String(call.init.body))).toEqual({});

    await api.listAuditLogs({ action: 'site.create', limit: 3 });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/audit-logs');
    expect(call.url.searchParams.get('action')).toBe('site.create');
    expect(call.url.searchParams.get('limit')).toBe('3');
  });

  it('lists and downloads attack-log archives and manages retention settings', async () => {
    const api = client();
    api.setCsrfToken('csrf-retention');
    const retention = {
      config: { retention_days: 30, archive_retention_days: 180 },
      source: 'config',
      has_override: false,
      baseline: { retention_days: 30, archive_retention_days: 180 },
      runtime: {
        available: true,
        retention_days: 30,
        archive_retention_days: 180,
      },
    };
    fetchMock
      .mockResolvedValueOnce(json({
        files: [{
          site_id: 'site_01',
          date: '2026-12-22',
          filename: '20261222.jsonl.zst',
          size_bytes: 123,
          modified_at: '2026-12-22T10:00:00Z',
        }],
        page: 2,
        limit: 10,
        total: 11,
        has_more: false,
      }))
      .mockResolvedValueOnce(new Response('zst-bytes', {
        status: 200,
        headers: {
          'content-type': 'application/zstd',
          'content-disposition': 'attachment; filename="20261222.jsonl.zst"',
        },
      }))
      .mockResolvedValueOnce(json(retention))
      .mockResolvedValueOnce(json({
        ...retention,
        config: { retention_days: 7, archive_retention_days: 14 },
        source: 'override',
        has_override: true,
        updated_at: '2026-12-22T12:00:00Z',
      }))
      .mockResolvedValueOnce(json(retention));

    const page = await api.listEventArchives({
      site_id: 'site_01',
      page: 2,
      limit: 10,
    });
    expect(page.files[0].filename).toBe('20261222.jsonl.zst');
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events/archives');
    expect(call.url.searchParams.get('site_id')).toBe('site_01');
    expect(call.url.searchParams.get('page')).toBe('2');
    expect(call.url.searchParams.get('limit')).toBe('10');

    const archive = await api.downloadEventArchive('site_01', '20261222.jsonl.zst');
    expect(archive.filename).toBe('20261222.jsonl.zst');
    expect(archive.contentType).toBe('application/zstd');
    expect(archive.content.size).toBeGreaterThan(0);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events/archives/site_01/20261222.jsonl.zst');

    expect((await api.getEventRetention()).config.retention_days).toBe(30);
    const updated = await api.updateEventRetention({
      retention_days: 7,
      archive_retention_days: 14,
    });
    expect(updated.source).toBe('override');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events/retention');
    expect(call.init.method).toBe('PUT');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-retention');
    expect(JSON.parse(String(call.init.body))).toEqual({
      retention_days: 7,
      archive_retention_days: 14,
    });

    const reset = await api.resetEventRetention();
    expect(reset.has_override).toBe(false);
    call = lastCall();
    expect(call.init.method).toBe('DELETE');
  });

  it('logs in, exposes CSRF token, attaches it to mutations, and clears it on logout', async () => {
    const api = client();
    const session: AuthSession = {
      auth_enabled: true,
      authenticated: true,
      actor: 'admin',
      expires_at: '2026-12-15T12:00:00Z',
      csrf_token: 'csrf-login',
    };
    fetchMock
      .mockResolvedValueOnce(json(session))
      .mockResolvedValueOnce(json([listener]))
      .mockResolvedValueOnce(json(listener, 201, { etag: '"l"' }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(json(listener, 201, { etag: '"l2"' }));
    api.setUnauthorizedHandler(vi.fn());
    const loggedIn = await api.login({ username: 'admin', password: 'pw' });
    expect(loggedIn.csrf_token).toBe('csrf-login');
    await api.listListeners();
    await api.createListener({
      bind_address: '127.0.0.1',
      port: 18080,
      protocol: 'http',
      http2: false,
    });
    expect(new Headers(lastCall().init.headers).get('x-csrf-token')).toBe('csrf-login');
    await api.logout();
    expect(lastCall().url.pathname).toBe('/api/v1/auth/logout');
    await api.createListener({
      bind_address: '127.0.0.1',
      port: 18080,
      protocol: 'http',
      http2: false,
    });
    expect(new Headers(lastCall().init.headers).get('x-csrf-token')).toBeNull();
  });
});

describe('HttpClient query encoding contract', () => {
  it('encodes event list queries with shared field order and empty-value omission', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json({ events: [], has_more: false }))
      .mockResolvedValueOnce(json({ events: [], has_more: false }));

    await api.listEvents({
      site_id: 'site 01',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'r 1',
      event_type: '',
      event_id: 'evt_1',
      stage: 'waf_vuln',
      family: 'vuln',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      cursor: 'cur/1',
      limit: 25,
    });
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events');
    expect(call.url.search).toBe(
      '?site_id=site+01&from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z'
        + '&action=block&rule_id=r+1&event_id=evt_1&stage=waf_vuln&family=vuln'
        + '&client_ip=2001%3Adb8%3A%3A1&request_id=req_1&cursor=cur%2F1&limit=25',
    );

    await api.listSiteEvents('site/01', {
      from: '2026-12-15T10:00:00Z',
      action: 'block',
      cursor: 'cur',
      limit: 20,
    });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site%2F01/events');
    expect(call.url.search).toBe(
      '?from=2026-12-15T10%3A00%3A00Z&action=block&cursor=cur&limit=20',
    );
  });

  it('exports events and queries stats with shared query encoding and response headers', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(new Response('event_id,action\nevt_1,block\n', {
        status: 200,
        headers: {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': "attachment; filename*=UTF-8''waf-events-2026.csv",
        },
      }))
      .mockResolvedValueOnce(new Response('{"event_id":"evt_1"}\n', {
        status: 200,
        headers: {
          'content-type': 'application/x-ndjson',
          'content-disposition': 'attachment; filename="site-events.jsonl"',
        },
      }))
      .mockResolvedValueOnce(json({}))
      .mockResolvedValueOnce(json({}))
      .mockResolvedValueOnce(json({}));

    const exported = await api.exportEvents('csv', {
      site_id: 'site 01',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      action: 'block',
      rule_id: 'r1',
      event_type: 'attack',
      event_id: 'evt_1',
      stage: 'waf_vuln',
      family: 'vuln',
      client_ip: '2001:db8::1',
      request_id: 'req_1',
      cursor: 'cursor_1',
      limit: 2500,
    });
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events/export');
    expect(call.url.search).toBe(
      '?site_id=site+01&from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z'
        + '&action=block&rule_id=r1&event_type=attack&event_id=evt_1&stage=waf_vuln'
        + '&family=vuln&client_ip=2001%3Adb8%3A%3A1&request_id=req_1'
        + '&cursor=cursor_1&format=csv&limit=2500',
    );
    expect(new Headers(call.init.headers).get('accept')).toBe('text/csv');
    expect(exported).toEqual({
      format: 'csv',
      content: 'event_id,action\nevt_1,block\n',
      contentType: 'text/csv; charset=utf-8',
      filename: 'waf-events-2026.csv',
    });

    const siteExported = await api.exportSiteEvents('site/01', 'jsonl', {
      action: 'block',
      cursor: 'cursor_2',
    });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site%2F01/events/export');
    expect(call.url.search).toBe('?action=block&cursor=cursor_2&format=jsonl&limit=1000');
    expect(new Headers(call.init.headers).get('accept')).toBe('application/x-ndjson');
    expect(siteExported).toEqual({
      format: 'jsonl',
      content: '{"event_id":"evt_1"}\n',
      contentType: 'application/x-ndjson',
      filename: 'site-events.jsonl',
    });

    await api.getEventStats({
      from: '2026-12-15T10:00:00Z',
      bucket: 'hour',
      to: '2026-12-15T11:00:00Z',
    });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/events/stats');
    expect(call.url.search).toBe(
      '?from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z&bucket=hour',
    );

    await api.getSiteEventStats('site/01', { bucket: 'day' });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/sites/site%2F01/events/stats');
    expect(call.url.search).toBe('?bucket=day');

    await api.getEventStats({ from: '', to: '2026-12-15T11:00:00Z' });
    call = lastCall();
    expect(call.url.search).toBe('?to=2026-12-15T11%3A00%3A00Z');
  });

  it('encodes audit list and export queries and reads export responses', async () => {
    const api = client();
    fetchMock
      .mockResolvedValueOnce(json({ audit_logs: [], has_more: false }))
      .mockResolvedValueOnce(new Response('id,action\n1,site.create\n', {
        status: 200,
        headers: { 'content-type': 'text/csv' },
      }))
      .mockResolvedValueOnce(json({ audit_logs: [], has_more: false }))
      .mockResolvedValueOnce(new Response('', {
        status: 200,
        headers: { 'content-type': 'application/x-ndjson' },
      }));

    await api.listAuditLogs({
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      cursor: 'cursor 1',
      limit: 25,
    });
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/audit-logs');
    expect(call.url.search).toBe(
      '?action=site.create&resource_type=site&actor=admin'
        + '&from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z'
        + '&cursor=cursor+1&limit=25',
    );

    const exported = await api.exportAuditLogs('csv', {
      action: 'site.create',
      resource_type: 'site',
      actor: 'admin',
      from: '2026-12-15T10:00:00Z',
      to: '2026-12-15T11:00:00Z',
      cursor: 'cursor 1',
      limit: 2500,
    });
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/audit-logs/export');
    expect(call.url.search).toBe(
      '?format=csv&action=site.create&resource_type=site&actor=admin'
        + '&from=2026-12-15T10%3A00%3A00Z&to=2026-12-15T11%3A00%3A00Z'
        + '&cursor=cursor+1&limit=2500',
    );
    expect(new Headers(call.init.headers).get('accept')).toBe('text/csv');
    expect(exported).toEqual({
      format: 'csv',
      content: 'id,action\n1,site.create\n',
      contentType: 'text/csv',
      filename: 'audit-logs.csv',
    });

    await api.listAuditLogs({ actor: '', limit: undefined });
    call = lastCall();
    expect(call.url.search).toBe('');

    const defaultExport = await api.exportAuditLogs('jsonl', {});
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/audit-logs/export');
    expect(call.url.search).toBe('?format=jsonl&limit=1000');
    expect(new Headers(call.init.headers).get('accept')).toBe('application/x-ndjson');
    expect(defaultExport.filename).toBe('audit-logs.jsonl');
  });

  it('validates export formats and limits and surfaces export read failures', async () => {
    const api = client();
    await expect(api.exportEvents('xml' as never)).rejects.toMatchObject({
      problem: {
        title: '事件导出格式无效',
        detail: '事件导出格式只支持 csv 或 jsonl。',
      },
    });
    await expect(api.exportEvents('csv', { limit: 0 })).rejects.toMatchObject({
      problem: {
        title: '导出条数无效',
        detail: '事件导出 limit 必须是 1–10000 之间的整数。',
      },
    });
    await expect(api.exportAuditLogs('xml' as never)).rejects.toMatchObject({
      problem: {
        title: '导出格式无效',
        detail: '审计导出格式只支持 csv 或 jsonl。',
      },
    });
    await expect(api.exportAuditLogs('csv', { limit: 10001 })).rejects.toMatchObject({
      problem: {
        title: '导出条数无效',
        detail: '审计导出 limit 必须是 1–10000 之间的整数。',
      },
    });
    expect(fetchMock).not.toHaveBeenCalled();

    const brokenResponse = {
      ok: true,
      status: 200,
      statusText: 'OK',
      headers: new Headers({
        'content-type': 'text/csv',
        'content-disposition': 'attachment; filename="events.csv"',
      }),
      text: () => Promise.reject(new Error('stream interrupted')),
    } as unknown as Response;
    fetchMock.mockResolvedValueOnce(brokenResponse);
    await expect(api.exportEvents('csv')).rejects.toMatchObject({
      problem: {
        title: '读取事件导出响应失败',
        detail: 'stream interrupted',
      },
    });

    const brokenAuditResponse = {
      ...brokenResponse,
      text: () => Promise.reject('not an error object'),
    } as unknown as Response;
    fetchMock.mockResolvedValueOnce(brokenAuditResponse);
    await expect(api.exportAuditLogs('csv')).rejects.toMatchObject({
      problem: {
        title: '读取审计导出响应失败',
        detail: '无法读取导出响应内容。',
      },
    });
  });
});

describe('HttpClient transport errors and session handling', () => {
  it('maps HTTP errors with Retry-After and clears auth state on protected 401s', async () => {
    const api = client();
    const unauthorized = vi.fn();
    api.setUnauthorizedHandler(unauthorized);
    api.setCsrfToken('csrf-1');

    fetchMock.mockResolvedValueOnce(
      problem(429, 'Too Many Requests', 'locked', { 'retry-after': '30' }),
    );
    try {
      await api.listSites();
      throw new Error('expected listSites to fail');
    } catch (error) {
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).status).toBe(429);
      expect((error as ApiError).retryAfter).toBe(30);
      expect((error as ApiError).problem.detail).toBe('locked');
    }

    fetchMock.mockResolvedValueOnce(problem(401, 'Unauthorized', 'session expired'));
    await expect(api.listSites()).rejects.toBeInstanceOf(ApiError);
    expect(unauthorized).toHaveBeenCalledTimes(1);

    fetchMock.mockResolvedValueOnce(json(listener, 201, { etag: '"l"' }));
    await api.createListener({
      bind_address: '127.0.0.1',
      port: 18080,
      protocol: 'http',
      http2: false,
    });
    expect(new Headers(lastCall().init.headers).get('x-csrf-token')).toBeNull();

    // Session bootstrap probes must not trigger the global unauthorized handler.
    fetchMock.mockResolvedValueOnce(problem(401, 'Unauthorized', 'bootstrap'));
    await expect(api.getAuthSession()).rejects.toBeInstanceOf(ApiError);
    expect(unauthorized).toHaveBeenCalledTimes(1);
  });
});

describe('HttpClient rule feed and offline rule catalog contract', () => {
  const feedStatus: RuleFeedStatus = {
    url: 'https://rules.example.com/api/v1/feed/latest',
    url_override: '',
    configured: true,
    has_token: true,
    token_masked: '****4321',
    token_available: true,
    public_key_configured: true,
    key_ids: ['prod-2026'],
    interval: '24h0m0s',
    allow_insecure: false,
    last_check_at: '2026-12-20T09:00:00Z',
    last_status: 'ok',
    last_error: '',
    current_sequence: 12,
    active_sequence: 12,
    current_ruleset_version: 'sha256:ruleset-12',
    source: 'feed',
    channel: 'subscription',
    last_applied_at: '2026-12-20T09:00:05Z',
    active_history_id: 'rfh_12',
    history: [{
      id: 'rfh_12',
      sequence: 12,
      ruleset_version: 'sha256:ruleset-12',
      channel: 'subscription',
      source: 'feed',
      rule_count: 1200,
      package_sha256: 'a'.repeat(64),
      applied_at: '2026-12-20T09:00:05Z',
      active: true,
    }],
  };

  const catalogSnapshot: RuleCatalogSnapshot = {
    schema_version: 1,
    rule_count: 2,
    ruleset_version: 'sha256:ruleset-imported',
    sha256: 'b'.repeat(64),
    imported: true,
    package: {
      schema_version: 1,
      rules: [],
    },
  };

  it('reads status and drives configure, token clear, check, and rollback with CSRF', async () => {
    const api = client();
    api.setCsrfToken('csrf-rule-feed');
    const checkResult: RuleFeedCheckResult = {
      changed: true,
      sequence: 13,
      ruleset_version: 'sha256:ruleset-13',
      channel: 'subscription',
      source: 'feed',
      rule_count: 1201,
      history_id: 'rfh_13',
      checked_at: '2026-12-20T10:00:00Z',
    };
    const rollbackResult: RuleFeedRollbackResult = {
      restored: {
        ...feedStatus.history[0],
        id: 'rfh_11',
        sequence: 11,
        ruleset_version: 'sha256:ruleset-11',
        active: true,
      },
      status: {
        ...feedStatus,
        active_history_id: 'rfh_11',
        current_sequence: 11,
        current_ruleset_version: 'sha256:ruleset-11',
      },
    };
    fetchMock
      .mockResolvedValueOnce(json(feedStatus))
      .mockResolvedValueOnce(json({
        ...feedStatus,
        url: 'https://override.example.com/feed',
        url_override: 'https://override.example.com/feed',
        has_token: false,
        token_masked: '',
        token_available: false,
      }))
      .mockResolvedValueOnce(json({
        ...feedStatus,
        has_token: false,
        token_masked: '',
        token_available: false,
      }))
      .mockResolvedValueOnce(json(checkResult))
      .mockResolvedValueOnce(json(rollbackResult))
      .mockResolvedValueOnce(json(rollbackResult));

    const status = await api.getRuleFeed();
    expect(status.token_masked).toBe('****4321');
    expect(status.history[0].active).toBe(true);
    let call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-feed');
    expect(call.init.method ?? 'GET').toBe('GET');

    const updated = await api.updateRuleFeed({
      url: 'https://override.example.com/feed',
      token: '',
    });
    expect(updated.has_token).toBe(false);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-feed');
    expect(call.init.method).toBe('PUT');
    expect(new Headers(call.init.headers).get('content-type')).toBe('application/json');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    expect(JSON.parse(String(call.init.body))).toEqual({
      url: 'https://override.example.com/feed',
      token: '',
    });

    const cleared = await api.clearRuleFeedToken();
    expect(cleared.has_token).toBe(false);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-feed/token');
    expect(call.init.method).toBe('DELETE');
    expect(call.init.body).toBeUndefined();
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-rule-feed');

    const checked = await api.checkRuleFeed();
    expect(checked.changed).toBe(true);
    expect(checked.sequence).toBe(13);
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-feed/check');
    expect(call.init.method).toBe('POST');
    expect(call.init.body).toBeUndefined();
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-rule-feed');

    const rolledBack = await api.rollbackRuleFeed({ history_id: 'rfh_11' });
    expect(rolledBack.restored.id).toBe('rfh_11');
    call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-feed/rollback');
    expect(call.init.method).toBe('POST');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-rule-feed');
    expect(JSON.parse(String(call.init.body))).toEqual({ history_id: 'rfh_11' });

    await api.rollbackRuleFeed({ sequence: 11 });
    expect(JSON.parse(String(lastCall().init.body))).toEqual({ sequence: 11 });
  });

  it('reads and uploads raw rule package JSON without rewriting it', async () => {
    const api = client();
    api.setCsrfToken('csrf-catalog');
    const rawPackage = '{\n  "schema_version": 1,\n  "rules": []\n}\n';
    fetchMock
      .mockResolvedValueOnce(json({ ...catalogSnapshot, imported: false, rule_count: 0 }))
      .mockResolvedValueOnce(json(catalogSnapshot));

    const before = await api.getRuleCatalogSnapshot();
    expect(before.rule_count).toBe(0);
    expect(lastCall().url.pathname).toBe('/api/v1/rule-catalog');

    const imported = await api.importRuleCatalog(rawPackage);
    expect(imported.imported).toBe(true);
    expect(imported.rule_count).toBe(2);
    const call = lastCall();
    expect(call.url.pathname).toBe('/api/v1/rule-catalog');
    expect(call.init.method).toBe('PUT');
    expect(call.init.body).toBe(rawPackage);
    expect(new Headers(call.init.headers).get('content-type')).toBe('application/json');
    expect(new Headers(call.init.headers).get('x-csrf-token')).toBe('csrf-catalog');
  });

  it('treats rule-feed 401 as a session expiry and clears the CSRF token', async () => {
    const api = client();
    const unauthorized = vi.fn();
    api.setUnauthorizedHandler(unauthorized);
    api.setCsrfToken('csrf-expiring');
    fetchMock
      .mockResolvedValueOnce(problem(401, 'Unauthorized', 'authentication required'))
      .mockResolvedValueOnce(json(feedStatus));

    await expect(api.getRuleFeed()).rejects.toMatchObject({
      name: 'ApiError',
      problem: {
        status: 401,
        detail: 'authentication required',
      },
    });
    expect(unauthorized).toHaveBeenCalledTimes(1);

    await api.updateRuleFeed({ url: 'https://rules.example.com/feed' });
    expect(new Headers(lastCall().init.headers).get('x-csrf-token')).toBeNull();
  });
});

describe('HttpClient public helpers', () => {
  it('parses Content-Disposition filenames with RFC 6266 precedence and sanitization', () => {
    expect(parseContentDispositionFilename(null, 'fallback.csv')).toBe('fallback.csv');
    expect(parseContentDispositionFilename(
      "attachment; filename=\"plain.csv\"; filename*=UTF-8''%E4%BA%8B%E4%BB%B6.csv",
      'fallback.csv',
    )).toBe('事件.csv');
    expect(parseContentDispositionFilename(
      'attachment; filename="C:\\\\temp\\\\report.csv"',
      'fallback.csv',
    )).toBe('report.csv');
    expect(parseContentDispositionFilename(
      "attachment; filename*=UTF-8''%E0%A4%A.csv",
      'fallback.csv',
    )).toBe('%E0%A4%A.csv');
    expect(parseContentDispositionFilename('attachment', 'fallback.csv')).toBe('fallback.csv');
  });

  it('parses Retry-After seconds and dates and normalizes problems', () => {
    expect(parseRetryAfter(null)).toBeNull();
    expect(parseRetryAfter('   ')).toBeNull();
    expect(parseRetryAfter('42')).toBe(42);
    expect(parseRetryAfter('invalid')).toBeNull();
    expect(parseRetryAfter(new Date(Date.now() - 5000).toUTCString())).toBe(0);
    const parsed = parseRetryAfter(new Date(Date.now() + 5000).toUTCString());
    expect(parsed).not.toBeNull();
    expect(parsed!).toBeGreaterThan(0);
    expect(parsed!).toBeLessThanOrEqual(5);

    expect(toProblem('oops')).toEqual({
      type: 'about:blank',
      title: '请求失败',
      status: 0,
      detail: 'oops',
    });
    const apiError = new ApiError({
      type: 'about:blank',
      title: 'Bad',
      status: 400,
      detail: 'bad detail',
    });
    expect(toProblem(apiError)).toBe(apiError.problem);
    expect(apiError.message).toBe('bad detail');
    expect(apiError.status).toBe(400);
  });
});
