import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { defaultPolicyDocument } from '../lib/policy';
import type {
  Certificate,
  Listener,
  RuleCatalog,
  RuleDisplayCommon,
  RuleDisplayVuln,
  SiteDetail,
  SiteRevisionList,
} from '../api/types';
import { ToastProvider } from '../state/ToastContext';
import { SiteConfigPage } from './SiteConfigPage';
import {
  jsonResponse as json,
  problemResponse as problem,
} from '../test/http';

const fetchMock = vi.fn();

const httpListener: Listener = {
  id: 'listener_http',
  bind_address: '127.0.0.1',
  port: 18080,
  protocol: 'http',
  http2: false,
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
};

const httpsListener: Listener = {
  id: 'listener_tls',
  bind_address: '127.0.0.1',
  port: 18443,
  protocol: 'https',
  http2: true,
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
};

const certificate: Certificate = {
  id: 'cert_01jshop',
  name: 'shop-cert',
  common_name: 'shop.example',
  sans: {
    dns_names: ['shop.example'],
    ip_addresses: [],
    email_addresses: [],
    uris: [],
  },
  issuer: 'CN=Test CA',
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
  certificate_path: '/var/lib/waf/certs/cert_01jshop/fullchain.pem',
  key_path: '/var/lib/waf/certs/cert_01jshop/key.pem',
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:00:00Z',
};

const commonRules: RuleDisplayCommon[] = [
  {
    id: 'sqli.union',
    name: 'SQL 注入（UNION 查询）',
    family: 'sqli',
    family_name: 'SQL 注入',
    description: '检测 UNION SELECT 注入。',
  },
  {
    id: 'xss.script',
    name: '跨站脚本（脚本标签）',
    family: 'xss',
    family_name: '跨站脚本',
    description: '检测脚本标签注入。',
  },
];

const vulnRules: RuleDisplayVuln[] = Array.from({ length: 25 }, (_, index) => {
  const number = String(index + 1).padStart(2, '0');
  const scanner = index >= 20;
  return {
    id: `vendor.rule_${number}`,
    name: `漏洞规则-${number}`,
    family: scanner ? 'scanner' : 'code_injection',
    family_name: scanner ? '扫描器' : '代码注入',
    confidence: 'high',
    fields: ['query'],
    default_enabled: true,
    pattern_preview: `pattern-${number}`,
  };
});

const globalCustomRule = {
  id: 'custom.test',
  name: '测试自定义规则',
  family: 'sqli',
  confidence: 'high',
  matcher: 'regex',
  patterns: ['union select'],
  requires: null,
  keys: [],
  fields: ['path', 'query'],
  status: 418,
  default_enabled: true,
  default_mode: 'observe',
} as const;

function rulePolicyResponse() {
  return {
    schema_version: 1,
    default_policy: defaultPolicyDocument(),
    custom_rules: [globalCustomRule],
  };
}

function ruleCatalog(
  vuln: RuleDisplayVuln[] = vulnRules,
  common: RuleDisplayCommon[] = commonRules,
): RuleCatalog {
  return {
    common,
    vuln,
    families: [
      { id: 'code_injection', name: '代码注入' },
      { id: 'scanner', name: '扫描器' },
      { id: 'sqli', name: 'SQL 注入' },
      { id: 'xss', name: '跨站脚本' },
    ],
  };
}

function makeSite(overrides: Partial<SiteDetail> = {}): SiteDetail {
  return {
    id: 'site_shop',
    name: 'shop.example',
    active_revision: 2,
    config_sha256: 'a'.repeat(64),
    mode: 'observe',
    fail_mode: 'open',
    block_level: 'medium',
    created_at: '2026-12-15T09:00:00Z',
    updated_at: '2026-12-15T10:00:00Z',
    listener_ids: ['listener_http'],
    host: 'shop.example',
    upstream: {
      algorithm: 'round_robin',
      servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
    },
    policy: defaultPolicyDocument(),
    ...overrides,
  };
}

function nginxConfigResponse(
  siteId: string,
  revision: number,
  content: string,
) {
  return {
    site_id: siteId,
    revision,
    filename: `${siteId}.conf`,
    sha256: `sha256:${'f'.repeat(64)}`,
    content,
  };
}

function renderPage(path: string) {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="/sites/new" element={<SiteConfigPage />} />
            <Route path="/sites/:siteId" element={<SiteConfigPage />} />
            <Route path="/sites" element={<div>sites list page</div>} />
            <Route path="/listeners" element={<div>listeners page</div>} />
            <Route path="/certificates" element={<div>certificates page</div>} />
          </Routes>
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.spyOn(window, 'confirm').mockReturnValue(true);
});

describe('SiteConfigPage site configuration flow', () => {
  it('creates a protected site with basic protection, vuln rules, custom config, and top save', async () => {
    let postBody: Record<string, unknown> | null = null;
    const created = makeSite({
      id: 'site_new',
      name: 'new.example',
      active_revision: 1,
      host: 'new.example',
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog());
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener, httpsListener]);
      if (url.pathname === '/api/v1/certificates') return json([certificate]);
      if (url.pathname === '/api/v1/sites' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json(created, 201, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_new' && method === 'GET') {
        return json(created, 200, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_new/revisions') {
        return json({
          site_id: 'site_new',
          active_revision: 1,
          revisions: [{
            revision: 1,
            sha256: created.config_sha256,
            created_at: created.updated_at,
          }],
        });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/new');
    expect(await screen.findByRole('heading', { name: '新建防护站点' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /基础配置/ })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByLabelText(/站点证书/)).toBeDisabled();

    fireEvent.change(await screen.findByLabelText(/站点名称/), { target: { value: 'new.example' } });
    fireEvent.change(screen.getByLabelText(/站点域名/), { target: { value: 'new.example' } });
    fireEvent.change(screen.getByLabelText(/回源 Host/), {
      target: { value: 'origin.example.test' },
    });
    fireEvent.change(screen.getByLabelText(/服务器 1 地址/), {
      target: { value: '127.0.0.1:9000' },
    });

    const siteTabs = screen.getByRole('tablist', { name: '站点配置分区' });
    expect(within(siteTabs).getAllByRole('tab').map((tab) => (tab.textContent ?? '').trim()))
      .toEqual(['基础配置', '防护策略', '拦截页面', '高级配置']);
    fireEvent.click(within(siteTabs).getByRole('tab', { name: /防护策略/ }));

    const policyTabs = await screen.findByRole('tablist', { name: '防护策略分区' });
    expect(within(policyTabs).queryByRole('tab', { name: '供应商规则' })).not.toBeInTheDocument();
    expect(within(policyTabs).getAllByRole('tab')).toHaveLength(8);
    expect(screen.getByRole('region', { name: '模式设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '通用漏洞防护设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '漏洞规则设置' })).toBeInTheDocument();

    const commonRegion = screen.getByRole('region', { name: '通用漏洞防护设置' });
    const sqliSwitch = within(commonRegion).getByRole('switch', { name: 'SQL 注入' });
    expect(sqliSwitch).toBeChecked();
    fireEvent.click(sqliSwitch);
    expect(sqliSwitch).not.toBeChecked();
    expect(within(commonRegion).getByRole('switch', { name: '跨站脚本' })).toBeChecked();

    const vulnRegion = screen.getByRole('region', { name: '漏洞规则设置' });
    const familyTabs = within(vulnRegion).getByRole('tablist', { name: '漏洞子类' });
    expect(within(familyTabs).getByRole('tab', { name: /代码注入/ }))
      .toHaveAttribute('aria-selected', 'true');
    expect(within(familyTabs).getByRole('tab', { name: /扫描器/ })).toBeInTheDocument();
    const familySwitch = within(vulnRegion).getByRole('switch', { name: '启用子类：代码注入' });
    expect(familySwitch).toBeChecked();

    const rulesSummary = within(vulnRegion).getByText(/漏洞规则（20 条/);
    const rulesDetails = rulesSummary.closest('details') as HTMLElement;
    expect(rulesDetails).not.toHaveAttribute('open');
    fireEvent.click(rulesSummary);
    expect(rulesDetails).toHaveAttribute('open');
    const firstRuleSwitch = within(vulnRegion).getByRole('switch', { name: '漏洞规则-01 启用' });
    expect(firstRuleSwitch).toBeChecked();
    fireEvent.click(firstRuleSwitch);
    expect(firstRuleSwitch).not.toBeChecked();

    fireEvent.click(within(familyTabs).getByRole('tab', { name: /扫描器/ }));
    const scannerSwitch = within(vulnRegion).getByRole('switch', { name: '启用子类：扫描器' });
    expect(scannerSwitch).toBeChecked();
    fireEvent.click(scannerSwitch);
    expect(scannerSwitch).not.toBeChecked();

    fireEvent.click(within(siteTabs).getByRole('tab', { name: /高级配置/ }));
    expect(await screen.findByRole('region', { name: '自定义配置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '站点配置文件' })).toBeInTheDocument();
    expect(screen.getByText(/站点保存并生效后/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('附加 NGINX 配置'), {
      target: { value: '  add_header X-Test 1 always;\r\n' },
    });

    const saveRegion = screen.getByRole('region', { name: '保存配置' });
    const saveButton = within(saveRegion).getByRole('button', { name: '创建并生效' });
    expect(document.querySelector('.sticky-actions')).toBeNull();
    await waitFor(() => expect(saveButton).toBeEnabled());
    fireEvent.click(saveButton);

    await waitFor(() => expect(postBody).not.toBeNull());
    const posted = postBody as unknown as {
      name: string;
      listener_ids: string[];
      host: string;
      upstream_host?: string;
      custom_config?: string;
      certificate_id?: string;
      upstream: {
        algorithm: string;
        servers: Array<{ address: string; weight: number; enabled: boolean }>;
      };
      policy: {
        schema_version: number;
        mode: string;
        waf: {
          common: { family_overrides: Record<string, boolean> };
          vuln: {
            family_overrides: Record<string, boolean>;
            rule_overrides: Record<string, boolean>;
          };
        };
      };
    };
    expect(posted).toMatchObject({
      name: 'new.example',
      listener_ids: ['listener_http'],
      host: 'new.example',
      upstream_host: 'origin.example.test',
      custom_config: 'add_header X-Test 1 always;',
      upstream: {
        algorithm: 'round_robin',
        servers: [{ address: '127.0.0.1:9000', weight: 100, enabled: true }],
      },
    });
    expect(posted.policy).toMatchObject({ schema_version: 1, mode: 'observe' });
    expect(posted.policy.waf.common.family_overrides).toEqual({ sqli: false });
    expect(posted.policy.waf.vuln.family_overrides).toEqual({ scanner: false });
    expect(posted.policy.waf.vuln.rule_overrides).toEqual({ 'vendor.rule_01': false });
    expect(posted).not.toHaveProperty('certificate_id');
    expect(posted).not.toHaveProperty('routes');
    expect(posted).not.toHaveProperty('upstream_groups');

    expect(await screen.findByRole('heading', { name: 'new.example' })).toBeInTheDocument();
    expect((await screen.findAllByText(/当前生效版本 1/)).length).toBeGreaterThan(0);
  });

  it('enables certificate selection only while an HTTPS listener is selected and clears it otherwise', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener, httpsListener]);
      if (url.pathname === '/api/v1/certificates') return json([certificate]);
      throw new Error(`unexpected request ${url.pathname}`);
    });

    renderPage('/sites/new');
    const httpsCheckbox = await screen.findByRole('checkbox', {
      name: 'HTTPS · 127.0.0.1:18443',
    });
    const httpCheckbox = screen.getByRole('checkbox', {
      name: 'HTTP · 127.0.0.1:18080',
    });
    expect(httpCheckbox).toBeChecked();
    expect(httpsCheckbox).not.toBeChecked();

    let certSelect = screen.getByLabelText(/站点证书/) as HTMLSelectElement;
    expect(certSelect).toBeDisabled();
    expect(certSelect.value).toBe('');

    fireEvent.click(httpsCheckbox);
    certSelect = await screen.findByLabelText(/站点证书/) as HTMLSelectElement;
    expect(certSelect).not.toBeDisabled();
    expect(await screen.findByText(/已选择 HTTPS 监听器，请选择证书/)).toBeInTheDocument();

    fireEvent.change(certSelect, { target: { value: certificate.id } });
    expect((screen.getByLabelText(/站点证书/) as HTMLSelectElement).value).toBe(certificate.id);
    expect(screen.queryByText(/已选择 HTTPS 监听器，请选择证书/)).not.toBeInTheDocument();

    fireEvent.click(httpsCheckbox);
    certSelect = await screen.findByLabelText(/站点证书/) as HTMLSelectElement;
    expect(certSelect).toBeDisabled();
    expect(certSelect.value).toBe('');
    expect(screen.queryByText(/只有选择 HTTPS 监听器后才能配置证书/)).not.toBeInTheDocument();

    fireEvent.click(httpsCheckbox);
    certSelect = await screen.findByLabelText(/站点证书/) as HTMLSelectElement;
    expect(certSelect).not.toBeDisabled();
    expect(certSelect.value).toBe('');
  });

  it('validates and allows clearing the optional upstream Host override', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      throw new Error(`unexpected request ${url.pathname}`);
    });

    renderPage('/sites/new');
    fireEvent.change(await screen.findByLabelText(/站点名称/), { target: { value: 'host.example' } });
    fireEvent.change(screen.getByLabelText(/站点域名/), { target: { value: 'host.example' } });
    fireEvent.change(screen.getByLabelText(/服务器 1 地址/), {
      target: { value: '127.0.0.1:9000' },
    });
    const upstreamHost = screen.getByLabelText(/回源 Host/);
    fireEvent.change(upstreamHost, { target: { value: 'bad host' } });
    expect(await screen.findByText(/回源 Host 必须是域名/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '创建并生效' })).toBeDisabled();

    fireEvent.change(upstreamHost, { target: { value: '' } });
    await waitFor(() => {
      expect(screen.queryByText(/回源 Host 必须是域名/)).not.toBeInTheDocument();
      expect(screen.getByRole('button', { name: '创建并生效' })).toBeEnabled();
    });
  });

  it('validates custom config in the advanced tab before submitting', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites/site_shop/nginx-config') {
        return json(nginxConfigResponse('site_shop', 2, 'server_name shop.example;\n'));
      }
      if (url.pathname === '/api/v1/sites/site_shop' && (url.search === '')) {
        return json(makeSite(), 200, { etag: `"${'a'.repeat(64)}"` });
      }
      if (url.pathname === '/api/v1/sites/site_shop/revisions') {
        return json({ site_id: 'site_shop', active_revision: 2, revisions: [] });
      }
      throw new Error(`unexpected request ${url.pathname}`);
    });

    renderPage('/sites/site_shop');
    expect(await screen.findByRole('heading', { name: 'shop.example' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: /高级配置/ }));
    const textarea = await screen.findByLabelText('附加 NGINX 配置');
    fireEvent.change(textarea, { target: { value: 'location /x {' } });
    expect(await screen.findByText('附加配置花括号不匹配。')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '保存并生效' })).toBeDisabled();
    expect(screen.getByRole('tab', { name: /高级配置/ })).toHaveTextContent('需修正');

    fireEvent.change(textarea, { target: { value: 'add_header X-Test 1 always;' } });
    await waitFor(() => {
      expect(screen.queryByText('附加配置花括号不匹配。')).not.toBeInTheDocument();
      expect(screen.getByRole('button', { name: '保存并生效' })).toBeEnabled();
    });
  });

  it('allows editing the site name and saves it with the configuration', async () => {
    let current = makeSite();
    let etag = `"${'a'.repeat(64)}"`;
    const putBodies: Array<Record<string, unknown>> = [];
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites/site_shop/revisions') {
        return json({
          site_id: 'site_shop',
          active_revision: current.active_revision,
          revisions: [],
        });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'GET') {
        return json(current, 200, { etag });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'PUT') {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        putBodies.push(body);
        current = makeSite({
          name: String(body.name),
          config_sha256: 'c'.repeat(64),
          updated_at: '2026-12-15T10:05:00Z',
        });
        etag = `"${current.config_sha256}"`;
        return json(current, 200, { etag });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/site_shop');
    expect(await screen.findByRole('heading', { name: 'shop.example' })).toBeInTheDocument();
    const nameInput = await screen.findByLabelText(/站点名称/) as HTMLInputElement;
    expect(nameInput).not.toBeDisabled();
    expect(nameInput.value).toBe('shop.example');

    fireEvent.change(nameInput, { target: { value: 'bad name' } });
    expect(await screen.findByText(
      '名称必须为 1-64 个字符，只允许字母、数字、-、_、.。',
    )).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '保存并生效' })).toBeDisabled();

    fireEvent.change(nameInput, { target: { value: 'renamed.example' } });
    expect(await screen.findByRole('heading', { name: 'renamed.example' })).toBeInTheDocument();
    const saveButton = screen.getByRole('button', { name: '保存并生效' });
    await waitFor(() => expect(saveButton).toBeEnabled());
    fireEvent.click(saveButton);

    await waitFor(() => expect(putBodies).toHaveLength(1));
    expect(putBodies[0].name).toBe('renamed.example');
    expect(await screen.findByText(/站点配置已保存并生效/)).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'renamed.example' })).toBeInTheDocument();
    expect(screen.getByLabelText(/站点名称/)).toHaveValue('renamed.example');
    expect(screen.getAllByText('renamed.example').length).toBeGreaterThan(0);
  });

  it('deletes an existing site from the configuration page', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites/site_shop/revisions') {
        return json({ site_id: 'site_shop', active_revision: 2, revisions: [] });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'GET') {
        return json(makeSite(), 200, { etag: `"${'a'.repeat(64)}"` });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/site_shop');
    expect(await screen.findByRole('heading', { name: 'shop.example' })).toBeInTheDocument();
    await screen.findByLabelText(/站点名称/);
    fireEvent.click(screen.getByRole('button', { name: /删除站点/ }));

    await waitFor(() => {
      expect(fetchMock.mock.calls.some(([, init]) =>
        (init as RequestInit | undefined)?.method === 'DELETE',
      )).toBe(true);
    });
    expect(confirmSpy).toHaveBeenCalled();
    const deleteCall = fetchMock.mock.calls.find(([, init]) =>
      (init as RequestInit | undefined)?.method === 'DELETE',
    );
    expect(new Headers((deleteCall?.[1] as RequestInit).headers).get('if-match'))
      .toBe(`"${'a'.repeat(64)}"`);
    expect(await screen.findByText('sites list page')).toBeInTheDocument();
    expect(await screen.findByText(/防护站点已删除/)).toBeInTheDocument();
  });

  it('saves edits with If-Match, views generated config, and rolls back from history', async () => {
    let current = makeSite();
    let nextPut: (() => Response) | null = null;
    const putCalls: Array<{ body: Record<string, unknown>; ifMatch: string | null }> = [];
    const activateCalls: Array<{ ifMatch: string | null; url: string }> = [];
    const revisions = (): SiteRevisionList => ({
      site_id: 'site_shop',
      active_revision: current.active_revision,
      revisions: [
        { revision: 1, sha256: '1'.repeat(64), created_at: '2026-12-15T09:00:00Z' },
        { revision: 2, sha256: '2'.repeat(64), created_at: '2026-12-15T10:00:00Z' },
      ],
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites/site_shop/revisions') {
        return json(revisions());
      }
      if (url.pathname === '/api/v1/sites/site_shop/nginx-config' && method === 'GET') {
        return json(nginxConfigResponse(
          'site_shop',
          current.active_revision,
          `# active revision ${current.active_revision}\nserver_name shop.example;\n`,
        ));
      }
      if (url.pathname === '/api/v1/sites/site_shop/revisions/2/nginx-config' && method === 'GET') {
        return json(nginxConfigResponse(
          'site_shop',
          2,
          '# revision 2 config\nserver_name shop.example;\n',
        ));
      }
      if (url.pathname === '/api/v1/sites/site_shop/revisions/2' && method === 'GET') {
        return json({
          site_id: 'site_shop',
          revision: 2,
          active: true,
          sha256: '2'.repeat(64),
          created_at: '2026-12-15T10:00:00Z',
          listener_ids: current.listener_ids,
          host: current.host,
          custom_config: 'add_header X-Test 1 always;',
          upstream: current.upstream,
          policy: current.policy,
        });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'GET') {
        return json(current, 200, { etag: `"${current.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_shop' && method === 'PUT') {
        putCalls.push({
          body: JSON.parse(String(init?.body)) as Record<string, unknown>,
          ifMatch: new Headers(init?.headers).get('if-match'),
        });
        if (nextPut) return nextPut();
        const body = JSON.parse(String(init?.body)) as { policy: { mode: string } };
        current = makeSite({
          active_revision: current.active_revision + 1,
          mode: body.policy.mode as 'observe' | 'enforce',
          policy: { ...current.policy, mode: body.policy.mode as 'observe' | 'enforce' },
          config_sha256: 'c'.repeat(64),
        });
        return json(current, 200, { etag: `"${current.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_shop/revisions/1/activate' && method === 'POST') {
        activateCalls.push({
          ifMatch: new Headers(init?.headers).get('if-match'),
          url: url.pathname,
        });
        current = makeSite({
          active_revision: current.active_revision + 1,
          mode: 'observe',
          policy: defaultPolicyDocument(),
          config_sha256: '1'.repeat(64),
          restored_from_revision: 1,
        });
        return json(current, 200, { etag: `"${current.config_sha256}"` });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/site_shop');
    expect(await screen.findByRole('heading', { name: 'shop.example' })).toBeInTheDocument();
    expect(screen.queryByLabelText('模式')).not.toBeInTheDocument();
    const siteTabs = screen.getByRole('tablist', { name: '站点配置分区' });
    expect(within(siteTabs).getAllByRole('tab').map((tab) => (tab.textContent ?? '').trim()))
      .toEqual(['基础配置', '防护策略', '拦截页面', '高级配置', '历史版本']);
    expect(screen.getByRole('region', { name: '保存配置' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /防护策略/ }));
    expect(await screen.findByLabelText('模式')).toBeInTheDocument();
    const policyTabs = screen.getByRole('tablist', { name: '防护策略分区' });
    expect(within(policyTabs).getByRole('tab', { name: '基础防护' }))
      .toHaveAttribute('aria-selected', 'true');
    expect(within(policyTabs).getAllByRole('tab')).toHaveLength(8);
    expect(within(policyTabs).queryByRole('tab', { name: '供应商规则' }))
      .not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: '模式设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '通用漏洞防护设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '漏洞规则设置' })).toBeInTheDocument();

    fireEvent.click(within(policyTabs).getByRole('tab', { name: '白名单' }));
    expect(screen.getByRole('region', { name: '白名单' })).toBeInTheDocument();
    expect(screen.queryByLabelText('模式')).not.toBeInTheDocument();

    fireEvent.click(within(policyTabs).getByRole('tab', { name: 'HTTP 限制' }));
    expect(screen.getByRole('region', { name: 'HTTP 限制' })).toBeInTheDocument();
    expect(screen.getByLabelText('最大 URL 长度（字节）')).toBeInTheDocument();

    fireEvent.click(within(policyTabs).getByRole('tab', { name: '自定义规则' }));
    expect(await screen.findByText('测试自定义规则')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('checkbox', { name: '引用规则 测试自定义规则' }));
    expect(screen.getByRole('checkbox', { name: '启用引用规则 测试自定义规则' })).toBeChecked();

    fireEvent.click(within(policyTabs).getByRole('tab', { name: '基础防护' }));
    expect(screen.getByLabelText('模式')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('模式'), { target: { value: 'enforce' } });
    fireEvent.click(within(policyTabs).getByRole('tab', { name: '自定义规则' }));
    fireEvent.change(screen.getByLabelText('规则模式 测试自定义规则'), {
      target: { value: 'block' },
    });
    nextPut = () => problem(409, 'Conflict', '保存失败，已自动恢复上一版本：nginx reload failed');
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));
    expect((await screen.findAllByText(/保存失败，已自动恢复上一版本/)).length).toBeGreaterThan(0);
    expect(screen.getByLabelText('规则模式 测试自定义规则')).toHaveValue('block');
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0].ifMatch).toBe(`"${'a'.repeat(64)}"`);
    expect((putCalls[0].body.policy as { mode: string }).mode).toBe('enforce');
    expect(
      (putCalls[0].body.policy as {
        waf: { vuln: { custom_rules: Array<{ rule_id: string; mode?: string }> } };
      }).waf.vuln.custom_rules,
    ).toEqual([
      expect.objectContaining({ rule_id: 'custom.test', mode: 'block' }),
    ]);

    nextPut = null;
    const retryButton = screen.getByRole('button', { name: '保存并生效' });
    await waitFor(() => expect(retryButton).toBeEnabled());
    fireEvent.click(retryButton);
    expect((await screen.findAllByText(/当前生效版本 3/)).length).toBeGreaterThan(0);
    fireEvent.click(within(policyTabs).getByRole('tab', { name: '基础防护' }));
    expect(screen.getByLabelText('模式')).toHaveValue('enforce');
    expect(putCalls).toHaveLength(2);

    fireEvent.click(screen.getByRole('tab', { name: /高级配置/ }));
    const activeConfig = await screen.findByLabelText('站点 Nginx 配置');
    expect(activeConfig).toHaveTextContent('# active revision 3');
    expect(screen.getByText('sites/site_shop.conf')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: '历史版本' }));
    const history = (await screen.findByRole('heading', { name: '配置版本' }))
      .closest('section') as HTMLElement;
    const versionTwo = within(history).getByText('版本 2').closest('div')
      ?.parentElement as HTMLElement;
    fireEvent.click(within(versionTwo).getByRole('button', { name: /查看/ }));
    expect(await within(history).findByText(/1 个监听器/)).toBeInTheDocument();
    expect(within(history).getByText('shop.example')).toBeInTheDocument();
    expect(within(history).getByText('已配置')).toBeInTheDocument();
    fireEvent.click(within(history).getByRole('button', { name: '查看 Nginx 配置' }));
    const revisionConfig = await within(history)
      .findByLabelText('版本 2 的 Nginx 配置');
    expect(revisionConfig).toHaveTextContent('# revision 2 config');
    expect(within(history).getByRole('button', { name: '收起 Nginx 配置' })).toBeInTheDocument();

    const versionOne = within(history).getByText('版本 1').closest('div')
      ?.parentElement as HTMLElement;
    fireEvent.click(within(versionOne).getByRole('button', { name: /恢复并生效/ }));

    await waitFor(() => expect(activateCalls).toHaveLength(1));
    expect(activateCalls[0].ifMatch).toBe(`"${'c'.repeat(64)}"`);
    fireEvent.click(screen.getByRole('tab', { name: /防护策略/ }));
    expect(screen.getByLabelText('模式')).toHaveValue('observe');
  });

  it('allows creating a site before any listener exists', async () => {
    let postBody: Record<string, unknown> | null = null;
    const created = makeSite({
      id: 'site_unbound',
      name: 'pending.example',
      host: 'pending.example',
      listener_ids: [],
      active_revision: 1,
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json(created, 201, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_unbound' && method === 'GET') {
        return json(created, 200, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_unbound/revisions') {
        return json({
          site_id: 'site_unbound',
          active_revision: 1,
          revisions: [{
            revision: 1,
            sha256: created.config_sha256,
            created_at: created.updated_at,
          }],
        });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/new');
    expect(await screen.findByRole('heading', { name: '新建防护站点' })).toBeInTheDocument();
    expect(await screen.findByText(/还没有监听器/)).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/站点名称/), {
      target: { value: 'pending.example' },
    });
    fireEvent.change(screen.getByLabelText(/站点域名/), {
      target: { value: 'pending.example' },
    });
    fireEvent.change(screen.getByLabelText(/服务器 1 地址/), {
      target: { value: '127.0.0.1:9000' },
    });

    const saveButton = screen.getByRole('button', { name: '创建并生效' });
    await waitFor(() => expect(saveButton).toBeEnabled());
    fireEvent.click(saveButton);
    await waitFor(() => expect(postBody).not.toBeNull());
    expect(postBody).toMatchObject({
      name: 'pending.example',
      host: 'pending.example',
      listener_ids: [],
    });
    expect(postBody).not.toHaveProperty('certificate_id');
    expect(await screen.findByRole('heading', { name: 'pending.example' })).toBeInTheDocument();
    expect((await screen.findAllByText(/当前生效版本 1/)).length).toBeGreaterThan(0);
  });

  it('initializes a new site from the global default protection policy', async () => {
    const globalPolicy = defaultPolicyDocument();
    globalPolicy.mode = 'enforce';
    globalPolicy.fail_mode = 'closed';
    globalPolicy.allowlist.enabled = true;
    globalPolicy.allowlist.rules = [{
      id: 'allow-global',
      cidr: '10.0.0.0/8',
      path: { type: 'any' },
      methods: [],
      expires_at: null,
      bypass_mask: 0,
      enabled: true,
    }];
    globalPolicy.http.enabled = true;
    globalPolicy.http.max_url_bytes = 4096;
    globalPolicy.waf.body.mode = 'header_only';

    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const url = new URL(String(input), 'http://localhost');
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') {
        return json({ schema_version: 1, default_policy: globalPolicy, custom_rules: [] });
      }
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      throw new Error(`unexpected request ${url.pathname}`);
    });

    renderPage('/sites/new');
    expect(await screen.findByRole('heading', { name: '新建防护站点' })).toBeInTheDocument();
    const siteTabs = await screen.findByRole('tablist', { name: '站点配置分区' });
    fireEvent.click(within(siteTabs).getByRole('tab', { name: /防护策略/ }));
    const policyTabs = await screen.findByRole('tablist', { name: '防护策略分区' });
    expect(await screen.findByLabelText('模式')).toHaveValue('enforce');
    expect(screen.getByLabelText('故障模式')).toHaveValue('closed');

    fireEvent.click(within(policyTabs).getByRole('tab', { name: '白名单' }));
    expect(screen.getByRole('switch', { name: '启用白名单' })).toBeChecked();
    expect(screen.getByDisplayValue('10.0.0.0/8')).toBeInTheDocument();

    fireEvent.click(within(policyTabs).getByRole('tab', { name: 'HTTP 限制' }));
    expect(screen.getByLabelText('最大 URL 长度（字节）')).toHaveValue(4096);

    fireEvent.click(within(policyTabs).getByRole('tab', { name: '请求体检查' }));
    expect(screen.getByLabelText('请求体检查模式')).toHaveValue('header_only');
  });

  it('configures HTTPS upstream SSL options and submits normalized values', async () => {
    let postBody: Record<string, unknown> | null = null;
    const created = makeSite({
      id: 'site_tls_origin',
      name: 'tls-origin.example',
      host: 'tls-origin.example',
      active_revision: 1,
      upstream: {
        algorithm: 'round_robin',
        servers: [{ address: '127.0.0.1:9443', weight: 100, enabled: true }],
      },
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json(created, 201, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_tls_origin' && method === 'GET') {
        return json(created, 200, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_tls_origin/revisions') {
        return json({
          site_id: 'site_tls_origin',
          active_revision: 1,
          revisions: [{
            revision: 1,
            sha256: created.config_sha256,
            created_at: created.updated_at,
          }],
        });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/new');
    expect(await screen.findByRole('heading', { name: '新建防护站点' })).toBeInTheDocument();
    fireEvent.change(await screen.findByLabelText(/站点名称/), {
      target: { value: 'tls-origin.example' },
    });
    fireEvent.change(screen.getByLabelText(/站点域名/), {
      target: { value: 'tls-origin.example' },
    });
    fireEvent.change(screen.getByLabelText(/服务器 1 地址/), {
      target: { value: '127.0.0.1:9443' },
    });

    expect(screen.queryByRole('switch', { name: '校验上游证书' })).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('回源协议'), { target: { value: 'https' } });
    expect(screen.getByRole('switch', { name: 'SSL Server Name（SNI）' })).toBeChecked();
    const verifySwitch = screen.getByRole('switch', { name: '校验上游证书' });
    expect(verifySwitch).toBeChecked();
    fireEvent.click(verifySwitch);

    const sslName = screen.getByLabelText(/SSL Name（proxy_ssl_name/);
    fireEvent.change(sslName, { target: { value: 'origin.example:443' } });
    expect(await screen.findByText('SSL Name 必须是域名或 IP，不能包含端口。')).toBeInTheDocument();
    fireEvent.change(sslName, { target: { value: 'Origin.Example.' } });
    await waitFor(() => {
      expect(screen.queryByText('SSL Name 必须是域名或 IP，不能包含端口。')).not.toBeInTheDocument();
    });

    const saveButton = screen.getByRole('button', { name: '创建并生效' });
    await waitFor(() => expect(saveButton).toBeEnabled());
    fireEvent.click(saveButton);
    await waitFor(() => expect(postBody).not.toBeNull());
    expect((postBody as unknown as {
      upstream: {
        protocol: string;
        proxy_ssl_server_name: boolean;
        proxy_ssl_verify: boolean;
        proxy_ssl_name: string;
      };
    }).upstream).toMatchObject({
      protocol: 'https',
      proxy_ssl_server_name: true,
      proxy_ssl_verify: false,
      proxy_ssl_name: 'origin.example',
    });
  });

  it('configures upstream request headers and client_max_body_size', async () => {
    let postBody: Record<string, unknown> | null = null;
    const created = makeSite({
      id: 'site_options',
      name: 'options.example',
      host: 'options.example',
      active_revision: 1,
      request_headers: [
        { name: 'X-Real-IP', value: '$remote_addr' },
        { name: 'X-Forwarded-For', value: '$remote_addr' },
        { name: 'X-Forwarded-Proto', value: '$scheme' },
        { name: 'X-Custom', value: 'hello world' },
      ],
      client_max_body_size: 0,
    });
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rules') return json(ruleCatalog([]));
      if (url.pathname === '/api/v1/rule-policy') return json(rulePolicyResponse());
      if (url.pathname === '/api/v1/listeners') return json([httpListener]);
      if (url.pathname === '/api/v1/certificates') return json([]);
      if (url.pathname === '/api/v1/sites' && method === 'POST') {
        postBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json(created, 201, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_options' && method === 'GET') {
        return json(created, 200, { etag: `"${created.config_sha256}"` });
      }
      if (url.pathname === '/api/v1/sites/site_options/revisions') {
        return json({
          site_id: 'site_options',
          active_revision: 1,
          revisions: [{
            revision: 1,
            sha256: created.config_sha256,
            created_at: created.updated_at,
          }],
        });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage('/sites/new');
    expect(await screen.findByRole('heading', { name: '新建防护站点' })).toBeInTheDocument();
    fireEvent.change(await screen.findByLabelText(/站点名称/), {
      target: { value: 'options.example' },
    });
    fireEvent.change(screen.getByLabelText(/站点域名/), {
      target: { value: 'options.example' },
    });
    fireEvent.change(screen.getByLabelText(/服务器 1 地址/), {
      target: { value: '127.0.0.1:9000' },
    });

    expect(screen.getByLabelText('请求头 1 名称')).toHaveValue('X-Real-IP');
    expect(screen.getByLabelText('请求头 1 值')).toHaveValue('$remote_addr');
    expect(screen.getByLabelText('客户端请求体上限（字节，0 为不限制）'))
      .toHaveValue(16777216);
    fireEvent.change(screen.getByLabelText('客户端请求体上限（字节，0 为不限制）'), {
      target: { value: '0' },
    });

    fireEvent.change(screen.getByLabelText('请求头 1 名称'), {
      target: { value: 'Host' },
    });
    expect(await screen.findByText('该请求头为系统保留，不能覆盖。')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '创建并生效' })).toBeDisabled();
    fireEvent.change(screen.getByLabelText('请求头 1 名称'), {
      target: { value: 'X-Real-IP' },
    });

    fireEvent.click(screen.getByRole('button', { name: '添加请求头' }));
    fireEvent.change(screen.getByLabelText('请求头 4 名称'), {
      target: { value: 'X-Custom' },
    });
    fireEvent.change(screen.getByLabelText('请求头 4 值'), {
      target: { value: 'hello world' },
    });

    const saveButton = screen.getByRole('button', { name: '创建并生效' });
    await waitFor(() => expect(saveButton).toBeEnabled());
    fireEvent.click(saveButton);
    await waitFor(() => expect(postBody).not.toBeNull());
    expect(postBody).toMatchObject({
      request_headers: [
        { name: 'X-Real-IP', value: '$remote_addr' },
        { name: 'X-Forwarded-For', value: '$remote_addr' },
        { name: 'X-Forwarded-Proto', value: '$scheme' },
        { name: 'X-Custom', value: 'hello world' },
      ],
      client_max_body_size: 0,
    });
  });
});
