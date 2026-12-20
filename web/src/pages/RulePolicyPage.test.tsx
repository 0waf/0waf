import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { GlobalCustomRule } from '../api/types';
import { defaultPolicyDocument } from '../lib/policy';
import { ToastProvider } from '../state/ToastContext';
import { RulePolicyPage } from './RulePolicyPage';
import { jsonResponse as json } from '../test/http';

const fetchMock = vi.fn();

const customRule: GlobalCustomRule = {
  id: 'custom.existing',
  name: '已有规则',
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
};

function rulePolicy(customRules: GlobalCustomRule[] = [customRule]) {
  return {
    schema_version: 1,
    default_policy: defaultPolicyDocument(),
    custom_rules: customRules,
  };
}

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={['/rule-policy']}>
          <RulePolicyPage />
        </MemoryRouter>
      </ToastProvider>
    </ApiProvider>,
  );
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('RulePolicyPage', () => {
  it('shows the empty-rules banner when the catalog has no vulnerability rules', async () => {
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rule-policy' && method === 'GET') {
        return json(rulePolicy([]));
      }
      if (url.pathname === '/api/v1/rules' && method === 'GET') {
        return json({ common: [], vuln: [], families: [] });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage();
    expect(await screen.findByRole('heading', { name: '防护策略' })).toBeInTheDocument();
    expect(await screen.findByText('尚未加载漏洞规则')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '前往规则更新' }))
      .toHaveAttribute('href', '/rule-feed');
  });

  it('runs an online custom-rule test through waf-eval', async () => {
    let testBody: Record<string, unknown> | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rule-policy' && method === 'GET') {
        return json(rulePolicy());
      }
      if (url.pathname === '/api/v1/rules' && method === 'GET') {
        return json({
          common: [],
          vuln: [],
          families: [{ id: 'sqli', name: 'SQL 注入' }],
        });
      }
      if (url.pathname === '/api/v1/custom-rule-test' && method === 'POST') {
        testBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json({
          rule_id: 'custom.existing',
          matched: true,
          decision: {
            ok: true,
            action: 'block',
            status: 418,
            stage: 7,
            would_block: 1,
            internal_error: 0,
            allowlisted: 0,
            bypass_mask: 0,
            rule_id: 'custom.existing',
            family: 'sqli',
            field: 'query',
            confidence: 2,
            confidence_name: 'high',
            offset: 3,
            bytes_inspected: 18,
            bytes_forwarded_before_block: 0,
            decode_path: ['url'],
          },
        });
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage();
    expect(await screen.findByRole('heading', { name: '防护策略' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: '自定义规则' }));
    expect(await screen.findByText('已有规则')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /编辑/ }));
    fireEvent.change(screen.getByLabelText(/测试请求包/), {
      target: { value: 'GET /?q=union HTTP/1.1\r\nHost: example.com\r\n\r\n' },
    });
    fireEvent.click(screen.getByRole('button', { name: '测试规则' }));
    await waitFor(() => expect(testBody).not.toBeNull());
    expect((testBody as unknown as { test_request: string }).test_request)
      .toContain('GET /?q=union HTTP/1.1');
    expect(await screen.findByText('规则命中测试请求')).toBeInTheDocument();
    expect(screen.getByText(/rule_id=custom\.existing/)).toBeInTheDocument();
  });

  it('shows all protection policy tabs and saves the global policy draft', async () => {
    let rules = [customRule];
    let defaultPutBody: Record<string, unknown> | null = null;
    let createdBody: Record<string, unknown> | null = null;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input), 'http://localhost');
      const method = init?.method ?? 'GET';
      if (url.pathname === '/api/v1/rule-policy' && method === 'GET') {
        return json(rulePolicy(rules));
      }
      if (url.pathname === '/api/v1/rules' && method === 'GET') {
        return json({
          common: [],
          vuln: [],
          families: [{ id: 'sqli', name: 'SQL 注入' }],
        });
      }
      if (url.pathname === '/api/v1/rule-policy/default' && method === 'PUT') {
        defaultPutBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return json(defaultPutBody);
      }
      if (url.pathname === '/api/v1/custom-rules' && method === 'POST') {
        createdBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        const saved = {
          ...(createdBody as unknown as GlobalCustomRule),
          id: 'custom_generated',
        };
        rules = [...rules, saved];
        return json(saved, 201);
      }
      throw new Error(`unexpected request ${method} ${url.pathname}`);
    });

    renderPage();
    expect(await screen.findByRole('heading', { name: '防护策略' })).toBeInTheDocument();
    const tabs = screen.getByRole('tablist', { name: '防护策略分区' });
    expect(within(tabs).getAllByRole('tab').map((tab) => (tab.textContent ?? '').replace('需修正', '').trim()))
      .toEqual([
        '基础防护',
        '白名单',
        '例外规则',
        '地域策略',
        'CC 限速',
        'HTTP 限制',
        '请求体检查',
        '自定义规则',
      ]);
    expect(within(tabs).getByRole('tab', { name: '基础防护' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('region', { name: '模式设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '通用漏洞防护设置' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: '漏洞规则设置' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('模式'), { target: { value: 'enforce' } });
    fireEvent.change(screen.getByLabelText('故障模式'), { target: { value: 'closed' } });
    fireEvent.change(screen.getByLabelText('通用漏洞防护档位'), { target: { value: 'high' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并生效' }));
    await waitFor(() => expect(defaultPutBody).not.toBeNull());
    const saved = defaultPutBody as unknown as {
      mode: string;
      fail_mode: string;
      allowlist: { enabled: boolean };
      http: { enabled: boolean };
      exceptions: { enabled: boolean };
      geo: { enabled: boolean };
      cc: { enabled: boolean };
      waf: { common: { block_level: string }; body: { mode: string } };
    };
    expect(saved.mode).toBe('enforce');
    expect(saved.fail_mode).toBe('closed');
    expect(saved.waf.common.block_level).toBe('high');
    expect(saved.allowlist.enabled).toBe(false);
    expect(saved.http.enabled).toBe(false);
    expect(saved.exceptions.enabled).toBe(false);
    expect(saved.geo.enabled).toBe(false);
    expect(saved.cc.enabled).toBe(false);
    expect(saved.waf.body.mode).toBe('stream');

    fireEvent.click(within(tabs).getByRole('tab', { name: '白名单' }));
    expect(screen.getByRole('region', { name: '白名单' })).toBeInTheDocument();
    fireEvent.click(within(tabs).getByRole('tab', { name: 'HTTP 限制' }));
    expect(screen.getByRole('region', { name: 'HTTP 限制' })).toBeInTheDocument();
    fireEvent.click(within(tabs).getByRole('tab', { name: '自定义规则' }));
    expect(await screen.findByText('已有规则')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /添加自定义规则/ }));
    fireEvent.change(screen.getByLabelText('显示名称'), { target: { value: '新规则' } });
    fireEvent.change(screen.getByLabelText(/匹配模式/), {
      target: { value: 'evil\\s+pattern' },
    });
    fireEvent.click(screen.getByRole('button', { name: '保存规则' }));
    await waitFor(() => expect(createdBody).not.toBeNull());
    const created = createdBody as unknown as GlobalCustomRule;
    expect(created.name).toBe('新规则');
    expect(created.patterns).toEqual(['evil\\s+pattern']);
    expect(created.status).toBe(403);
    expect(created.default_mode).toBe('observe');
  });
});
