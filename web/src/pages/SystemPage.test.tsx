import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import { SystemPage } from './SystemPage';
import {
  jsonResponse as json,
  problemResponse as problem,
} from '../test/http';

const fetchMock = vi.fn();

function renderPage() {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  return render(
    <ApiProvider client={client}>
      <MemoryRouter>
        <SystemPage />
      </MemoryRouter>
    </ApiProvider>,
  );
}

function primaryText(root: HTMLElement): string {
  const clone = root.cloneNode(true) as HTMLElement;
  clone.querySelectorAll('details.advanced-details').forEach((element) => element.remove());
  return clone.textContent ?? '';
}

function advancedText(root: HTMLElement): string {
  return Array.from(root.querySelectorAll('details.advanced-details'))
    .map((element) => element.textContent ?? '')
    .join(' ');
}

function panelFor(heading: string): HTMLElement {
  return screen.getByRole('heading', { name: heading }).closest('section') as HTMLElement;
}

function kvRow(container: HTMLElement, label: string): HTMLElement {
  return within(container).getByText(label, { selector: 'dt' }).parentElement as HTMLElement;
}

const health = {
  status: 'ok',
  service: 'wafd',
  role: 'control',
  time: '2026-12-15T09:00:00Z',
};

function baseSystemStatus(overrides: Record<string, unknown> = {}) {
  return {
    service: 'wafd',
    role: 'control',
    version: 'dev',
    status: 'ok',
    time: '2026-12-15T09:00:00Z',
    uptime_seconds: 42,
    storage: { driver: 'sqlite', status: 'ok', journal_mode: 'wal' },
    pack: { format_version: 2, status: 'compiler_ready' },
    deployer: {
      transport: 'unix',
      status: 'available',
      applying: false,
      detail: 'local deployer socket is reachable',
    },
    events: { status: 'ok', detail: 'read-only event queries are available' },
    syslog: {
      status: 'disabled',
      detail: '日志外发未启用',
      configured: false,
      enabled: false,
      connected: false,
      has_override: false,
      dropped: 0,
    },
    publish: {
      status: 'automatic',
      artifacts_root: '/srv/waf/artifacts',
      applied: true,
      reloaded: true,
      detail: '保存监听器或站点配置后立即校验、reload 并确认生效',
    },
    ...overrides,
  };
}

const ACTIVE_CONFIG_HASH = `sha256:${'1'.repeat(64)}`;
const ACTIVE_PACK_HASH = `sha256:${'2'.repeat(64)}`;
const OTHER_CONFIG_HASH = `sha256:${'3'.repeat(64)}`;
const OTHER_PACK_HASH = `sha256:${'4'.repeat(64)}`;

function baseDeployerDrift(overrides: Record<string, unknown> = {}) {
  return {
    state: 'in_sync',
    detail: 'observed runtime config and pack match active apply dep_active_1',
    observed_config_sha256: ACTIVE_CONFIG_HASH,
    observed_pack_id: ACTIVE_PACK_HASH,
    active_apply_id: 'dep_active_1',
    active_config_sha256: ACTIVE_CONFIG_HASH,
    active_pack_sha256: ACTIVE_PACK_HASH,
    checked_at: '2026-12-15T09:30:00Z',
    ...overrides,
  };
}

function baseDeployerDetail(
  overrides: Record<string, unknown> = {},
  driftOverrides: Record<string, unknown> = {},
) {
  return {
    transport: 'unix',
    status: 'available',
    applying: false,
    detail: 'local deployer socket is reachable',
    drift: baseDeployerDrift(driftOverrides),
    ...overrides,
  };
}

function mockSystemFetch(options: {
  status?: Record<string, unknown>;
  deployer?: () => Response | Promise<Response>;
} = {}) {
  fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/healthz') return json(health);
    if (url === '/api/v1/system/status') return json(baseSystemStatus(options.status));
    if (url === '/api/v1/system/deployer') {
      return options.deployer ? options.deployer() : json(baseDeployerDetail());
    }
    throw new Error(`unexpected request ${url}`);
  });
}

async function deployerPanel(): Promise<HTMLElement> {
  const heading = await screen.findByRole('heading', { name: '本地部署器' });
  return heading.closest('section') as HTMLElement;
}

beforeEach(() => {
  fetchMock.mockReset();
});

describe('SystemPage core status', () => {
  it('renders human service, storage, rule, event, and publish status with technical details collapsed', async () => {
    mockSystemFetch();
    const { container } = renderPage();

    const healthPanel = (await screen.findByRole('heading', { name: '服务健康' })).closest('section') as HTMLElement;
    expect(await within(healthPanel).findByText('正常')).toBeInTheDocument();
    expect(kvRow(healthPanel, '运行时长')).toHaveTextContent('0 分钟');
    expect(kvRow(healthPanel, '版本')).toHaveTextContent('dev');

    const storagePanel = panelFor('控制存储');
    await within(storagePanel).findByText('正常');
    expect(kvRow(storagePanel, '存储状态')).toHaveTextContent('正常');
    const packPanel = panelFor('规则数据');
    await within(packPanel).findByText('已就绪');
    expect(kvRow(packPanel, '数据状态')).toHaveTextContent('已就绪');

    const eventsPanel = panelFor('事件服务');
    await within(eventsPanel).findByText('正常');
    expect(kvRow(eventsPanel, '服务状态')).toHaveTextContent('正常');
    expect(within(eventsPanel).getByRole('link', { name: '查看攻击日志' })).toHaveAttribute('href', '/events');

    const publishPanel = panelFor('配置生效');
    await within(publishPanel).findByText('自动生效');
    expect(kvRow(publishPanel, '生效方式状态')).toHaveTextContent('自动生效');
    expect(kvRow(publishPanel, '生效方式')).toHaveTextContent('保存监听器或站点配置后立即校验并生效');
    expect(within(publishPanel).getByRole('link', { name: '管理防护站点' })).toHaveAttribute('href', '/sites');

    const primary = primaryText(container);
    for (const forbidden of [
      '/api/v1',
      '/healthz',
      'GET ',
      'automatic',
      'compiler_ready',
      'journal_mode',
      'sqlite',
      'transport',
      'unix',
      'true',
      'false',
      '真实 API',
      'mock',
    ]) {
      expect(primary).not.toContain(forbidden);
    }
    const advanced = advancedText(container);
    expect(advanced).toContain('/srv/waf/artifacts');
    expect(advanced).toContain('automatic');
    expect(advanced).toContain('wal');
    expect(advanced).toContain('sqlite');
    expect(advanced).toContain('compiler_ready');
  });

  it('renders the syslog forwarding summary and links to its configuration page', async () => {
    mockSystemFetch({
      status: {
        syslog: {
          status: 'ok',
          detail: '已连接 syslog 目标',
          configured: true,
          enabled: true,
          connected: true,
          has_override: true,
          dropped: 3,
        },
      },
    });
    renderPage();

    const panel = await screen.findByRole('heading', { name: '日志外发' });
    const section = panel.closest('section') as HTMLElement;
    await within(section).findByText('正常');
    expect(kvRow(section, '运行状态')).toHaveTextContent('正常');
    expect(kvRow(section, '来源开关')).toHaveTextContent('已启用');
    expect(kvRow(section, '配置来源')).toHaveTextContent('UI 覆盖');
    expect(within(section).getByRole('link', { name: '配置日志外发' }))
      .toHaveAttribute('href', '/syslog');
    const advanced = advancedText(section);
    expect(advanced).toContain('已连接 syslog 目标');
    expect(advanced).toContain('3');
  });

  it('renders unavailable events status without claiming event queries are available', async () => {
    mockSystemFetch({
      status: {
        events: {
          status: 'unavailable',
          detail: 'event database is not configured; event query endpoints are unavailable',
        },
      },
    });
    const { container } = renderPage();

    const eventsPanel = panelFor('事件服务');
    await within(eventsPanel).findByText('不可用');
    expect(kvRow(eventsPanel, '服务状态')).toHaveTextContent('不可用');
    expect(within(eventsPanel).queryByRole('link', { name: '查看攻击日志' })).not.toBeInTheDocument();
    expect(within(eventsPanel).getByText('事件查询当前不可用，请稍后重试。')).toBeInTheDocument();
    expect(primaryText(container)).not.toMatch(/event database|endpoints/);
    expect(advancedText(eventsPanel)).toContain('event database is not configured');
  });
});

describe('SystemPage certificates, auth, and audit status', () => {
  it('renders auth protection, audit service, and certificate service in plain Chinese', async () => {
    mockSystemFetch({
      status: {
        auth: {
          enabled: true,
          available: true,
          status: 'enabled',
          detail: 'single-admin session, cookie, and CSRF protection are enabled',
        },
        audit: {
          available: true,
          status: 'ok',
          detail: 'append-only audit logging is available',
        },
        certificates: {
          configured: true,
          available: true,
          materialization_configured: true,
          status: 'ok',
          detail: 'certificate encryption and materialization are configured',
        },
      },
    });
    const { container } = renderPage();

    const authPanel = (await screen.findByRole('heading', { name: '认证保护' })).closest('section') as HTMLElement;
    expect(kvRow(authPanel, '保护状态')).toHaveTextContent('正常');
    expect(kvRow(authPanel, '登录保护')).toHaveTextContent('已启用');

    const auditPanel = panelFor('审计服务');
    expect(kvRow(auditPanel, '服务状态')).toHaveTextContent('正常');
    expect(kvRow(auditPanel, '记录写入')).toHaveTextContent('可用');
    expect(within(auditPanel).getByRole('link', { name: '打开审计日志' })).toHaveAttribute('href', '/audit');

    const certificatesPanel = panelFor('证书服务');
    expect(kvRow(certificatesPanel, '服务状态')).toHaveTextContent('正常');
    expect(kvRow(certificatesPanel, '证书导入')).toHaveTextContent('可用');
    expect(kvRow(certificatesPanel, '证书文件生成')).toHaveTextContent('已配置');
    expect(within(certificatesPanel).getByRole('link', { name: '打开证书管理' }))
      .toHaveAttribute('href', '/certificates');

    expect(primaryText(container)).not.toMatch(/single-admin|append-only|CSRF|materialization|configured|available/);
    expect(advancedText(container)).toContain('single-admin session');
    expect(advancedText(container)).toContain('append-only audit logging');
  });

  it('renders unavailable auth, audit, and certificate services without claiming availability', async () => {
    mockSystemFetch({
      status: {
        status: 'degraded',
        auth: {
          enabled: true,
          available: false,
          status: 'unavailable',
          detail: 'authentication is enabled but the configured password hash is unavailable',
        },
        audit: {
          available: false,
          status: 'unavailable',
          detail: 'append-only audit logging is unavailable',
        },
        certificates: {
          configured: false,
          available: false,
          materialization_configured: false,
          status: 'unconfigured',
          detail: 'certificate encryption master key is not configured',
        },
      },
    });
    const { container } = renderPage();

    const authPanel = (await screen.findByRole('heading', { name: '认证保护' })).closest('section') as HTMLElement;
    expect(kvRow(authPanel, '保护状态')).toHaveTextContent('不可用');
    expect(within(authPanel).getByText('登录保护当前不可用，请检查服务配置。')).toBeInTheDocument();

    const auditPanel = panelFor('审计服务');
    expect(kvRow(auditPanel, '服务状态')).toHaveTextContent('不可用');
    expect(within(auditPanel).queryByRole('link', { name: '打开审计日志' })).not.toBeInTheDocument();
    expect(within(auditPanel).getByText('审计服务当前不可用，请稍后重试。')).toBeInTheDocument();

    const certificatesPanel = panelFor('证书服务');
    expect(kvRow(certificatesPanel, '服务状态')).toHaveTextContent('不可用');
    expect(kvRow(certificatesPanel, '证书导入')).toHaveTextContent('不可用');
    expect(kvRow(certificatesPanel, '证书文件生成')).toHaveTextContent('未配置');
    expect(within(certificatesPanel).queryByRole('link', { name: '打开证书管理' })).not.toBeInTheDocument();
    expect(within(certificatesPanel).getByText('证书服务当前不可用，请稍后重试。')).toBeInTheDocument();

    expect(primaryText(container)).not.toMatch(/HTTP 503|不会回退到模拟数据/);
    expect(advancedText(certificatesPanel)).toContain('certificate encryption master key is not configured');
  });

  it('does not infer auth, audit, or certificate state when the status fields are missing', async () => {
    mockSystemFetch();
    renderPage();

    const authPanel = (await screen.findByRole('heading', { name: '认证保护' })).closest('section') as HTMLElement;
    const auditPanel = panelFor('审计服务');
    const certificatesPanel = panelFor('证书服务');
    expect(within(authPanel).getByText('服务未提供认证状态。')).toBeInTheDocument();
    expect(within(auditPanel).getByText('服务未提供审计服务状态。')).toBeInTheDocument();
    expect(within(certificatesPanel).getByText('服务未提供证书服务状态。')).toBeInTheDocument();
    expect(within(authPanel).queryByRole('link')).not.toBeInTheDocument();
    expect(within(auditPanel).queryByRole('link', { name: '打开审计日志' })).not.toBeInTheDocument();
    expect(within(certificatesPanel).queryByRole('link', { name: '打开证书管理' })).not.toBeInTheDocument();
  });
});

describe('SystemPage deployer and drift', () => {
  it('renders deployer status and in_sync drift with raw values only in technical details', async () => {
    mockSystemFetch();
    const { container } = renderPage();

    const panel = await deployerPanel();
    expect(kvRow(panel, '部署器状态')).toHaveTextContent('可用');
    expect(kvRow(panel, '正在应用')).toHaveTextContent('否');
    expect(await within(panel).findByText('已同步')).toBeInTheDocument();
    expect(kvRow(panel, '原因')).toHaveTextContent('—');
    expect(kvRow(panel, '说明')).toHaveTextContent('运行状态与当前生效配置一致。');
    expect(kvRow(panel, '检查时间')).toHaveTextContent('2026');

    const primary = primaryText(container);
    for (const forbidden of [
      'in_sync',
      'dep_active_1',
      ACTIVE_CONFIG_HASH,
      ACTIVE_PACK_HASH,
      'observed runtime config',
      'unix',
      'local deployer socket',
    ]) {
      expect(primary).not.toContain(forbidden);
    }
    const advanced = advancedText(panel);
    expect(advanced).toContain('dep_active_1');
    expect(advanced).toContain(ACTIVE_CONFIG_HASH);
    expect(advanced).toContain(ACTIVE_PACK_HASH);
    expect(advanced).toContain('unix');
    expect(advanced).toContain('observed runtime config');
    expect(within(panel).getByText('dep_active_1')).toBeInTheDocument();
    expect(within(panel).queryByRole('link', { name: /dep_/ })).not.toBeInTheDocument();
  });

  it.each([
    {
      name: 'config mismatch',
      reason: 'config_mismatch',
      reasonLabel: '运行配置与生效配置不一致',
      detail: `observed config "${OTHER_CONFIG_HASH}" differs from active apply dep_drift config "${ACTIVE_CONFIG_HASH}"`,
      observedConfig: OTHER_CONFIG_HASH,
      observedPack: ACTIVE_PACK_HASH,
    },
    {
      name: 'pack mismatch',
      reason: 'pack_mismatch',
      reasonLabel: '规则数据与生效配置不一致',
      detail: `observed pack "${OTHER_PACK_HASH}" differs from active apply dep_drift pack "${ACTIVE_PACK_HASH}"`,
      observedConfig: ACTIVE_CONFIG_HASH,
      observedPack: OTHER_PACK_HASH,
    },
    {
      name: 'config and pack mismatch',
      reason: 'config_and_pack_mismatch',
      reasonLabel: '运行配置与规则数据均不一致',
      detail: `observed config "${OTHER_CONFIG_HASH}" and pack "${OTHER_PACK_HASH}" differ from active apply dep_drift`,
      observedConfig: OTHER_CONFIG_HASH,
      observedPack: OTHER_PACK_HASH,
    },
  ])('renders drifted state for $name without claiming in_sync', async (testCase) => {
    mockSystemFetch({
      deployer: () => json(baseDeployerDetail({}, {
        state: 'drifted',
        reason: testCase.reason,
        detail: testCase.detail,
        active_apply_id: 'dep_drift',
        observed_config_sha256: testCase.observedConfig,
        observed_pack_id: testCase.observedPack,
      })),
    });
    const { container } = renderPage();

    const panel = await deployerPanel();
    const stateTag = await within(panel).findByText('有差异');
    expect(stateTag).toHaveClass('tag', 'tag-danger');
    expect(kvRow(panel, '原因')).toHaveTextContent(testCase.reasonLabel);
    expect(within(panel).getByText(/此检查不会自动覆盖现有配置/)).toBeInTheDocument();
    expect(primaryText(container)).not.toContain('in_sync');
    expect(primaryText(container)).not.toContain('drifted');
    expect(primaryText(container)).not.toContain(testCase.reason);
    expect(primaryText(container)).not.toContain('dep_drift');

    const advanced = advancedText(panel);
    expect(advanced).toContain(testCase.reason);
    expect(advanced).toContain('dep_drift');
    expect(advanced).toContain(testCase.observedConfig);
    expect(advanced).toContain(testCase.observedPack);
    expect(within(panel).getByText('dep_drift')).toBeInTheDocument();
    expect(within(panel).queryByRole('link', { name: /dep_/ })).not.toBeInTheDocument();
  });

  it('renders propagating drift with an info tone and empty observed hashes', async () => {
    mockSystemFetch({
      deployer: () => json(baseDeployerDetail({ applying: true }, {
        state: 'propagating',
        reason: 'deployer_applying',
        detail: 'local deployer is applying a deployment; runtime state is propagating',
        observed_config_sha256: '',
        observed_pack_id: '',
      })),
    });
    const { container } = renderPage();

    const panel = await deployerPanel();
    const stateTag = await within(panel).findByText('同步中');
    expect(stateTag).toHaveClass('tag', 'tag-info');
    expect(kvRow(panel, '原因')).toHaveTextContent('正在应用配置');
    expect(kvRow(panel, '说明')).toHaveTextContent('正在应用最新配置，完成前暂不确认同步状态。');
    expect(primaryText(container)).not.toContain('propagating');
    expect(primaryText(container)).not.toContain('deployer_applying');
    expect(advancedText(panel)).toContain('deployer_applying');
    expect(advancedText(panel)).toContain('runtime state is propagating');
  });

  it('renders unknown drift honestly without claiming in_sync', async () => {
    mockSystemFetch({
      deployer: () => json({
        transport: 'unix',
        status: 'unavailable',
        applying: false,
        drift: baseDeployerDrift({
          state: 'unknown',
          reason: 'status_unconfigured',
          detail: 'NGINX status reader is not configured (deployer.status_url is empty); runtime drift is unknown',
          observed_config_sha256: '',
          observed_pack_id: '',
          active_apply_id: 'dep_active_unknown',
          checked_at: '2026-12-15T10:00:00Z',
        }),
      }),
    });
    const { container } = renderPage();

    const panel = await deployerPanel();
    const stateTag = await within(panel).findByText('未知');
    expect(stateTag).toHaveClass('tag', 'tag-warn');
    expect(kvRow(panel, '原因')).toHaveTextContent('尚未配置运行状态读取');
    expect(within(panel).getByText(/请稍后刷新查看/)).toBeInTheDocument();
    expect(primaryText(container)).not.toContain('status_unconfigured');
    expect(primaryText(container)).not.toContain('dep_active_unknown');
    expect(primaryText(container)).not.toContain('in_sync');
    const advanced = advancedText(panel);
    expect(advanced).toContain('status_unconfigured');
    expect(advanced).toContain('dep_active_unknown');
    expect(within(panel).getByText('dep_active_unknown')).toBeInTheDocument();
    expect(within(panel).queryByRole('link', { name: /dep_/ })).not.toBeInTheDocument();
  });

  it('does not render an apply link when no active configuration exists', async () => {
    mockSystemFetch({
      deployer: () => json(baseDeployerDetail({}, {
        state: 'unknown',
        reason: 'no_active_config',
        detail: 'no active configuration has been applied yet; runtime drift is unknown',
        observed_config_sha256: '',
        observed_pack_id: '',
        active_apply_id: '',
        active_config_sha256: '',
        active_pack_sha256: '',
      })),
    });
    renderPage();

    const panel = await deployerPanel();
    await within(panel).findByText('未知');
    expect(kvRow(panel, '原因')).toHaveTextContent('尚未有生效配置');
    expect(within(panel).queryByRole('link')).not.toBeInTheDocument();
  });

  it('does not fabricate a drift state when the deployer response omits drift', async () => {
    mockSystemFetch({
      deployer: () => json({
        transport: 'unix',
        status: 'available',
        applying: false,
      }),
    });
    renderPage();

    const panel = await deployerPanel();
    expect(
      await within(panel).findByText('服务未返回同步状态，暂时无法确认是否一致。'),
    ).toBeInTheDocument();
    expect(within(panel).queryByText('已同步')).not.toBeInTheDocument();
  });

  it.each([
    [
      'HTTP 503',
      () => problem(503, 'Service Unavailable', 'deployer drift endpoint unavailable'),
      '服务暂时不可用',
    ],
    [
      'network error',
      () => Promise.reject(new Error('connection refused')),
      '无法连接服务',
    ],
  ])('handles deployer drift endpoint errors honestly (%s)', async (_name, responder, expected) => {
    mockSystemFetch({ deployer: responder });
    renderPage();

    const panel = await deployerPanel();
    expect(await within(panel).findByText(expected)).toBeInTheDocument();
    expect(within(panel).getByText('无法获取同步状态，请稍后重试。')).toBeInTheDocument();
    expect(within(panel).queryByText('已同步')).not.toBeInTheDocument();
  });

  it('refreshes drift through the deployer endpoint and shows the updated state', async () => {
    let deployerRequests = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === '/healthz') return json(health);
      if (url === '/api/v1/system/status') return json(baseSystemStatus());
      if (url === '/api/v1/system/deployer') {
        deployerRequests += 1;
        expect(init?.method ?? 'GET').toBe('GET');
        expect(new Headers(init?.headers).get('x-csrf-token')).toBeNull();
        if (deployerRequests === 1) {
          return json(baseDeployerDetail({}, {
            state: 'in_sync',
            detail: 'observed runtime config and pack match active apply dep_active_1',
          }));
        }
        return json(baseDeployerDetail({}, {
          state: 'drifted',
          reason: 'pack_mismatch',
          detail: `observed pack "${OTHER_PACK_HASH}" differs from active apply dep_active_1 pack "${ACTIVE_PACK_HASH}"`,
          active_apply_id: 'dep_active_1',
          observed_config_sha256: ACTIVE_CONFIG_HASH,
          observed_pack_id: OTHER_PACK_HASH,
          checked_at: '2026-12-15T09:35:00Z',
        }));
      }
      throw new Error(`unexpected request ${url}`);
    });

    renderPage();
    const panel = await deployerPanel();
    await within(panel).findByText('已同步');
    expect(deployerRequests).toBe(1);

    fireEvent.click(within(panel).getByRole('button', { name: '刷新' }));

    expect(await within(panel).findByText('有差异')).toBeInTheDocument();
    expect(within(panel).queryByText('已同步')).not.toBeInTheDocument();
    expect(kvRow(panel, '原因')).toHaveTextContent('规则数据与生效配置不一致');
    await waitFor(() => expect(deployerRequests).toBe(2));
  });
});
