import { useEffect, useState, type ReactNode } from 'react';
import { Link, useLocation } from 'react-router-dom';
import {
  Ban,
  FileText,
  Globe2,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  RefreshCw,
  ScrollText,
  Send,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  User,
  X,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useApiClient } from '../api/context';
import { useAuth } from '../auth/AuthContext';
import { useAsyncData } from '../hooks/useAsyncData';
import { formatDateTime } from '../lib/format';
import { serviceState, type StatusPresentation } from '../lib/systemPresentation';
import { PageChromeProvider, usePageChromeState } from './PageChrome';
import { InlineNote, humanizeProblem } from './ui';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  section: '运营' | '系统';
}

export const NAV_ITEMS: NavItem[] = [
  { to: '/', label: '总览', icon: LayoutDashboard, section: '运营' },
  { to: '/listeners', label: '监听器', icon: Network, section: '运营' },
  { to: '/sites', label: '防护站点', icon: Globe2, section: '运营' },
  { to: '/events', label: '攻击日志', icon: ShieldAlert, section: '运营' },
  { to: '/rule-policy', label: '防护策略', icon: ShieldCheck, section: '运营' },
  { to: '/bans', label: '封禁管理', icon: Ban, section: '运营' },
  { to: '/certificates', label: '证书管理', icon: KeyRound, section: '运营' },
  { to: '/rule-feed', label: '规则更新', icon: RefreshCw, section: '运营' },
  { to: '/block-pages', label: '拦截页面', icon: FileText, section: '运营' },
  { to: '/audit', label: '审计日志', icon: ScrollText, section: '系统' },
  { to: '/syslog', label: '日志外发', icon: Send, section: '系统' },
  { to: '/system', label: '系统状态', icon: Settings2, section: '系统' },
];

const SECTIONS: NavItem['section'][] = ['运营', '系统'];

export function isNavActive(pathname: string, to: string): boolean {
  if (to === '/') return pathname === '/' || pathname === '/overview';
  if (to === '/sites') return pathname.startsWith('/sites');
  return pathname === to || pathname.startsWith(`${to}/`);
}

function breadcrumb(pathname: string): string[] {
  if (pathname === '/' || pathname === '/overview') return ['管理控制台', '总览'];
  if (pathname === '/sites') return ['管理控制台', '防护站点'];
  if (pathname === '/sites/new') return ['管理控制台', '防护站点', '新建防护站点'];
  if (/^\/sites\/[^/]+$/.test(pathname)) return ['管理控制台', '防护站点', '站点配置'];
  if (/^\/events\/[^/]+$/.test(pathname)) return ['管理控制台', '攻击日志', '事件详情'];
  const item = NAV_ITEMS.find((nav) => isNavActive(pathname, nav.to));
  return item ? ['管理控制台', item.label] : ['管理控制台', '当前页面'];
}

function healthPresentation(
  loading: boolean,
  error: unknown,
  status?: string,
): StatusPresentation {
  if (loading) return { label: '正在检查服务', tone: 'warn' };
  if (error) return { label: '服务不可达', tone: 'danger' };
  const state = serviceState(status);
  if (state.tone === 'ok') return { label: '服务正常', tone: state.tone };
  return { label: '服务状态未知', tone: 'warn' };
}

function sidebarHealthHint(
  loading: boolean,
  error: unknown,
  tone: StatusPresentation['tone'],
): string {
  if (loading) return '正在检查服务状态…';
  if (error) return '请确认服务已启动';
  return tone === 'ok' ? '服务运行正常' : '等待服务响应';
}

function Sidebar({
  pathname,
  mobileOpen,
  onClose,
  health,
}: {
  pathname: string;
  mobileOpen: boolean;
  onClose: () => void;
  health: { loading: boolean; error: unknown; data?: { service: string; role: string; status: string } };
}) {
  const presentation = healthPresentation(health.loading, health.error, health.data?.status);
  return (
    <aside className={`sidebar ${mobileOpen ? 'is-open' : ''}`} aria-label="主导航侧边栏">
      <div className="brand">
        <div className="brand-mark"><ShieldCheck size={22} aria-hidden="true" /></div>
        <div>
          <div className="brand-name">WAF</div>
          <div className="brand-sub">Web 应用防火墙</div>
        </div>
        <button type="button" className="icon-button sidebar-close" onClick={onClose} aria-label="关闭导航">
          <X size={18} />
        </button>
      </div>
      <nav className="nav" aria-label="主导航">
        {SECTIONS.map((section) => (
          <div className="nav-group" key={section}>
            <div className="nav-label">{section}</div>
            {NAV_ITEMS.filter((item) => item.section === section).map((item) => {
              const active = isNavActive(pathname, item.to);
              const Icon = item.icon;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  className={`nav-item ${active ? 'active' : ''}`}
                  aria-current={active ? 'page' : undefined}
                  onClick={onClose}
                >
                  <Icon size={17} aria-hidden="true" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="side-footer">
        <div className="node-card">
          <div className="node-row">
            <span className={`status-dot ${presentation.tone}`} aria-hidden="true" />
            <strong>{presentation.label}</strong>
          </div>
          <span>
            {sidebarHealthHint(health.loading, health.error, presentation.tone)}
          </span>
        </div>
      </div>
    </aside>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const client = useApiClient();
  const auth = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState<string | null>(null);
  const health = useAsyncData('shell-health', () => client.getHealth());
  const presentation = healthPresentation(health.loading, health.error, health.data?.status);
  const crumbs = breadcrumb(location.pathname);
  const pageChrome = usePageChromeState();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const handleLogout = async () => {
    if (loggingOut) return;
    setLoggingOut(true);
    setLogoutError(null);
    try {
      await auth.logout();
    } catch (error) {
      setLogoutError(humanizeProblem(error).hint);
      setLoggingOut(false);
    }
  };

  return (
    <div className="app-shell">
      <Sidebar
        pathname={location.pathname}
        mobileOpen={mobileOpen}
        onClose={() => setMobileOpen(false)}
        health={health}
      />
      {mobileOpen && (
        <button
          type="button"
          className="drawer-backdrop mobile-backdrop"
          aria-label="关闭导航"
          onClick={() => setMobileOpen(false)}
        />
      )}
      <div className="shell">
        <PageChromeProvider value={pageChrome.contextValue}>
          <header className="topbar">
            <button
              type="button"
              className="icon-button mobile-menu"
              onClick={() => setMobileOpen((open) => !open)}
              aria-label={mobileOpen ? '关闭导航' : '打开导航'}
              aria-expanded={mobileOpen}
            >
              <Menu size={20} />
            </button>
            <div className="topbar-context">
              <nav className="breadcrumb" aria-label="当前位置">
                {crumbs.map((crumb, index) => (
                  <span key={`${crumb}-${index}`}>
                    {index > 0 && <span className="crumb-sep" aria-hidden="true">/</span>}
                    {index === crumbs.length - 1 ? <strong>{crumb}</strong> : <span>{crumb}</span>}
                  </span>
                ))}
              </nav>
              {pageChrome.subtitle && (
                <span className="topbar-subtitle" title={pageChrome.subtitle}>
                  {pageChrome.subtitle}
                </span>
              )}
            </div>
            <span className="topbar-status">
              <span className={`status-dot ${presentation.tone}`} aria-hidden="true" />
              {presentation.label}
            </span>
            {auth.phase === 'authenticated' && (
              <div className="topbar-auth">
                <span
                  className="topbar-actor"
                  title={auth.actor ? `当前登录管理员：${auth.actor}` : '当前登录管理员'}
                >
                  <User size={14} aria-hidden="true" />
                  <strong>{auth.actor ?? '未知管理员'}</strong>
                </span>
                <span
                  className="topbar-expiry"
                  title={auth.expiresAt ? formatDateTime(auth.expiresAt) : undefined}
                >
                  登录有效期至 {auth.expiresAt ? formatDateTime(auth.expiresAt) : '未知'}
                </span>
                <button
                  type="button"
                  className="button small"
                  onClick={() => { void handleLogout(); }}
                  disabled={loggingOut}
                >
                  <LogOut size={14} aria-hidden="true" />
                  {loggingOut ? '退出中…' : '退出登录'}
                </button>
              </div>
            )}
            {auth.phase === 'disabled' && (
              <span
                className="tag tag-warn"
                title="当前未启用管理员登录保护"
              >
                认证已禁用
              </span>
            )}
          </header>
          <main className="content" id="main-content">
            {logoutError && (
              <div className="logout-error">
                <InlineNote tone="danger">
                  <span role="alert"><strong>退出登录失败：</strong>{logoutError}</span>
                </InlineNote>
              </div>
            )}
            {children}
          </main>
        </PageChromeProvider>
      </div>
    </div>
  );
}
