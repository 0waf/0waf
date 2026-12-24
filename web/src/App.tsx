import { Outlet, Route, Routes } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from './auth/AuthContext';
import { AppShell } from './components/AppShell';
import { ErrorState, LoadingBlock } from './components/ui';
import { AuditPage } from './pages/AuditPage';
import { BansPage } from './pages/BansPage';
import { BlockPagesPage } from './pages/BlockPagesPage';
import { CertificatesPage } from './pages/CertificatesPage';
import { EventDetailPage } from './pages/EventDetailPage';
import { EventsPage } from './pages/EventsPage';
import { ListenersPage } from './pages/ListenersPage';
import { LoginPage } from './pages/LoginPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { OverviewPage } from './pages/OverviewPage';
import { RuleFeedPage } from './pages/RuleFeedPage';
import { RulePolicyPage } from './pages/RulePolicyPage';
import { SiteConfigPage } from './pages/SiteConfigPage';
import { SitesPage } from './pages/SitesPage';
import { SystemPage } from './pages/SystemPage';
import { SyslogPage } from './pages/SyslogPage';

function AppLayout() {
  return (
    <AppShell>
      <Outlet />
    </AppShell>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        <Route index element={<OverviewPage />} />
        <Route path="/overview" element={<OverviewPage />} />
        <Route path="/sites" element={<SitesPage />} />
        <Route path="/sites/new" element={<SiteConfigPage />} />
        <Route path="/sites/:siteId" element={<SiteConfigPage />} />
        <Route path="/rule-policy" element={<RulePolicyPage />} />
        <Route path="/rule-feed" element={<RuleFeedPage />} />
        <Route path="/block-pages" element={<BlockPagesPage />} />
        <Route path="/listeners" element={<ListenersPage />} />
        <Route path="/events" element={<EventsPage />} />
        <Route path="/events/:eventId" element={<EventDetailPage />} />
        <Route path="/bans" element={<BansPage />} />
        <Route path="/certificates" element={<CertificatesPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/syslog" element={<SyslogPage />} />
        <Route path="/system" element={<SystemPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export function AuthGate() {
  const auth = useAuth();

  if (auth.phase === 'loading') {
    return (
      <div className="auth-screen">
        <div className="auth-card" role="status" aria-label="正在检查登录状态">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={22} />
          </div>
          <p className="eyebrow">正在加载</p>
          <h1 className="login-title">正在检查登录状态</h1>
          <p className="login-subtitle">
            请稍候，正在确认当前登录状态。
          </p>
          <LoadingBlock rows={3} label="正在加载会话" />
        </div>
      </div>
    );
  }

  if (auth.phase === 'error') {
    return (
      <div className="auth-screen">
        <div className="auth-card">
          <p className="eyebrow">加载失败</p>
          <h1 className="login-title">暂时无法确认登录状态</h1>
          <p className="login-subtitle">
            请检查服务连接后重试。
          </p>
          <ErrorState error={auth.error} onRetry={auth.reloadSession} />
        </div>
      </div>
    );
  }

  if (auth.phase === 'unauthenticated') {
    return <LoginPage />;
  }

  return <AppRoutes />;
}
