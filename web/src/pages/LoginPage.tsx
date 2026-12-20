import { useState, type FormEvent } from 'react';
import { LogIn, ShieldCheck } from 'lucide-react';
import { ApiError, toProblem } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { Field, InlineNote } from '../components/ui';

export function loginErrorMessage(error: unknown): string {
  const problem = toProblem(error);
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return '用户名或密码错误。';
    }
    if (error.status === 429) {
      if (error.retryAfter !== null && error.retryAfter > 0) {
        return `尝试次数过多，请在 ${error.retryAfter} 秒后重试。`;
      }
      return '尝试次数过多，请稍后重试。';
    }
    if (error.status === 403) {
      return '管理员登录当前已关闭，请刷新页面。';
    }
    if (error.status === 503) {
      return '认证服务暂时不可用，请稍后重试。';
    }
  }
  if (problem.status === 0) {
    return '无法连接服务，请检查网络后重试。';
  }
  return '登录失败，请稍后重试。';
}

export function LoginPage() {
  const auth = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting) return;
    if (!username.trim() || !password) {
      setError('请输入用户名和密码。');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const session = await auth.login({ username: username.trim(), password });
      if (!session.auth_enabled) {
        setError('当前未启用登录保护，请刷新页面。');
        setSubmitting(false);
      } else if (!session.authenticated) {
        setError('登录未生效，请稍后重试。');
        setSubmitting(false);
      }
    } catch (err) {
      setError(loginErrorMessage(err));
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="brand-mark" aria-hidden="true">
          <ShieldCheck size={22} />
        </div>
        <p className="eyebrow">WAF 管理控制台</p>
        <h1 className="login-title">管理员登录</h1>
        <p className="login-subtitle">请输入管理员账号和密码登录。</p>
        {auth.expiredReason && (
          <div className="login-error">
            <InlineNote tone="warn">
              <span>会话已过期或已被撤销，请重新登录。</span>
            </InlineNote>
          </div>
        )}
        {error && (
          <div className="login-error">
            <InlineNote tone="danger">
              <span role="alert">{error}</span>
            </InlineNote>
          </div>
        )}
        <form className="login-form" onSubmit={submit} noValidate>
          <Field label="用户名" htmlFor="login-username">
            <input
              id="login-username"
              className="input"
              name="username"
              autoComplete="username"
              value={username}
              disabled={submitting}
              onChange={(event) => setUsername(event.target.value)}
            />
          </Field>
          <Field label="密码" htmlFor="login-password">
            <input
              id="login-password"
              className="input"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              disabled={submitting}
              onChange={(event) => setPassword(event.target.value)}
            />
          </Field>
          <button type="submit" className="button primary login-submit" disabled={submitting}>
            <LogIn size={15} aria-hidden="true" />
            {submitting ? '登录中…' : '登录'}
          </button>
        </form>
        <p className="login-note">
          登录状态失效后会自动返回此页；未启用登录保护时直接进入管理控制台。
        </p>
      </div>
    </div>
  );
}
