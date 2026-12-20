import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { ApiError } from '../api/client';
import { useApiClient } from '../api/context';
import type { AuthSession, LoginInput } from '../api/types';

export type AuthPhase =
  | 'loading'
  | 'error'
  | 'disabled'
  | 'unauthenticated'
  | 'authenticated';

type AuthState =
  | { phase: 'loading' }
  | { phase: 'error'; error: unknown }
  | { phase: 'disabled' }
  | { phase: 'unauthenticated'; reason: 'expired' | null }
  | { phase: 'authenticated'; session: AuthSession };

export interface AuthContextValue {
  phase: AuthPhase;
  session: AuthSession | null;
  error: unknown;
  /** True when a protected API call returned 401 and ended the session. */
  expiredReason: boolean;
  actor: string | null;
  expiresAt: string | null;
  login: (input: LoginInput) => Promise<AuthSession>;
  logout: () => Promise<void>;
  reloadSession: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const client = useApiClient();
  const [state, setState] = useState<AuthState>({ phase: 'loading' });
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    client.setUnauthorizedHandler(() => {
      setState((current) => {
        if (current.phase === 'authenticated') {
          return { phase: 'unauthenticated', reason: 'expired' };
        }
        return current;
      });
    });
    return () => client.setUnauthorizedHandler(null);
  }, [client]);

  const applySession = useCallback(
    (session: AuthSession) => {
      if (!session.auth_enabled) {
        setState({ phase: 'disabled' });
      } else if (session.authenticated) {
        setState({ phase: 'authenticated', session });
      } else {
        setState({ phase: 'unauthenticated', reason: null });
      }
    },
    [],
  );

  useEffect(() => {
    let active = true;
    setState({ phase: 'loading' });
    void client.getAuthSession().then(
      (session) => {
        if (!active) return;
        applySession(session);
      },
      (error: unknown) => {
        if (!active) return;
        client.setCsrfToken(null);
        setState({ phase: 'error', error });
      },
    );
    return () => {
      active = false;
    };
  }, [applySession, revision]);

  const reloadSession = useCallback(() => {
    setRevision((current) => current + 1);
  }, []);

  const login = useCallback(
    async (input: LoginInput) => {
      const session = await client.login(input);
      applySession(session);
      return session;
    },
    [client, applySession],
  );

  const logout = useCallback(async () => {
    try {
      await client.logout();
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setState({ phase: 'unauthenticated', reason: null });
        return;
      }
      throw error;
    }
    setState({ phase: 'unauthenticated', reason: null });
  }, [client]);

  const value = useMemo<AuthContextValue>(() => {
    const session = state.phase === 'authenticated' ? state.session : null;
    return {
      phase: state.phase,
      session,
      error: state.phase === 'error' ? state.error : null,
      expiredReason: state.phase === 'unauthenticated' && state.reason === 'expired',
      actor: session?.actor ?? null,
      expiresAt: session?.expires_at ?? null,
      login,
      logout,
      reloadSession,
    };
  }, [state, login, logout, reloadSession]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider');
  return context;
}
