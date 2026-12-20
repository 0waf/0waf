import type { AuthSession, CsrfResponse, LoginInput } from '../types';
import type { Transport } from '../transport';

export interface AuthEndpoints {
  getAuthSession(): Promise<AuthSession>;
  login(input: LoginInput): Promise<AuthSession>;
  logout(): Promise<void>;
  getCsrfToken(): Promise<CsrfResponse>;
  /** Store the current in-memory CSRF token; pass null to clear it. */
  setCsrfToken(token: string | null): void;
  /** Register a handler invoked when a protected request returns 401. */
  setUnauthorizedHandler(handler: (() => void) | null): void;
}

export function createAuthEndpoints(transport: Transport): AuthEndpoints {
  return {
    async getAuthSession() {
      const { body } = await transport.request<AuthSession>('/auth/session');
      transport.applySessionToken(body);
      return body;
    },

    async login(input) {
      const { body } = await transport.jsonRequest<AuthSession>(
        '/auth/login',
        'POST',
        { username: input.username, password: input.password },
      );
      transport.applySessionToken(body);
      return body;
    },

    async logout() {
      await transport.request<void>('/auth/logout', { method: 'POST' }, { allowEmpty: true });
      transport.setCsrfToken(null);
    },

    async getCsrfToken() {
      const { body } = await transport.request<CsrfResponse>('/auth/csrf');
      transport.setCsrfToken(body.csrf_token || null);
      return body;
    },

    setCsrfToken(token) {
      transport.setCsrfToken(token);
    },

    setUnauthorizedHandler(handler) {
      transport.setUnauthorizedHandler(handler);
    },
  };
}
