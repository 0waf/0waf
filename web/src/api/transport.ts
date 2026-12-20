import type { AuthSession, Problem } from './types';

export class ApiError extends Error {
  readonly problem: Problem;
  /** Seconds from `Retry-After`, exposed for 429 lockout feedback. */
  readonly retryAfter: number | null;

  constructor(problem: Problem, options: { retryAfter?: number | null } = {}) {
    super(problem.detail ?? problem.title);
    this.name = 'ApiError';
    this.problem = problem;
    this.retryAfter = options.retryAfter ?? null;
  }

  get status(): number {
    return this.problem.status;
  }
}

function problemError(title: string, detail: string, status = 0): ApiError {
  return new ApiError({ type: 'about:blank', title, status, detail });
}

export function toProblem(value: unknown): Problem {
  if (value instanceof ApiError) return value.problem;
  if (value && typeof value === 'object' && 'title' in value && 'status' in value) {
    const candidate = value as Partial<Problem>;
    return {
      type: candidate.type ?? 'about:blank',
      title: candidate.title ?? '请求失败',
      status: typeof candidate.status === 'number' ? candidate.status : 500,
      detail: candidate.detail,
      instance: candidate.instance,
    };
  }
  if (value instanceof Error) {
    return {
      type: 'about:blank',
      title: '请求失败',
      status: 0,
      detail: value.message,
    };
  }
  return {
    type: 'about:blank',
    title: '请求失败',
    status: 0,
    detail: typeof value === 'string' ? value : '未知错误，请检查控制面连接。',
  };
}

export interface HttpClientOptions {
  /** Defaults to `/api/v1`. Absolute URLs are supported. */
  baseUrl?: string;
  /** Defaults to `/healthz` on the same origin as the API base. */
  healthUrl?: string;
  /** Injection point for tests. Production always uses the browser fetch. */
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  etag?: string | null;
  absolute?: boolean;
  allowEmpty?: boolean;
}

export interface SendRequestOptions {
  etag?: string | null;
  absolute?: boolean;
  accept?: string;
}

export interface RequestResult<T> {
  body: T;
  etag: string | null;
  location: string | null;
}

export interface Transport {
  readonly healthUrl: string;
  sendRequest(
    path: string,
    init?: RequestInit,
    options?: SendRequestOptions,
  ): Promise<Response>;
  request<T>(
    path: string,
    init?: RequestInit,
    options?: RequestOptions,
  ): Promise<RequestResult<T>>;
  jsonRequest<T>(
    path: string,
    method: string,
    body: unknown,
    options?: RequestOptions,
  ): Promise<RequestResult<T>>;
  /** Derive and store the CSRF token from an auth session response. */
  applySessionToken(session: AuthSession): void;
  /** Trim and validate before storing; empty or blank tokens become null. */
  setCsrfToken(token: string | null): void;
  setUnauthorizedHandler(handler: (() => void) | null): void;
}

function trimTrailingSlash(value: string): string {
  return value.replace(/\/+$/, '');
}

const STRONG_ETAG = /^"[^",\s]+"$/;

export function requireStrongETag(
  etag: string | null | undefined,
  action = 'PATCH 和 DELETE',
): string {
  if (!etag) {
    throw problemError('缺少 ETag', `${action} 需要强 ETag；请先重新加载资源后再提交。`);
  }
  if (!STRONG_ETAG.test(etag)) {
    throw problemError(
      'ETag 无效',
      'If-Match 只接受一个带引号的强 ETag，不能使用弱 ETag 或逗号列表。',
    );
  }
  return etag;
}

export function optionalStrongETag(
  etag: string | null | undefined,
  action: string,
): string | undefined {
  if (etag === null || etag === undefined) return undefined;
  return requireStrongETag(etag, action);
}

export function parseRetryAfter(value: string | null): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    return Number.isFinite(seconds) ? seconds : null;
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) return null;
  const seconds = Math.ceil((date - Date.now()) / 1000);
  return seconds > 0 ? seconds : 0;
}

function deriveHealthUrl(baseUrl: string): string {
  if (baseUrl.startsWith('http://') || baseUrl.startsWith('https://')) {
    return `${new URL(baseUrl).origin}/healthz`;
  }
  const marker = baseUrl.indexOf('/api/v1');
  return marker >= 0 ? `${baseUrl.slice(0, marker)}/healthz` : '/healthz';
}

function responseProblem(payload: unknown, status: number, statusText: string): Problem {
  if (payload && typeof payload === 'object' && 'title' in payload && 'status' in payload) {
    return toProblem(payload);
  }
  return {
    type: 'about:blank',
    title: statusText || `HTTP ${status}`,
    status,
    detail: typeof payload === 'string' && payload.trim() ? payload : undefined,
  };
}

async function readResponsePayload(
  response: Response,
): Promise<{ text: string; payload: unknown }> {
  const text = response.status === 204 ? '' : await response.text();
  if (!text) return { text, payload: null };
  try {
    return { text, payload: JSON.parse(text) as unknown };
  } catch {
    return { text, payload: text };
  }
}

export function createTransport(options: HttpClientOptions = {}): Transport {
  const baseUrl = trimTrailingSlash(options.baseUrl ?? '/api/v1');
  const healthUrl = options.healthUrl ?? deriveHealthUrl(baseUrl);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  let csrfToken: string | null = null;
  let unauthorizedHandler: (() => void) | null = null;

  async function sendRequest(
    path: string,
    init: RequestInit = {},
    requestOptions: SendRequestOptions = {},
  ): Promise<Response> {
    const { etag, absolute = false, accept = 'application/json' } = requestOptions;
    if (!fetchImpl) {
      throw problemError('浏览器不支持 fetch', '无法访问控制面 API。');
    }

    const headers = new Headers(init.headers);
    if (!headers.has('Accept')) headers.set('Accept', accept);
    if (etag) headers.set('If-Match', etag);
    const method = (init.method ?? 'GET').toUpperCase();
    const mutating =
      method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
    if (mutating && csrfToken && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', csrfToken);
    }

    const url = absolute || path.startsWith('http://') || path.startsWith('https://')
      ? path
      : `${baseUrl}${path}`;

    let response: Response;
    try {
      response = await fetchImpl(url, {
        ...init,
        headers,
        credentials: init.credentials ?? 'same-origin',
      });
    } catch (error) {
      throw problemError(
        '无法连接控制面',
        error instanceof Error ? error.message : '网络请求失败。',
      );
    }

    if (response.ok) return response;

    const { payload } = await readResponsePayload(response);

    const retryAfter = parseRetryAfter(response.headers.get('retry-after'));
    if (response.status === 401) {
      // Invalid credentials and session bootstrap probes must not trigger a
      // global logout loop; every other 401 means the session is gone.
      if (path !== '/auth/login' && path !== '/auth/session') {
        csrfToken = null;
        unauthorizedHandler?.();
      }
    }
    throw new ApiError(
      responseProblem(payload, response.status, response.statusText),
      { retryAfter },
    );
  }

  async function request<T>(
    path: string,
    init: RequestInit = {},
    requestOptions: RequestOptions = {},
  ): Promise<RequestResult<T>> {
    const { allowEmpty = false } = requestOptions;
    const response = await sendRequest(path, init, requestOptions);
    const { text, payload } = await readResponsePayload(response);

    if (text && typeof payload === 'string') {
      throw problemError('控制面返回了非 JSON 响应', payload.slice(0, 240), response.status);
    }
    if (!text && !allowEmpty) {
      throw problemError('控制面返回了空响应', '', response.status);
    }

    return {
      body: (text ? payload : undefined) as T,
      etag: response.headers.get('etag'),
      location: response.headers.get('location'),
    };
  }

  async function jsonRequest<T>(
    path: string,
    method: string,
    body: unknown,
    requestOptions: RequestOptions = {},
  ): Promise<RequestResult<T>> {
    return request<T>(path, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }, requestOptions);
  }

  return {
    healthUrl,
    sendRequest,
    request,
    jsonRequest,
    applySessionToken(session) {
      const token = session.auth_enabled && session.authenticated
        ? session.csrf_token
        : null;
      csrfToken = token && token.trim() ? token : null;
    },
    setCsrfToken(token) {
      csrfToken = token && token.trim() ? token : null;
    },
    setUnauthorizedHandler(handler) {
      unauthorizedHandler = handler;
    },
  };
}
