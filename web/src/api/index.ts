import { createHttpClient } from './client';

/** Production and development clients always target the real Go API. */
export const api = createHttpClient({
  baseUrl: import.meta.env.VITE_API_BASE_URL || '/api/v1',
  healthUrl: import.meta.env.VITE_API_HEALTH_URL || undefined,
});

export { ApiError, createHttpClient, toProblem } from './client';
export type { ApiClient, HttpClientOptions } from './client';
export type * from './types';
