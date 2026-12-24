import type { SiteRequestHeader } from '../api/types';

export const MAX_REQUEST_HEADERS = 32;
export const MAX_REQUEST_HEADER_NAME_BYTES = 64;
export const MAX_REQUEST_HEADER_VALUE_BYTES = 1024;
export const MAX_REQUEST_HEADERS_TOTAL_BYTES = 8192;
export const MAX_CLIENT_MAX_BODY_SIZE_BYTES = 1_073_741_824;

export const RESERVED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'upgrade',
  'content-length',
  'transfer-encoding',
]);

export const DEFAULT_REQUEST_HEADERS: ReadonlyArray<SiteRequestHeader> = [
  { name: 'X-Real-IP', value: '$remote_addr' },
  { name: 'X-Forwarded-For', value: '$remote_addr' },
  { name: 'X-Forwarded-Proto', value: '$scheme' },
];

export function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).length;
}

export function isValidRequestHeaderName(name: string): boolean {
  return /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name);
}

export function cloneDefaultRequestHeaders(): SiteRequestHeader[] {
  return DEFAULT_REQUEST_HEADERS.map((header) => ({ ...header }));
}
