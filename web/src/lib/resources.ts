import type { Listener, UpstreamAlgorithm } from '../api/types';
import {
  canonicalizeIPAddress,
  canonicalizeIPv4,
  canonicalizeIPv6,
} from './ip';

export const DEFAULT_UPSTREAM_WEIGHT = 100;
export const MAX_UPSTREAM_WEIGHT = 1_000_000;
export const MAX_HEALTH_MAX_FAILS = 1_000_000;

export const UPSTREAM_ALGORITHMS: Array<{ value: UpstreamAlgorithm; label: string }> = [
  { value: 'round_robin', label: '轮询' },
  { value: 'least_conn', label: '最少连接' },
  { value: 'ip_hash', label: '按客户端 IP 哈希' },
  { value: 'hash', label: '按变量哈希' },
];

export type CertificateStatusTone = 'ok' | 'warn' | 'danger' | 'neutral';

export function certificateStatusLabel(status: string | undefined): string {
  switch (status) {
    case 'valid':
      return '有效';
    case 'expired':
      return '已过期';
    case 'not_yet_valid':
      return '尚未生效';
    case undefined:
    case '':
      return '未知';
    default:
      return '状态未知';
  }
}

export function certificateStatusTone(status: string | undefined): CertificateStatusTone {
  switch (status) {
    case 'valid':
      return 'ok';
    case 'expired':
      return 'danger';
    case 'not_yet_valid':
      return 'warn';
    default:
      return 'neutral';
  }
}

export const BIND_ADDRESS_HINT =
  '可留空表示监听所有 IPv4 地址（生成 NGINX listen <端口>;）；也可填写 IPv4 或 IPv6 地址，IPv6 不需要加方括号，例如 192.0.2.10 或 2001:db8::10。';

/** Returns the canonical bare IPv4/IPv6 literal, or null when invalid. */
export function normalizeBindAddress(value: string): string | null {
  const candidate = value.trim();
  if (!candidate || candidate.startsWith('[') || candidate.endsWith(']')) return null;
  return canonicalizeIPAddress(candidate);
}

/** Parses an integer TCP/UDP port in the renderer's accepted range. */
export function parsePort(value: string): number | null {
  const candidate = value.trim();
  if (!/^\d+$/.test(candidate)) return null;
  const port = Number(candidate);
  return port >= 1 && port <= 65535 ? port : null;
}

function normalizeDNSHost(value: string): string | null {
  const candidate = (value.endsWith('.') ? value.slice(0, -1) : value).toLowerCase();
  if (!candidate || candidate.length > 253) return null;
  for (const label of candidate.split('.')) {
    if (!label || label.length > 63) return null;
    if (!/^[a-z0-9-]+$/.test(label)) return null;
    if (label.startsWith('-') || label.endsWith('-')) return null;
  }
  return candidate;
}

/** Returns the canonical exact site host (DNS, IPv4, or bracketed IPv6). */
export function normalizeSiteHost(value: string): string | null {
  const candidate = value.trim();
  if (!candidate) return null;
  if (/[/\\?#@*]/.test(candidate) || /[^\x21-\x7e]/.test(candidate)) return null;
  if (candidate.startsWith('[')) {
    if (!candidate.endsWith(']')) return null;
    const address = canonicalizeIPv6(candidate.slice(1, -1));
    return address ? `[${address}]` : null;
  }
  const ipv4 = canonicalizeIPv4(candidate);
  if (ipv4) return ipv4;
  if (candidate.includes(':')) {
    const address = canonicalizeIPv6(candidate);
    return address ? `[${address}]` : null;
  }
  return normalizeDNSHost(candidate);
}

/** Returns the canonical optional upstream Host header (host or host:port). */
export function normalizeUpstreamHost(value: string): string | null {
  const candidate = value.trim();
  if (!candidate) return '';
  if (/[/\\?#@*]/.test(candidate) || /[^\x21-\x7e]/.test(candidate)) return null;
  if (candidate.startsWith('[')) {
    const close = candidate.indexOf(']');
    if (close < 0) return null;
    const hostPart = candidate.slice(0, close + 1);
    const rest = candidate.slice(close + 1);
    const host = normalizeSiteHost(hostPart);
    if (!host || !host.startsWith('[')) return null;
    if (!rest) return host;
    if (!rest.startsWith(':')) return null;
    const port = parsePort(rest.slice(1));
    return port === null ? null : `${host}:${port}`;
  }
  const colonCount = (candidate.match(/:/g) ?? []).length;
  if (colonCount === 1) {
    const separator = candidate.lastIndexOf(':');
    const hostPart = candidate.slice(0, separator);
    if (!hostPart) return null;
    const port = parsePort(candidate.slice(separator + 1));
    if (port === null) return null;
    const host = normalizeSiteHost(hostPart);
    if (!host || host.startsWith('[')) return null;
    return `${host}:${port}`;
  }
  return normalizeSiteHost(candidate);
}

/** Mirrors internal/siteconfig identifier validation for certificate IDs. */
export function certificateIDError(value: string): string | null {
    if (!value) return null;
    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(value)) {
        return '证书标识只能包含字母、数字、-、_ 或 .，且必须以字母或数字开头。';
    }
    if (new TextEncoder().encode(value).length > 128) {
        return '证书标识不能超过 128 字节。';
    }
    return null;
}

/** Returns canonical `host:port` with brackets around IPv6, or null. */
export function normalizeUpstreamAddress(value: string): string | null {
  const candidate = value.trim();
  if (!candidate) return null;
  if (candidate.startsWith('[')) {
    const close = candidate.indexOf(']');
    if (close < 0) return null;
    const rest = candidate.slice(close + 1);
    if (!rest.startsWith(':')) return null;
    const port = parsePort(rest.slice(1));
    if (port === null) return null;
    const address = canonicalizeIPv6(candidate.slice(1, close));
    return address ? `[${address}]:${port}` : null;
  }
  if (!candidate.includes(':')) return null;
  const separator = candidate.lastIndexOf(':');
  const host = candidate.slice(0, separator);
  if (!host || host.includes(':')) return null;
  const port = parsePort(candidate.slice(separator + 1));
  if (port === null) return null;
  const ipv4 = canonicalizeIPv4(host);
  if (ipv4) return `${ipv4}:${port}`;
  const dns = normalizeDNSHost(host);
  return dns ? `${dns}:${port}` : null;
}

export function isValidHashKey(value: string): boolean {
  return /^\$[A-Za-z0-9_]+$/.test(value);
}

export function isValidFailTimeout(value: string): boolean {
  return /^[1-9][0-9]*(ms|s|m|h|d|w|M|y)?$/.test(value);
}

export function parseWeight(value: string): number | null {
  const candidate = value.trim();
  if (!/^\d+$/.test(candidate)) return null;
  const weight = Number(candidate);
  return weight >= 1 && weight <= MAX_UPSTREAM_WEIGHT ? weight : null;
}

export function parseMaxFails(value: string): number | null {
  const candidate = value.trim();
  if (!candidate) return 0;
  if (!/^\d+$/.test(candidate)) return null;
  const maxFails = Number(candidate);
  return maxFails <= MAX_HEALTH_MAX_FAILS ? maxFails : null;
}

export function formatListenAddress(address: string, port: number): string {
  if (!address) return `*:${port}`;
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`;
}

export type ListenerEndpointStyle = 'label' | 'url';

/** Formats a listener endpoint for labels (PROTO · addr) or URLs (proto://addr). */
export function formatListenerEndpoint(
  listener: Pick<Listener, 'protocol' | 'bind_address' | 'port'>,
  style: ListenerEndpointStyle = 'url',
): string {
  const address = formatListenAddress(listener.bind_address, listener.port);
  if (style === 'label') {
    return `${listener.protocol.toUpperCase()} · ${address}`;
  }
  return `${listener.protocol}://${address}`;
}
