import { MAX_CIDR_BYTES, utf8ByteLength } from './policyRules';

export { MAX_CIDR_BYTES };

export interface ParsedIPAddress {
  value: bigint;
  bits: 32 | 128;
}

/** Parse a strict dotted-decimal IPv4 address without leading zeros. */
function parseIPv4Parts(value: string): number[] | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    octets.push(octet);
  }
  return octets;
}

function parseIPv6Value(input: string): bigint | null {
  if (!input || input.includes('%') || /\s/.test(input)) return null;
  let working = input;
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    if (lastColon < 0) return null;
    const ipv4 = parseIPv4Parts(working.slice(lastColon + 1));
    if (!ipv4) return null;
    const high = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const low = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColon = working.indexOf('::');
  if (doubleColon !== -1 && working.indexOf('::', doubleColon + 1) !== -1) return null;

  let groups: string[];
  if (doubleColon !== -1) {
    const left = working.slice(0, doubleColon);
    const right = working.slice(doubleColon + 2);
    const leftGroups = left === '' ? [] : left.split(':');
    const rightGroups = right === '' ? [] : right.split(':');
    if (leftGroups.length + rightGroups.length >= 8) return null;
    const missing = 8 - leftGroups.length - rightGroups.length;
    groups = [
      ...leftGroups,
      ...Array.from({ length: missing }, () => '0'),
      ...rightGroups,
    ];
  } else {
    groups = working.split(':');
    if (groups.length !== 8) return null;
  }

  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    result = (result << 16n) | BigInt(parseInt(group, 16));
  }
  return result;
}

function formatIPv6Value(value: bigint): string {
  const groups: number[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((value >> shift) & 0xffffn));
  }

  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  let runLength = 0;
  for (let index = 0; index < groups.length; index += 1) {
    if (groups[index] === 0) {
      if (runStart === -1) runStart = index;
      runLength += 1;
      if (runLength > bestLength) {
        bestStart = runStart;
        bestLength = runLength;
      }
    } else {
      runStart = -1;
      runLength = 0;
    }
  }

  const hex = groups.map((group) => group.toString(16));
  if (bestLength < 2) return hex.join(':');
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLength).join(':');
  return `${left}::${right}`;
}

/** Parse one bare IPv4 or IPv6 literal (no brackets, zone ID, or whitespace). */
export function parseIPAddress(value: string): ParsedIPAddress | null {
  if (value.includes(':')) {
    const parsed = parseIPv6Value(value);
    return parsed === null ? null : { value: parsed, bits: 128 };
  }
  const octets = parseIPv4Parts(value);
  if (!octets) return null;
  const valueInt = (BigInt(octets[0]) << 24n)
    | (BigInt(octets[1]) << 16n)
    | (BigInt(octets[2]) << 8n)
    | BigInt(octets[3]);
  return { value: valueInt, bits: 32 };
}

/** Return the canonical dotted-decimal IPv4 literal, or null when invalid. */
export function canonicalizeIPv4(value: string): string | null {
  const octets = parseIPv4Parts(value);
  return octets === null ? null : octets.join('.');
}

/** Return the canonical RFC 5952 IPv6 literal, or null when invalid. */
export function canonicalizeIPv6(value: string): string | null {
  if (!value.includes(':')) return null;
  const parsed = parseIPv6Value(value);
  return parsed === null ? null : formatIPv6Value(parsed);
}

/** Return the canonical bare IPv4/IPv6 literal, or null when invalid. */
export function canonicalizeIPAddress(value: string): string | null {
  return canonicalizeIPv4(value) ?? canonicalizeIPv6(value);
}

/** Validate one IP/CIDR value using the same canonical network rules as the API. */
export function validateCidr(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === '') return 'IP 或 CIDR 不能为空。';
  if (utf8ByteLength(trimmed) > MAX_CIDR_BYTES) {
    return `IP 或 CIDR 超过 ${MAX_CIDR_BYTES} 字节上限。`;
  }
  if (trimmed.includes('%')) return '不支持带区域标识的 IP 地址。';
  const slash = trimmed.indexOf('/');
  if (slash !== -1 && trimmed.indexOf('/', slash + 1) !== -1) {
    return 'IP 或 CIDR 格式不正确。';
  }
  const addressText = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const address = parseIPAddress(addressText);
  if (!address) {
    return '请输入有效的 IP 或 CIDR，例如 192.0.2.0/24 或 2001:db8::/32。';
  }
  if (slash === -1) return null;

  const prefixText = trimmed.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) {
    return 'CIDR 前缀长度必须是数字。';
  }
  const prefix = Number(prefixText);
  if (prefix > address.bits) {
    return `CIDR 前缀长度必须在 0-${address.bits} 之间。`;
  }
  const hostBits = BigInt(address.bits - prefix);
  const hostMask = hostBits === 0n ? 0n : (1n << hostBits) - 1n;
  if ((address.value & hostMask) !== 0n) {
    return 'CIDR 主机位必须为 0，请填写规范网段（例如 192.0.2.0/24）。';
  }
  return null;
}
