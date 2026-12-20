import { describe, expect, it } from 'vitest';
import {
  MAX_CIDR_BYTES,
  canonicalizeIPAddress,
  canonicalizeIPv4,
  canonicalizeIPv6,
  parseIPAddress,
  validateCidr,
} from './ip';

describe('IPv4 parsing and canonicalization', () => {
  it('accepts canonical dotted-decimal addresses', () => {
    expect(canonicalizeIPv4('192.0.2.10')).toBe('192.0.2.10');
    expect(canonicalizeIPv4('0.0.0.0')).toBe('0.0.0.0');
    expect(canonicalizeIPv4('255.255.255.255')).toBe('255.255.255.255');
    expect(canonicalizeIPv4('1.2.3.4')).toBe('1.2.3.4');
  });

  it('rejects leading zeros, out-of-range octets, and malformed input', () => {
    for (const value of [
      '',
      '192.0.2',
      '192.0.2.1.5',
      '192.0.2.256',
      '192.0.2.-1',
      '192.0.2.01',
      '192.00.2.1',
      '001.2.3.4',
      ' 192.0.2.1',
      '192.0.2.1 ',
      '192.0.2.0x1',
    ]) {
      expect(canonicalizeIPv4(value)).toBeNull();
      expect(canonicalizeIPAddress(value)).toBeNull();
    }
  });

  it('parses IPv4 values into 32-bit bigint addresses', () => {
    expect(parseIPAddress('192.0.2.1')).toEqual({ value: 0xc0000201n, bits: 32 });
    expect(parseIPAddress('0.0.0.0')).toEqual({ value: 0n, bits: 32 });
    expect(parseIPAddress('255.255.255.255')).toEqual({ value: 0xffffffffn, bits: 32 });
  });
});

describe('IPv6 parsing and canonicalization', () => {
  it('canonicalizes compressed, uppercase, and zero-padded addresses per RFC 5952', () => {
    expect(canonicalizeIPv6('2001:0DB8:0000:0000:0000:0000:0000:0001')).toBe('2001:db8::1');
    expect(canonicalizeIPv6('2001:db8::1')).toBe('2001:db8::1');
    expect(canonicalizeIPv6('2001:db8::')).toBe('2001:db8::');
    expect(canonicalizeIPv6('::1')).toBe('::1');
    expect(canonicalizeIPv6('0:0:0:0:0:0:0:0')).toBe('::');
    expect(canonicalizeIPv6('::')).toBe('::');
    expect(canonicalizeIPv6('1:0:2:3:4:5:6:7')).toBe('1:0:2:3:4:5:6:7');
    expect(canonicalizeIPv6('1:0:0:2:0:0:0:3')).toBe('1:0:0:2::3');
    expect(canonicalizeIPv6('0:0:1:0:0:2:3:4')).toBe('::1:0:0:2:3:4');
    expect(canonicalizeIPv6('0001::0001')).toBe('1::1');
  });

  it('canonicalizes IPv4-mapped and embedded IPv4 forms consistently', () => {
    expect(canonicalizeIPv6('::ffff:192.0.2.1')).toBe('::ffff:c000:201');
    expect(canonicalizeIPv6('0:0:0:0:0:ffff:192.0.2.1')).toBe('::ffff:c000:201');
    expect(canonicalizeIPv6('::192.0.2.1')).toBe('::c000:201');
    expect(canonicalizeIPv6('1:2:3:4:5:6:192.0.2.1')).toBe('1:2:3:4:5:6:c000:201');
    expect(canonicalizeIPv6('::ffff:0.0.0.0')).toBe('::ffff:0:0');
    expect(parseIPAddress('::ffff:192.0.2.1')).toEqual({
      value: 0xffffc0000201n,
      bits: 128,
    });
  });

  it('rejects malformed IPv6 and non-canonical IPv4 tails', () => {
    for (const value of [
      '',
      ':',
      ':::',
      '1::2::3',
      '1:2:3:4:5:6:7:8:9',
      '1:2:3:4:5:6:7',
      '1:2:3:4:5:6:7:8::',
      '12345::',
      '2001:db8::g',
      '::ffff:192.0.2.01',
      '::ffff:192.0.2.001',
      '::ffff:1.2.3',
      'fe80::1%eth0',
      '2001:db8::1 ',
      '2001:db8: :1',
      '2001:db8:\n:1',
      '2001:db8:\t:1',
    ]) {
      expect(canonicalizeIPv6(value)).toBeNull();
      expect(parseIPAddress(value)).toBeNull();
    }
  });
});

describe('validateCidr', () => {
  it('accepts valid canonical IPv4/IPv6 addresses and networks', () => {
    for (const value of [
      '192.0.2.0/24',
      '192.0.2.10',
      '192.0.2.0/32',
      '0.0.0.0/0',
      ' 192.0.2.0/24 ',
      '2001:db8::/32',
      '2001:db8::1',
      '2001:0DB8:0000:0000:0000:0000:0000:0000/32',
      '::1',
      '::/0',
      '::1/128',
      '::ffff:192.0.2.0/120',
    ]) {
      expect(validateCidr(value)).toBeNull();
    }
  });

  it('keeps existing error messages for invalid IP/CIDR input', () => {
    expect(validateCidr('')).toBe('IP 或 CIDR 不能为空。');
    expect(validateCidr('   ')).toBe('IP 或 CIDR 不能为空。');
    expect(validateCidr('1'.repeat(MAX_CIDR_BYTES + 1))).toBe(
      `IP 或 CIDR 超过 ${MAX_CIDR_BYTES} 字节上限。`,
    );
    expect(validateCidr('fe80::1%eth0')).toBe('不支持带区域标识的 IP 地址。');
    expect(validateCidr('fe80::1%eth0/64')).toBe('不支持带区域标识的 IP 地址。');
    expect(validateCidr('192.0.2.0/24/8')).toBe('IP 或 CIDR 格式不正确。');
    expect(validateCidr('not-a-cidr')).toBe(
      '请输入有效的 IP 或 CIDR，例如 192.0.2.0/24 或 2001:db8::/32。',
    );
    expect(validateCidr('192.0.2.01/24')).toBe(
      '请输入有效的 IP 或 CIDR，例如 192.0.2.0/24 或 2001:db8::/32。',
    );
    expect(validateCidr('::ffff:192.0.2.01')).toBe(
      '请输入有效的 IP 或 CIDR，例如 192.0.2.0/24 或 2001:db8::/32。',
    );
    expect(validateCidr('192.0.2.0/abc')).toBe('CIDR 前缀长度必须是数字。');
    expect(validateCidr('192.0.2.0/')).toBe('CIDR 前缀长度必须是数字。');
    expect(validateCidr('192.0.2.0/33')).toBe('CIDR 前缀长度必须在 0-32 之间。');
    expect(validateCidr('2001:db8::/129')).toBe('CIDR 前缀长度必须在 0-128 之间。');
    expect(validateCidr('192.0.2.1/24')).toBe(
      'CIDR 主机位必须为 0，请填写规范网段（例如 192.0.2.0/24）。',
    );
    expect(validateCidr('2001:db8::1/32')).toBe(
      'CIDR 主机位必须为 0，请填写规范网段（例如 192.0.2.0/24）。',
    );
    expect(validateCidr('::ffff:192.0.2.1/96')).toBe(
      'CIDR 主机位必须为 0，请填写规范网段（例如 192.0.2.0/24）。',
    );
  });

  it('keeps the existing validation order', () => {
    const longZoned = `${'a'.repeat(MAX_CIDR_BYTES)}%`;
    expect(validateCidr(longZoned)).toBe(`IP 或 CIDR 超过 ${MAX_CIDR_BYTES} 字节上限。`);
    expect(validateCidr('fe80::1%eth0/64/8')).toBe('不支持带区域标识的 IP 地址。');
    expect(validateCidr('not-an-ip/999')).toBe(
      '请输入有效的 IP 或 CIDR，例如 192.0.2.0/24 或 2001:db8::/32。',
    );
    expect(validateCidr('192.0.2.1/33')).toBe('CIDR 前缀长度必须在 0-32 之间。');
  });

  it('agrees with canonicalization on which IP literals are valid', () => {
    const samples = [
      '192.0.2.1',
      '192.0.2.01',
      '2001:DB8::1',
      '::',
      '::ffff:192.0.2.1',
      '::ffff:192.0.2.01',
      'fe80::1%eth0',
      '2001:db8::1::2',
    ];
    for (const sample of samples) {
      expect(validateCidr(sample) === null).toBe(canonicalizeIPAddress(sample) !== null);
    }
  });
});
