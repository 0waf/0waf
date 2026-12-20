import { describe, expect, it } from 'vitest';
import {
  formatListenAddress,
  normalizeBindAddress,
  normalizeSiteHost,
  normalizeUpstreamAddress,
  normalizeUpstreamHost,
  parsePort,
} from './resources';

describe('normalizeBindAddress', () => {
  it('canonicalizes bare IPv4 and IPv6 addresses and trims input', () => {
    expect(normalizeBindAddress(' 192.0.2.10 ')).toBe('192.0.2.10');
    expect(normalizeBindAddress('2001:DB8::10')).toBe('2001:db8::10');
    expect(normalizeBindAddress('2001:0DB8:0000:0000:0000:0000:0000:0010')).toBe('2001:db8::10');
    expect(normalizeBindAddress('::')).toBe('::');
    expect(normalizeBindAddress('::1')).toBe('::1');
    expect(normalizeBindAddress('::ffff:192.0.2.1')).toBe('::ffff:c000:201');
    expect(normalizeBindAddress(' 2001:db8::1 ')).toBe('2001:db8::1');
  });

  it('rejects bracketed, zoned, and non-canonical inputs', () => {
    for (const value of [
      '',
      '   ',
      '[2001:db8::10]',
      '2001:db8::10]',
      '192.0.2.01',
      '192.0.2.256',
      '::ffff:192.0.2.01',
      '::ffff:192.0.2.001',
      'fe80::1%eth0',
      '2001:db8: :1',
      '2001:db8:\n:1',
      '1::2::3',
    ]) {
      expect(normalizeBindAddress(value)).toBeNull();
    }
  });
});

describe('normalizeSiteHost', () => {
  it('canonicalizes DNS, IPv4, and bracketed IPv6 hosts', () => {
    expect(normalizeSiteHost('Example.COM.')).toBe('example.com');
    expect(normalizeSiteHost('192.0.2.10')).toBe('192.0.2.10');
    expect(normalizeSiteHost('2001:DB8::10')).toBe('[2001:db8::10]');
    expect(normalizeSiteHost('[2001:DB8:0:0:0:0:0:10]')).toBe('[2001:db8::10]');
    expect(normalizeSiteHost('::ffff:192.0.2.1')).toBe('[::ffff:c000:201]');
  });

  it('rejects invalid IP literals and host characters', () => {
    for (const value of [
      '',
      '::ffff:192.0.2.01',
      '[2001:db8::10',
      '[2001:db8::10]extra',
      'http://example.com',
      'example.com/path',
      'example.com:443',
      'example.com?x=1',
      'exa mple.com',
    ]) {
      expect(normalizeSiteHost(value)).toBeNull();
    }
  });

  it('keeps the DNS fallback for non-canonical dotted hosts', () => {
    expect(normalizeSiteHost('192.0.2.01')).toBe('192.0.2.01');
  });
});

describe('normalizeUpstreamAddress', () => {
  it('canonicalizes IPv4, bracketed IPv6, and DNS server addresses', () => {
    expect(normalizeUpstreamAddress('192.0.2.10:8080')).toBe('192.0.2.10:8080');
    expect(normalizeUpstreamAddress('[2001:DB8::10]:443')).toBe('[2001:db8::10]:443');
    expect(normalizeUpstreamAddress('EXample.COM:80')).toBe('example.com:80');
    expect(normalizeUpstreamAddress(' 192.0.2.10:8080 ')).toBe('192.0.2.10:8080');
    expect(normalizeUpstreamAddress('[::ffff:192.0.2.1]:443')).toBe('[::ffff:c000:201]:443');
  });

  it('rejects invalid ports and non-canonical IP literals', () => {
    for (const value of [
      '',
      '192.0.2.10',
      '192.0.2.10:0',
      '192.0.2.10:65536',
      '192.0.2.10:',
      '[2001:db8::10]',
      '[2001:db8::10]:0',
      '[::ffff:192.0.2.01]:443',
      '[fe80::1%eth0]:443',
      '2001:db8::10:443',
      ':443',
    ]) {
      expect(normalizeUpstreamAddress(value)).toBeNull();
    }
  });

  it('keeps the DNS fallback for non-canonical dotted hosts', () => {
    expect(normalizeUpstreamAddress('192.0.2.01:80')).toBe('192.0.2.01:80');
  });
});

describe('normalizeUpstreamHost', () => {
  it('canonicalizes optional host or host:port Host headers', () => {
    expect(normalizeUpstreamHost('')).toBe('');
    expect(normalizeUpstreamHost('   ')).toBe('');
    expect(normalizeUpstreamHost('Example.COM.')).toBe('example.com');
    expect(normalizeUpstreamHost('Origin.EXAMPLE:8443')).toBe('origin.example:8443');
    expect(normalizeUpstreamHost('192.0.2.10')).toBe('192.0.2.10');
    expect(normalizeUpstreamHost('192.0.2.10:080')).toBe('192.0.2.10:80');
    expect(normalizeUpstreamHost('2001:DB8::10')).toBe('[2001:db8::10]');
    expect(normalizeUpstreamHost('[2001:DB8::10]:443')).toBe('[2001:db8::10]:443');
  });

  it('rejects invalid hosts, paths, wildcards, and ports', () => {
    for (const value of [
      'bad host',
      'http://example.com',
      'example.com/path',
      '*.example.com',
      'example.com:0',
      'example.com:65536',
      'example.com:',
      'example.com:abc',
      ':8080',
      '[2001:db8::10',
      '[2001:db8::10]extra',
      '[2001:db8::10]:0',
      'example.com;evil',
    ]) {
      expect(normalizeUpstreamHost(value)).toBeNull();
    }
  });
});

describe('listener helpers', () => {
  it('parses ports and formats listener addresses', () => {
    expect(parsePort(' 443 ')).toBe(443);
    expect(parsePort('0')).toBeNull();
    expect(parsePort('65536')).toBeNull();
    expect(parsePort('abc')).toBeNull();
    expect(formatListenAddress('', 80)).toBe('*:80');
    expect(formatListenAddress('192.0.2.10', 443)).toBe('192.0.2.10:443');
    expect(formatListenAddress('2001:db8::10', 443)).toBe('[2001:db8::10]:443');
  });
});
