import { vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { createHttpClient } from '../api/client';
import { ApiProvider } from '../api/context';
import type { Certificate } from '../api/types';
import { ToastProvider } from '../state/ToastContext';
import { CertificatesPage } from './CertificatesPage';
import { problemResponse as sharedProblemResponse } from '../test/http';

export const fetchMock = vi.fn();

export function problem(
  status: number,
  title: string,
  detail: string,
  headers: Record<string, string> = {},
): Response {
  return sharedProblemResponse(status, title, detail, { headers });
}

export const validCertificate: Certificate = {
  id: 'cert_01jexample',
  name: 'example_com_2026',
  common_name: 'app.example.com',
  sans: {
    dns_names: ['app.example.com', 'www.example.com'],
    ip_addresses: ['192.0.2.10'],
    email_addresses: ['ops@example.com'],
    uris: ['spiffe://example.com/waf'],
  },
  issuer: 'CN=Example Test CA,O=Example',
  serial: '0a1b2c3d',
  not_before: '2026-12-01T00:00:00Z',
  not_after: '2027-03-01T00:00:00Z',
  fingerprint_sha256: 'a'.repeat(64),
  cert_sha256: 'b'.repeat(64),
  chain_length: 2,
  expired: false,
  not_yet_valid: false,
  status: 'valid',
  key_fingerprint: 'c'.repeat(64),
  key_version: 'v1',
  certificate_path: '/var/lib/waf/certs/cert_01jexample/fullchain.pem',
  key_path: '/var/lib/waf/certs/cert_01jexample/key.pem',
  created_at: '2026-12-15T09:00:00Z',
  updated_at: '2026-12-15T09:05:00Z',
};

export const expiredCertificate: Certificate = {
  ...validCertificate,
  id: 'cert_expired',
  name: 'expired_example_com',
  common_name: 'expired.example.com',
  sans: {
    dns_names: ['expired.example.com'],
    ip_addresses: [],
    email_addresses: [],
    uris: [],
  },
  issuer: 'CN=Old Test CA',
  not_before: '2025-01-01T00:00:00Z',
  not_after: '2026-01-01T00:00:00Z',
  fingerprint_sha256: 'd'.repeat(64),
  chain_length: 1,
  expired: true,
  not_yet_valid: false,
  status: 'expired',
  certificate_path: '/var/lib/waf/certs/cert_expired/fullchain.pem',
  key_path: '/var/lib/waf/certs/cert_expired/key.pem',
};

export const futureCertificate: Certificate = {
  ...validCertificate,
  id: 'cert_future',
  name: 'future_example_com',
  common_name: 'future.example.com',
  sans: {
    dns_names: ['future.example.com'],
    ip_addresses: [],
    email_addresses: [],
    uris: [],
  },
  issuer: 'CN=Future Test CA',
  not_before: '2027-01-01T00:00:00Z',
  not_after: '2028-01-01T00:00:00Z',
  fingerprint_sha256: 'e'.repeat(64),
  chain_length: 3,
  expired: false,
  not_yet_valid: true,
  status: 'not_yet_valid',
  certificate_path: '/var/lib/waf/certs/cert_future/fullchain.pem',
  key_path: '/var/lib/waf/certs/cert_future/key.pem',
};

export const rotatedCertificate: Certificate = {
  ...validCertificate,
  common_name: 'rotated.example.com',
  sans: {
    dns_names: ['rotated.example.com', 'www.rotated.example.com'],
    ip_addresses: ['192.0.2.20'],
    email_addresses: [],
    uris: [],
  },
  issuer: 'CN=Rotated Test CA,O=Example',
  serial: '1f2e3d4c',
  not_before: '2026-12-15T10:00:00Z',
  not_after: '2027-04-01T00:00:00Z',
  fingerprint_sha256: 'f'.repeat(64),
  cert_sha256: '9'.repeat(64),
  chain_length: 2,
  updated_at: '2026-12-15T10:05:00Z',
};

export function renderPage(options: { csrfToken?: string } = {}) {
  const client = createHttpClient({
    baseUrl: '/api/v1',
    fetchImpl: fetchMock as unknown as typeof fetch,
  });
  if (options.csrfToken) client.setCsrfToken(options.csrfToken);
  return {
    client,
    ...render(
      <ApiProvider client={client}>
        <ToastProvider>
          <MemoryRouter initialEntries={['/certificates']}>
            <CertificatesPage />
          </MemoryRouter>
        </ToastProvider>
      </ApiProvider>,
    ),
  };
}

export function panelFor(heading: string): HTMLElement {
  return screen.getByRole('heading', { name: heading }).closest('section') as HTMLElement;
}

export function primaryText(root: HTMLElement): string {
  const clone = root.cloneNode(true) as HTMLElement;
  clone.querySelectorAll('details.advanced-details').forEach((element) => element.remove());
  return clone.textContent ?? '';
}

export function advancedText(root: HTMLElement): string {
  return Array.from(root.querySelectorAll('details.advanced-details'))
    .map((element) => element.textContent ?? '')
    .join(' ');
}

export const fakeCertificatePem = '-----BEGIN CERTIFICATE-----\nTEST_CERTIFICATE_ONLY\n-----END CERTIFICATE-----';
export const fakePrivateKeyPem = '-----BEGIN PRIVATE KEY-----\nTEST_PRIVATE_KEY_ONLY\n-----END PRIVATE KEY-----';
