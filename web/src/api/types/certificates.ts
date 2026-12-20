/** Structured SAN metadata returned by the certificate API. */
export interface CertificateSANs {
  dns_names: string[];
  ip_addresses: string[];
  email_addresses: string[];
  uris: string[];
}

/**
 * Certificate metadata returned by `GET /api/v1/certificates`.
 * The control plane never returns certificate or private-key PEM.
 */
export interface Certificate {
  id: string;
  name: string;
  common_name: string;
  sans: CertificateSANs;
  issuer: string;
  serial: string;
  not_before: string;
  not_after: string;
  fingerprint_sha256: string;
  cert_sha256: string;
  chain_length: number;
  expired: boolean;
  not_yet_valid: boolean;
  /** `valid`, `expired`, `not_yet_valid`, or a future server status. */
  status: string;
  key_fingerprint: string;
  key_version: string;
  certificate_path: string;
  key_path: string;
  created_at: string;
  updated_at: string;
}

/** Certificate detail plus the strong ETag captured from the response header. */
export interface CertificateRecord extends Certificate {
  etag: string | null;
}

/** 201 import response with captured strong ETag and Location header. */
export interface CertificateImportRecord extends CertificateRecord {
  location: string | null;
}

/** Strict JSON body for `POST /api/v1/certificates`. */
export interface ImportCertificateInput {
  name: string;
  certificate_pem: string;
  private_key_pem: string;
}

/** Strict JSON body for `POST /api/v1/certificates/{id}/rotate`. */
export interface RotateCertificateInput {
  certificate_pem: string;
  private_key_pem: string;
}

/** Status of the UI-configurable external certificate API key. */
export interface CertificateAPIKeyStatus {
  configured: boolean;
  updated_at?: string;
}
