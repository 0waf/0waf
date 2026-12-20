import type {
  Certificate,
  CertificateAPIKeyStatus,
  CertificateImportRecord,
  CertificateRecord,
  ImportCertificateInput,
  RotateCertificateInput,
} from '../types';
import { optionalStrongETag, type Transport } from '../transport';

export interface CertificateEndpoints {
  listCertificates(): Promise<Certificate[]>;
  getCertificate(id: string): Promise<CertificateRecord>;
  importCertificate(input: ImportCertificateInput): Promise<CertificateImportRecord>;
  deleteCertificate(id: string, etag?: string | null): Promise<void>;
  rotateCertificate(
    id: string,
    input: RotateCertificateInput,
    etag?: string | null,
  ): Promise<CertificateRecord>;
  rematerializeCertificate(
    id: string,
    etag?: string | null,
    ): Promise<CertificateRecord>;
  getCertificateAPIKey(): Promise<CertificateAPIKeyStatus>;
  setCertificateAPIKey(apiKey: string): Promise<CertificateAPIKeyStatus>;
  deleteCertificateAPIKey(): Promise<void>;
}

export function createCertificateEndpoints(transport: Transport): CertificateEndpoints {
  return {
    async listCertificates() {
      const { body } = await transport.request<Certificate[]>('/certificates');
      return body;
    },

    async getCertificate(id) {
      const { body, etag } = await transport.request<Certificate>(
        `/certificates/${encodeURIComponent(id)}`,
      );
      return { ...body, etag };
    },

    async importCertificate(input) {
      const { body, etag, location } = await transport.jsonRequest<Certificate>(
        '/certificates',
        'POST',
        {
          name: input.name,
          certificate_pem: input.certificate_pem,
          private_key_pem: input.private_key_pem,
        },
      );
      return { ...body, etag, location };
    },

    async deleteCertificate(id, etag) {
      await transport.request<void>(
        `/certificates/${encodeURIComponent(id)}`,
        { method: 'DELETE' },
        { etag: optionalStrongETag(etag, '删除证书'), allowEmpty: true },
      );
    },

    async rotateCertificate(id, input, etag) {
      const { body, etag: responseEtag } = await transport.jsonRequest<Certificate>(
        `/certificates/${encodeURIComponent(id)}/rotate`,
        'POST',
        {
          certificate_pem: input.certificate_pem,
          private_key_pem: input.private_key_pem,
        },
        { etag: optionalStrongETag(etag, '轮换证书') },
      );
      return { ...body, etag: responseEtag };
    },

    async rematerializeCertificate(id, etag) {
      const { body, etag: responseEtag } = await transport.request<Certificate>(
        `/certificates/${encodeURIComponent(id)}/rematerialize`,
        { method: 'POST' },
        { etag: optionalStrongETag(etag, '重新物化证书') },
      );
      return { ...body, etag: responseEtag };
    },

    async getCertificateAPIKey() {
      const { body } = await transport.request<CertificateAPIKeyStatus>(
        '/certificates/api-key',
      );
      return body;
    },

    async setCertificateAPIKey(apiKey) {
      const { body } = await transport.jsonRequest<CertificateAPIKeyStatus>(
        '/certificates/api-key',
        'PUT',
        { api_key: apiKey },
      );
      return body;
    },

    async deleteCertificateAPIKey() {
      await transport.request<void>(
        '/certificates/api-key',
        { method: 'DELETE' },
        { allowEmpty: true },
      );
    },
  };
}
