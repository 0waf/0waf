import type {
  ImportCertificateInput,
  RotateCertificateInput,
} from '../../api/types';

export interface CertificateFormState {
  name: string;
  certificate_pem: string;
  private_key_pem: string;
}

export type CertificateFieldErrors = Partial<Record<keyof CertificateFormState, string>>;

export interface RotateFormState {
  certificate_pem: string;
  private_key_pem: string;
}

export type RotateFieldErrors = Partial<Record<keyof RotateFormState, string>>;

export const EMPTY_CERTIFICATE_FORM: CertificateFormState = {
  name: '',
  certificate_pem: '',
  private_key_pem: '',
};

export const EMPTY_ROTATE_FORM: RotateFormState = {
  certificate_pem: '',
  private_key_pem: '',
};

const CERTIFICATE_NAME_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

function validatePemPair(
  certificatePem: string,
  privateKeyPem: string,
  messages: { certificate: string; privateKey: string },
  errors: { certificate_pem?: string; private_key_pem?: string },
): void {
  if (!certificatePem.trim()) {
    errors.certificate_pem = messages.certificate;
  }
  if (!privateKeyPem.trim()) {
    errors.private_key_pem = messages.privateKey;
  }
}

export function validateCertificateForm(form: CertificateFormState): {
  input: ImportCertificateInput | null;
  errors: CertificateFieldErrors;
} {
  const errors: CertificateFieldErrors = {};
  const name = form.name.trim();
  if (!name) {
    errors.name = '请输入证书名称。';
  } else if (!CERTIFICATE_NAME_PATTERN.test(name)) {
    errors.name = '名称必须为 1-64 个字符，只允许字母、数字、-、_、.。';
  }
  validatePemPair(
    form.certificate_pem,
    form.private_key_pem,
    {
      certificate: '请粘贴 PEM 证书链。',
      privateKey: '请粘贴未加密的 PEM 私钥。',
    },
    errors,
  );
  if (Object.keys(errors).length > 0) {
    return { input: null, errors };
  }
  return {
    input: {
      name,
      certificate_pem: form.certificate_pem,
      private_key_pem: form.private_key_pem,
    },
    errors,
  };
}

export function validateRotateForm(form: RotateFormState): {
  input: RotateCertificateInput | null;
  errors: RotateFieldErrors;
} {
  const errors: RotateFieldErrors = {};
  validatePemPair(
    form.certificate_pem,
    form.private_key_pem,
    {
      certificate: '请粘贴新的 PEM 证书链。',
      privateKey: '请粘贴新的未加密 PEM 私钥。',
    },
    errors,
  );
  if (Object.keys(errors).length > 0) {
    return { input: null, errors };
  }
  return {
    input: {
      certificate_pem: form.certificate_pem,
      private_key_pem: form.private_key_pem,
    },
    errors,
  };
}
