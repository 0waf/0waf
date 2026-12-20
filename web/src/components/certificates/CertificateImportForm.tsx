import type { FormEvent } from 'react';
import { Field, InlineNote, Panel, fieldClass } from '../ui';
import type {
  CertificateFieldErrors,
  CertificateFormState,
} from '../../lib/certificates/forms';
import { CertificateProblem } from './CertificateProblem';

export function CertificateImportForm({
  form,
  fieldErrors,
  error,
  importing,
  onChange,
  onSubmit,
  onReset,
}: {
  form: CertificateFormState;
  fieldErrors: CertificateFieldErrors;
  error: unknown;
  importing: boolean;
  onChange: <K extends keyof CertificateFormState>(
    key: K,
    value: CertificateFormState[K],
  ) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  onReset: () => void;
}) {
  return (
    <Panel
      title="导入证书"
      subtitle="粘贴 PEM 证书链与未加密私钥。"
      className="create-panel"
    >
      <form className="panel-body stack gap-16" onSubmit={(event) => void onSubmit(event)}>
        <div className="stack gap-14">
          <Field
            label="证书名称"
            htmlFor="certificate-name"
            required
            hint="1-64 个字母、数字、-、_ 或 .，用于识别证书。"
            error={fieldErrors.name}
          >
            <input
              id="certificate-name"
              name="name"
              className={fieldClass('input mono', fieldErrors.name)}
              value={form.name}
              autoComplete="off"
              spellCheck={false}
              placeholder="example.com-2026"
              onChange={(event) => onChange('name', event.target.value)}
            />
          </Field>
          <Field
            label="证书链 PEM"
            htmlFor="certificate-pem"
            required
            hint="粘贴完整证书链，包含叶证书与中间证书（如有）。"
            error={fieldErrors.certificate_pem}
          >
            <textarea
              id="certificate-pem"
              name="certificate_pem"
              className={fieldClass('textarea mono certificate-pem', fieldErrors.certificate_pem)}
              value={form.certificate_pem}
              autoComplete="off"
              spellCheck={false}
              rows={6}
              placeholder="-----BEGIN CERTIFICATE-----..."
              onChange={(event) => onChange('certificate_pem', event.target.value)}
            />
          </Field>
          <Field
            label="私钥 PEM"
            htmlFor="certificate-private-key-pem"
            required
            hint="粘贴未加密的 PEM 私钥，导入成功后会清空该输入框。"
            error={fieldErrors.private_key_pem}
          >
            <textarea
              id="certificate-private-key-pem"
              name="private_key_pem"
              className={fieldClass('textarea mono certificate-pem', fieldErrors.private_key_pem)}
              value={form.private_key_pem}
              autoComplete="off"
              spellCheck={false}
              rows={6}
              placeholder="-----BEGIN PRIVATE KEY-----..."
              onChange={(event) => onChange('private_key_pem', event.target.value)}
            />
          </Field>
        </div>

        <InlineNote tone="info">
          私钥仅用于本次导入，不会在浏览器中保存。
        </InlineNote>

        {Boolean(error) && <CertificateProblem action="import" error={error} />}

        <div className="form-actions">
          <button type="submit" className="button primary" disabled={importing}>
            {importing && <span className="spinner" aria-hidden="true" />}
            {importing ? '导入中…' : '导入证书'}
          </button>
          <button
            type="button"
            className="button"
            disabled={importing || (!form.name && !form.certificate_pem && !form.private_key_pem)}
            onClick={onReset}
          >
            清空表单
          </button>
        </div>
      </form>
    </Panel>
  );
}
