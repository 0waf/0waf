import type { FormEvent } from 'react';
import { Field, InlineNote, fieldClass } from '../ui';
import type { RotateFieldErrors, RotateFormState } from '../../lib/certificates/forms';

export function RotateCertificateForm({
  form,
  fieldErrors,
  rotating,
  disabled,
  onChange,
  onSubmit,
  onCancel,
}: {
  form: RotateFormState;
  fieldErrors: RotateFieldErrors;
  rotating: boolean;
  disabled: boolean;
  onChange: <K extends keyof RotateFormState>(
    key: K,
    value: RotateFormState[K],
  ) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => Promise<void>;
  onCancel: () => void;
}) {
  return (
    <form
      className="stack gap-10 form-block"
      aria-label="轮换证书表单"
      onSubmit={(event) => void onSubmit(event)}
    >
      <div className="form-section-title">轮换证书</div>
      <InlineNote tone="warn">
        轮换会替换当前证书材料并保留证书名称，成功后输入框会立即清空。
      </InlineNote>
      <Field
        label="新证书链 PEM"
        htmlFor="rotate-certificate-pem"
        required
        hint="粘贴新的完整证书链。"
        error={fieldErrors.certificate_pem}
      >
        <textarea
          id="rotate-certificate-pem"
          name="rotate_certificate_pem"
          className={fieldClass('textarea mono certificate-pem', fieldErrors.certificate_pem)}
          value={form.certificate_pem}
          autoComplete="off"
          spellCheck={false}
          rows={5}
          placeholder="-----BEGIN CERTIFICATE-----..."
          onChange={(event) => onChange('certificate_pem', event.target.value)}
        />
      </Field>
      <Field
        label="新私钥 PEM"
        htmlFor="rotate-private-key-pem"
        required
        hint="粘贴新的未加密 PEM 私钥，成功后清空。"
        error={fieldErrors.private_key_pem}
      >
        <textarea
          id="rotate-private-key-pem"
          name="rotate_private_key_pem"
          className={fieldClass('textarea mono certificate-pem', fieldErrors.private_key_pem)}
          value={form.private_key_pem}
          autoComplete="off"
          spellCheck={false}
          rows={5}
          placeholder="-----BEGIN PRIVATE KEY-----..."
          onChange={(event) => onChange('private_key_pem', event.target.value)}
        />
      </Field>
      <div className="form-actions">
        <button type="submit" className="button primary" disabled={disabled}>
          {rotating && <span className="spinner" aria-hidden="true" />}
          {rotating ? '轮换中…' : '确认轮换'}
        </button>
        <button
          type="button"
          className="button"
          disabled={disabled}
          onClick={onCancel}
        >
          取消轮换
        </button>
      </div>
    </form>
  );
}
