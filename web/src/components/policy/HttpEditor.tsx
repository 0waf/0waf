import type { HttpPolicy } from '../../api/types';
import {
  MAX_HTTP_BODY_BYTES,
  MAX_HTTP_HEADER_BYTES,
  MAX_HTTP_HEADER_COUNT,
  MAX_HTTP_UPLOAD_BYTES,
  MAX_HTTP_URL_BYTES,
  MIN_HTTP_BODY_BYTES,
  MIN_HTTP_HEADER_BYTES,
  MIN_HTTP_HEADER_COUNT,
  MIN_HTTP_UPLOAD_BYTES,
  MIN_HTTP_URL_BYTES,
  type FieldValidation,
} from '../../lib/policy';
import { formatBytes } from '../../lib/format';
import { Field, Toggle, fieldClass } from '../ui';
import {
  MethodsChecklist,
  TextListInput,
  ValidationErrors,
} from './primitives';

export function HttpEditor({
  policy,
  onChange,
  validation,
}: {
  policy: HttpPolicy;
  onChange: (mutate: (next: HttpPolicy) => void) => void;
  validation: FieldValidation;
}) {
  const setNumber = (
    field: 'max_url_bytes'
      | 'max_header_count'
      | 'max_header_bytes'
      | 'max_body_bytes'
      | 'max_upload_bytes',
    value: string,
  ) => {
    onChange((next) => {
      next[field] = value === '' ? 0 : Number(value);
    });
  };

  return (
    <section className="stack gap-10" role="region" aria-label="HTTP 限制">
      <div className="form-section-title">HTTP 限制</div>
      <div className="form-grid three">
        <div className="form-switch-cell">
          <Toggle
            label="启用 HTTP 限制"
            description="限制请求方法、URL、请求头与请求体大小"
            checked={policy.enabled}
            onChange={(checked) => onChange((next) => {
              next.enabled = checked;
            })}
          />
        </div>
        <MethodsChecklist
          label="允许的请求方法"
          ariaPrefix="允许方法"
          value={policy.allowed_methods}
          hint="不选择表示不限制方法"
          error={validation.fieldErrors.allowed_methods}
          onChange={(methods) => onChange((next) => {
            next.allowed_methods = methods;
          })}
        />
        <Field
          label="最大 URL 长度（字节）"
          htmlFor="http-max-url"
          error={validation.fieldErrors.max_url_bytes}
          hint={`当前约 ${formatBytes(policy.max_url_bytes)}；上限 ${formatBytes(MAX_HTTP_URL_BYTES)}`}
        >
          <input
            id="http-max-url"
            className={fieldClass('input', validation.fieldErrors.max_url_bytes)}
            type="number"
            min={MIN_HTTP_URL_BYTES}
            max={MAX_HTTP_URL_BYTES}
            value={policy.max_url_bytes}
            onChange={(event) => setNumber('max_url_bytes', event.target.value)}
          />
        </Field>
        <Field
          label="最大请求头数量（个）"
          htmlFor="http-max-header-count"
          error={validation.fieldErrors.max_header_count}
          hint="允许的请求头个数上限"
        >
          <input
            id="http-max-header-count"
            className={fieldClass('input', validation.fieldErrors.max_header_count)}
            type="number"
            min={MIN_HTTP_HEADER_COUNT}
            max={MAX_HTTP_HEADER_COUNT}
            value={policy.max_header_count}
            onChange={(event) => setNumber('max_header_count', event.target.value)}
          />
        </Field>
        <Field
          label="最大请求头大小（字节）"
          htmlFor="http-max-header-bytes"
          error={validation.fieldErrors.max_header_bytes}
          hint={`当前约 ${formatBytes(policy.max_header_bytes)}；含 URL 长度`}
        >
          <input
            id="http-max-header-bytes"
            className={fieldClass('input', validation.fieldErrors.max_header_bytes)}
            type="number"
            min={MIN_HTTP_HEADER_BYTES}
            max={MAX_HTTP_HEADER_BYTES}
            value={policy.max_header_bytes}
            onChange={(event) => setNumber('max_header_bytes', event.target.value)}
          />
        </Field>
        <Field
          label="最大请求体大小（字节）"
          htmlFor="http-max-body-bytes"
          error={validation.fieldErrors.max_body_bytes}
          hint={`当前约 ${formatBytes(policy.max_body_bytes)}`}
        >
          <input
            id="http-max-body-bytes"
            className={fieldClass('input', validation.fieldErrors.max_body_bytes)}
            type="number"
            min={MIN_HTTP_BODY_BYTES}
            max={MAX_HTTP_BODY_BYTES}
            value={policy.max_body_bytes}
            onChange={(event) => setNumber('max_body_bytes', event.target.value)}
          />
        </Field>
        <Field
          label="最大上传大小（字节）"
          htmlFor="http-max-upload-bytes"
          error={validation.fieldErrors.max_upload_bytes}
          hint={`当前约 ${formatBytes(policy.max_upload_bytes)}；不能超过最大请求体大小`}
        >
          <input
            id="http-max-upload-bytes"
            className={fieldClass('input', validation.fieldErrors.max_upload_bytes)}
            type="number"
            min={MIN_HTTP_UPLOAD_BYTES}
            max={MAX_HTTP_UPLOAD_BYTES}
            value={policy.max_upload_bytes}
            onChange={(event) => setNumber('max_upload_bytes', event.target.value)}
          />
        </Field>
      </div>
      <TextListInput
        id="http-content-types"
        label="允许的 Content-Type"
        value={policy.allowed_content_types}
        hint="逗号或换行分隔，例如 application/json、text/html；留空表示不限制"
        error={validation.fieldErrors.allowed_content_types}
        placeholder={'application/json\ntext/html'}
        onChange={(values) => onChange((next) => {
          next.allowed_content_types = values;
        })}
      />
      <ValidationErrors errors={validation.generalErrors} />
    </section>
  );
}
