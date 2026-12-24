import { Plus, RotateCcw, Trash2 } from 'lucide-react';
import { formatBytes } from '../lib/format';
import {
  MAX_CLIENT_MAX_BODY_SIZE_BYTES,
  MAX_REQUEST_HEADER_NAME_BYTES,
  MAX_REQUEST_HEADER_VALUE_BYTES,
} from '../lib/requestHeaders';
import {
  defaultRequestHeaderDrafts,
  emptyRequestHeaderDraft,
  type SiteConfigForm,
  type SiteConfigValidation,
} from '../lib/siteConfig';
import { Field, fieldClass } from './ui';

export function SiteRequestOptionsEditor({
  form,
  validation,
  onChange,
  disabled = false,
}: {
  form: SiteConfigForm;
  validation: SiteConfigValidation;
  onChange: (next: SiteConfigForm) => void;
  disabled?: boolean;
}) {
  const updateHeader = (
    key: string,
    patch: Partial<SiteConfigForm['request_headers'][number]>,
  ) => {
    onChange({
      ...form,
      request_headers: form.request_headers.map((header) => (
        header.key === key ? { ...header, ...patch } : header
      )),
    });
  };
  const addHeader = () => {
    onChange({
      ...form,
      request_headers: [...form.request_headers, emptyRequestHeaderDraft()],
    });
  };
  const removeHeader = (key: string) => {
    onChange({
      ...form,
      request_headers: form.request_headers.filter((header) => header.key !== key),
    });
  };
  const resetHeaders = () => {
    onChange({
      ...form,
      request_headers: defaultRequestHeaderDrafts(),
    });
  };

  const clientMaxValue = Number(form.client_max_body_size.trim());
  const clientMaxHint = form.client_max_body_size.trim() === '0'
    ? '0 表示不限制请求体大小（client_max_body_size 0）。'
    : Number.isInteger(clientMaxValue) && clientMaxValue > 0
      ? `当前约 ${formatBytes(clientMaxValue)}；超过该大小由 NGINX 返回 413。`
      : `0 表示不限制；正数单位为字节，最大 ${MAX_CLIENT_MAX_BODY_SIZE_BYTES} 字节。`;

  return (
    <div className="stack gap-16">
      <section className="stack gap-10" role="region" aria-label="上游请求头">
        <div className="section-heading">
          <div>
            <div className="form-section-title">上游请求头</div>
            <span className="micro muted">
              保存为发往上游的 proxy_set_header 指令；支持 NGINX 变量（如 $remote_addr、$scheme）。
              Host、Connection、Upgrade、Content-Length、Transfer-Encoding 由系统保留。
            </span>
          </div>
          <div className="actions">
            <button
              type="button"
              className="button small"
              onClick={resetHeaders}
              disabled={disabled}
            >
              <RotateCcw size={13} /> 恢复默认
            </button>
            <button
              type="button"
              className="button small"
              onClick={addHeader}
              disabled={disabled}
            >
              <Plus size={13} /> 添加请求头
            </button>
          </div>
        </div>

        {validation.requestHeadersError && (
          <span className="error-text" role="alert">
            {validation.requestHeadersError}
          </span>
        )}

        {form.request_headers.length === 0 && (
          <div className="empty-inline">
            未配置附加请求头；系统仍会生成 Host、Upgrade 与 Connection 请求头。
          </div>
        )}

        {form.request_headers.map((header, index) => {
          const errors = validation.requestHeaderErrors[header.key] ?? {};
          const invalid = Object.keys(errors).length > 0;
          return (
            <div
              key={header.key}
              className="form-grid three"
              style={{
                padding: 12,
                border: `1px solid ${invalid ? 'var(--danger)' : 'var(--line)'}`,
                borderRadius: 6,
                background: 'var(--surface-3)',
                alignItems: 'start',
              }}
            >
              <Field
                label={`请求头 ${index + 1} 名称`}
                htmlFor={`site-request-header-name-${header.key}`}
                error={errors.name}
                hint={`最多 ${MAX_REQUEST_HEADER_NAME_BYTES} 字节`}
              >
                <input
                  id={`site-request-header-name-${header.key}`}
                  className={fieldClass('input mono', errors.name)}
                  value={header.name}
                  disabled={disabled}
                  autoComplete="off"
                  placeholder="X-Real-IP"
                  onChange={(event) => updateHeader(header.key, {
                    name: event.target.value,
                  })}
                />
              </Field>
              <Field
                label={`请求头 ${index + 1} 值`}
                htmlFor={`site-request-header-value-${header.key}`}
                error={errors.value}
                hint={`最多 ${MAX_REQUEST_HEADER_VALUE_BYTES} 字节`}
              >
                <input
                  id={`site-request-header-value-${header.key}`}
                  className={fieldClass('input mono', errors.value)}
                  value={header.value}
                  disabled={disabled}
                  autoComplete="off"
                  placeholder="$remote_addr"
                  onChange={(event) => updateHeader(header.key, {
                    value: event.target.value,
                  })}
                />
              </Field>
              <div className="form-switch-cell" style={{ alignItems: 'end', paddingTop: 24 }}>
                <button
                  type="button"
                  className="button small"
                  onClick={() => removeHeader(header.key)}
                  disabled={disabled}
                  aria-label={`删除请求头 ${index + 1}`}
                >
                  <Trash2 size={13} /> 删除
                </button>
              </div>
            </div>
          );
        })}
      </section>

      <section className="stack gap-10" role="region" aria-label="客户端请求体上限">
        <div>
          <div className="form-section-title">客户端请求体上限</div>
          <span className="micro muted">
            NGINX 接收请求体的大小上限（client_max_body_size），与 WAF 检测请求体上限独立配置。
            WAF 仍只检查到防护策略中的流式检测上限，超过后停止检测并记录溢出指标。
          </span>
        </div>
        <Field
          label="客户端请求体上限（字节，0 为不限制）"
          htmlFor="site-client-max-body-size"
          error={validation.clientMaxBodySizeError}
          hint={clientMaxHint}
        >
          <input
            id="site-client-max-body-size"
            className={fieldClass('input', validation.clientMaxBodySizeError)}
            type="number"
            min={0}
            max={MAX_CLIENT_MAX_BODY_SIZE_BYTES}
            value={form.client_max_body_size}
            disabled={disabled}
            onChange={(event) => onChange({
              ...form,
              client_max_body_size: event.target.value,
            })}
          />
        </Field>
      </section>
    </div>
  );
}
