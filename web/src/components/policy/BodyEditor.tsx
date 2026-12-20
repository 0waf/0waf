import type { BodyWafPolicy } from '../../api/types';
import {
  MAX_STREAM_LIMIT_BYTES,
  MAX_WINDOW_BYTES,
  MIN_OVERLAP_BYTES,
  MIN_STREAM_LIMIT_BYTES,
  MIN_WINDOW_BYTES,
  type FieldValidation,
} from '../../lib/policy';
import { bodyModeLabel, bodyOverflowLabel } from '../../lib/policyDisplay';
import { formatBytes } from '../../lib/format';
import { Field, Toggle, fieldClass } from '../ui';
import { ValidationErrors } from './primitives';

export function BodyEditor({
  policy,
  onChange,
  validation,
}: {
  policy: BodyWafPolicy;
  onChange: (mutate: (next: BodyWafPolicy) => void) => void;
  validation: FieldValidation;
}) {
  return (
    <section className="stack gap-10" role="region" aria-label="WAF 请求体检查">
      <div className="form-section-title">WAF 请求体检查</div>
      <div className="form-grid three">
        <Field
          label="请求体检查模式"
          htmlFor="body-mode"
          error={validation.fieldErrors.mode}
          hint="仅检查请求头最快，完整缓冲检测最全面"
        >
          <select
            id="body-mode"
            className={fieldClass('select', validation.fieldErrors.mode)}
            value={policy.mode}
            onChange={(event) => onChange((next) => {
              next.mode = event.target.value as BodyWafPolicy['mode'];
            })}
          >
            <option value="header_only">{bodyModeLabel('header_only')}</option>
            <option value="stream">{bodyModeLabel('stream')}</option>
            <option value="buffer">{bodyModeLabel('buffer')}</option>
          </select>
        </Field>
        <Field
          label="检测窗口大小（字节）"
          htmlFor="body-window"
          error={validation.fieldErrors.window_bytes}
          hint={`${MIN_WINDOW_BYTES}–${MAX_WINDOW_BYTES} 字节；当前约 ${formatBytes(policy.window_bytes)}`}
        >
          <input
            id="body-window"
            className={fieldClass('input', validation.fieldErrors.window_bytes)}
            type="number"
            min={MIN_WINDOW_BYTES}
            max={MAX_WINDOW_BYTES}
            step={1024}
            value={policy.window_bytes}
            onChange={(event) => onChange((next) => {
              next.window_bytes = Number(event.target.value);
            })}
          />
        </Field>
        <Field
          label="窗口重叠大小（字节）"
          htmlFor="body-overlap"
          error={validation.fieldErrors.overlap_bytes}
          hint={`至少 ${MIN_OVERLAP_BYTES} 字节，且必须小于检测窗口大小`}
        >
          <input
            id="body-overlap"
            className={fieldClass('input', validation.fieldErrors.overlap_bytes)}
            type="number"
            min={MIN_OVERLAP_BYTES}
            value={policy.overlap_bytes}
            onChange={(event) => onChange((next) => {
              next.overlap_bytes = Number(event.target.value);
            })}
          />
        </Field>
        <Field
          label="流式检测上限（字节）"
          htmlFor="body-stream-limit"
          error={validation.fieldErrors.stream_limit}
          hint={`当前约 ${formatBytes(policy.stream_limit)}；超过后按溢出策略处理`}
        >
          <input
            id="body-stream-limit"
            className={fieldClass('input', validation.fieldErrors.stream_limit)}
            type="number"
            min={MIN_STREAM_LIMIT_BYTES}
            max={MAX_STREAM_LIMIT_BYTES}
            value={policy.stream_limit}
            onChange={(event) => onChange((next) => {
              next.stream_limit = Number(event.target.value);
            })}
          />
        </Field>
        <Field
          label="超出上限策略"
          htmlFor="body-overflow"
          error={validation.fieldErrors.overflow}
          hint="请求体超过流式检测上限后的处理方式"
        >
          <select
            id="body-overflow"
            className={fieldClass('select', validation.fieldErrors.overflow)}
            value={policy.overflow}
            onChange={(event) => onChange((next) => {
              next.overflow = event.target.value as BodyWafPolicy['overflow'];
            })}
          >
            <option value="block">{bodyOverflowLabel('block')}</option>
            <option value="observe">{bodyOverflowLabel('observe')}</option>
            <option value="allow">{bodyOverflowLabel('allow')}</option>
          </select>
        </Field>
        <div className="form-switch-cell" style={{ display: 'grid', alignItems: 'start', gap: 4 }}>
          <Toggle
            label="提前转发请求体"
            description="流式检查时先向上游转发已读取的请求体；命中后可能已有部分内容送达。"
            checked={policy.stream_forward}
            onChange={(checked) => onChange((next) => {
              next.stream_forward = checked;
            })}
          />
          {validation.fieldErrors.stream_forward && (
            <span className="error-text" role="alert">
              {validation.fieldErrors.stream_forward}
            </span>
          )}
        </div>
      </div>
      <ValidationErrors errors={validation.generalErrors} />
    </section>
  );
}
