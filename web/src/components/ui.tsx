import type { ReactNode } from 'react';
import { modeLabel, failModeLabel } from '../lib/policyDisplay';
import { AlertTriangle, RotateCw } from 'lucide-react';
import { toProblem } from '../api/client';
import type { SiteBlockLevel, SiteFailMode, SiteMode } from '../api/types';
import {
  describeProblem,
  type ProblemContext,
  type ProblemTone,
} from '../lib/problemPresentation';

export interface HumanProblem {
  title: string;
  hint: string;
}

/** Appends the invalid-input class when a field has an error. */
export function MetricCard({
  icon,
  title,
  value,
  foot,
  small = false,
}: {
  icon: ReactNode;
  title: string;
  value: ReactNode;
  foot: ReactNode;
  small?: boolean;
}) {
  return (
    <div className="metric">
      <div className="metric-head">{icon} {title}</div>
      <div className={small ? 'metric-value figure small' : 'metric-value figure'}>{value}</div>
      <div className="metric-foot"><span>{foot}</span></div>
    </div>
  );
}

export function fieldClass(base: string, error: unknown): string {
  return error ? `${base} input-invalid` : base;
}

/** Maps API problems to concise operator-facing Chinese copy. */
export function humanizeProblem(error: unknown): HumanProblem {
  const { heading, hint } = describeProblem(error, {
    fallbackHeading: '操作未完成',
    fallbackHint: '请稍后重试。',
  });
  return { title: heading, hint };
}

/** Collapsible technical information shown only when needed for diagnostics. */
export function AdvancedDetails({
  children,
  defaultOpen = false,
  summary = '更多信息',
}: {
  children: ReactNode;
  defaultOpen?: boolean;
  summary?: string;
}) {
  return (
    <details className="advanced-details" open={defaultOpen ? true : undefined}>
      <summary>{summary}</summary>
      <div className="advanced-details-body">{children}</div>
    </details>
  );
}

export function Tag({
  tone = 'neutral',
  children,
  title,
}: {
  tone?: 'ok' | 'warn' | 'danger' | 'info' | 'neutral';
  children: ReactNode;
  title?: string;
}) {
  return <span className={`tag tag-${tone}`} title={title}>{children}</span>;
}

export function ModeTag({ mode }: { mode: SiteMode | string }) {
  const label = modeLabel(mode);
  if (label === '仅观察') return <Tag tone="warn">{label}</Tag>;
  if (label === '阻断') return <Tag tone="danger">{label}</Tag>;
  return <Tag tone="neutral">未知</Tag>;
}

export function FailModeTag({ mode }: { mode: SiteFailMode | string }) {
  const label = failModeLabel(mode);
  if (label === '故障时放行') return <Tag tone="info">{label}</Tag>;
  if (label === '故障时阻断') return <Tag tone="warn">{label}</Tag>;
  return <Tag tone="neutral">未知</Tag>;
}

export function BlockLevelTag({ level }: { level: SiteBlockLevel | string }) {
  if (level === 'high') return <Tag tone="danger">高</Tag>;
  if (level === 'medium') return <Tag tone="warn">中</Tag>;
  if (level === 'low') return <Tag tone="info">低</Tag>;
  return <Tag tone="neutral">未知</Tag>;
}

export function Panel({
  title,
  subtitle,
  action,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || action) && (
        <div className="panel-head">
          <div>
            {title && <h2 className="panel-title">{title}</h2>}
            {subtitle && <div className="panel-sub">{subtitle}</div>}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function LoadingBlock({ rows = 4, label = '正在加载数据' }: { rows?: number; label?: string }) {
  return (
    <div className="skeleton" role="status" aria-label={label}>
      {Array.from({ length: rows }, (_, index) => (
        <div className="skeleton-line" key={index} style={{ width: `${92 - (index % 3) * 14}%` }} />
      ))}
    </div>
  );
}

export function ProblemDiagnostics({ problem }: { problem: ReturnType<typeof toProblem> }) {
  const hasDetail = problem.status > 0 || Boolean(problem.title) || Boolean(problem.detail);
  if (!hasDetail) return null;
  return (
    <AdvancedDetails summary="诊断信息">
      <div className="micro muted">
        状态：{problem.status > 0 ? problem.status : '连接失败'}
      </div>
      {problem.title && <div className="micro muted">原始信息：{problem.title}</div>}
      {problem.detail && <code className="micro">{problem.detail}</code>}
    </AdvancedDetails>
  );
}

export function ProblemNote({
  tone = 'danger',
  title,
  message,
  icon = true,
  children,
  action,
  role,
}: {
  tone?: 'ok' | 'warn' | 'danger' | 'info';
  title: string;
  message: string;
  icon?: boolean;
  children?: ReactNode;
  action?: ReactNode;
  role?: string;
}) {
  return (
    <InlineNote tone={tone}>
      <div className="problem-note" role={role}>
        {icon ? <AlertTriangle size={17} aria-hidden="true" /> : null}
        <div>
          <strong>{title}</strong>
          <p>{message}</p>
          {children}
        </div>
        {action}
      </div>
    </InlineNote>
  );
}

export function ProblemPanel({
  error,
  context,
  tone,
  variant = 'note',
  icon = true,
  showDiagnostics = true,
  action,
  role = 'alert',
}: {
  error: unknown;
  context: ProblemContext;
  tone?: ProblemTone;
  variant?: 'note' | 'state';
  icon?: boolean;
  showDiagnostics?: boolean;
  action?: ReactNode;
  role?: string;
}) {
  const guidance = describeProblem(error, context);
  const resolvedTone = tone ?? guidance.tone;
  if (variant === 'state') {
    return (
      <div className="error-state" role="alert">
        <AlertTriangle size={22} aria-hidden="true" />
        <div>
          <strong>{guidance.heading}</strong>
          <p>{guidance.hint}</p>
          {showDiagnostics && <ProblemDiagnostics problem={guidance.problem} />}
        </div>
        {action && <div className="error-actions">{action}</div>}
      </div>
    );
  }
  return (
    <ProblemNote
      tone={resolvedTone}
      title={guidance.heading}
      message={guidance.hint}
      icon={icon}
      action={action}
      role={role}
    >
      {showDiagnostics ? <ProblemDiagnostics problem={guidance.problem} /> : null}
    </ProblemNote>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <ProblemPanel
      error={error}
      context={{
        fallbackHeading: '操作未完成',
        fallbackHint: '请稍后重试。',
      }}
      variant="state"
      action={onRetry ? (
        <button type="button" className="button" onClick={onRetry}>
          <RotateCw size={14} /> 重试
        </button>
      ) : undefined}
    />
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      <p>{description}</p>
      {action}
    </div>
  );
}

export function Field({
  label,
  htmlFor,
  hint,
  error,
  required,
  children,
}: {
  label: string;
  htmlFor?: string;
  hint?: string;
  error?: string;
  required?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="field">
      <label className="field-label" htmlFor={htmlFor}>
        {label}
        {required && <span className="required" aria-hidden="true"> *</span>}
      </label>
      {children}
      {hint && <span className="hint">{hint}</span>}
      {error && <span className="error-text" role="alert">{error}</span>}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  ariaLabel,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
  ariaLabel?: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <label className={`toggle ${disabled ? 'is-disabled' : ''}`}>
      <input
        type="checkbox"
        role="switch"
        aria-label={ariaLabel ?? label}
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span className="toggle-track" aria-hidden="true"><span className="toggle-thumb" /></span>
      <span className="toggle-text">
        <strong>{label}</strong>
        {description && <small>{description}</small>}
      </span>
    </label>
  );
}

export function InlineNote({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'warn' | 'danger' | 'ok';
  children: ReactNode;
}) {
  return <div className={`inline-note note-${tone}`}>{children}</div>;
}

export function KvRow({ label, children }: { label: string; children: ReactNode }) {
  return <div className="kv-row"><dt>{label}</dt><dd>{children}</dd></div>;
}

export function SectionHeading({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return <div className="section-heading"><h3>{children}</h3>{action}</div>;
}
