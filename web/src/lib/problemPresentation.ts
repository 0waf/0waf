import { ApiError, toProblem } from '../api/client';
import type { Problem } from '../api/types';

export type ProblemTone = 'warn' | 'danger';

export interface ProblemGuidance {
  problem: Problem;
  heading: string;
  hint: string;
  tone: ProblemTone;
}

export interface ProblemContext {
  fallbackHeading: string;
  fallbackHint: string;
  tone?: ProblemTone;
  overrides?: Partial<Record<number, Partial<ProblemGuidance>>>;
  /** Statuses whose non-empty server detail replaces the resolved hint. */
  useDetailFor?: number[];
}

const GENERIC_PROBLEMS: Record<number, Omit<ProblemGuidance, 'problem'>> = {
  0: {
    heading: '无法连接服务',
    hint: '请检查网络连接，确认服务正常运行后重试。',
    tone: 'danger',
  },
  400: {
    heading: '填写内容有误',
    hint: '请检查输入内容后重试。',
    tone: 'danger',
  },
  401: {
    heading: '登录状态已失效',
    hint: '请重新登录后再试。',
    tone: 'danger',
  },
  403: {
    heading: '没有操作权限',
    hint: '请联系管理员确认权限。',
    tone: 'danger',
  },
  404: {
    heading: '未找到相关内容',
    hint: '记录可能已被删除，请刷新后重试。',
    tone: 'danger',
  },
  409: {
    heading: '操作发生冲突',
    hint: '内容可能已被修改或仍在使用中，请刷新后重试。',
    tone: 'danger',
  },
  412: {
    heading: '内容已更新，请刷新后重试',
    hint: '刷新页面获取最新内容后再操作。',
    tone: 'warn',
  },
  413: {
    heading: '提交内容过大',
    hint: '请缩减输入内容后重试。',
    tone: 'danger',
  },
  415: {
    heading: '内容格式不受支持',
    hint: '请检查输入格式后重试。',
    tone: 'danger',
  },
  429: {
    heading: '操作过于频繁',
    hint: '请稍后重试。',
    tone: 'warn',
  },
  503: {
    heading: '服务暂时不可用',
    hint: '请稍后重试。',
    tone: 'danger',
  },
};

/**
 * Maps an API problem to operator-facing copy using shared status defaults,
 * per-call overrides, and optional server detail text.
 */
export function describeProblem(
  error: unknown,
  context: ProblemContext,
): ProblemGuidance {
  const problem = toProblem(error);
  const generic = GENERIC_PROBLEMS[problem.status];
  const override = context.overrides?.[problem.status];
  const tone = override?.tone ?? generic?.tone ?? context.tone ?? 'danger';
  const heading = override?.heading ?? generic?.heading ?? context.fallbackHeading;
  let hint = override?.hint ?? generic?.hint ?? context.fallbackHint;
  if (context.useDetailFor?.includes(problem.status) && problem.detail) {
    hint = problem.detail;
  }
  return { problem, heading, hint, tone };
}

/** Shared status copy for site write operations; callers add action-specific hints. */
export function siteWriteProblem(
  error: unknown,
  context: {
    fallbackHeading: string;
    fallbackHint: string;
    overrides?: ProblemContext['overrides'];
  },
): string {
  return describeProblem(error, {
    fallbackHeading: context.fallbackHeading,
    fallbackHint: context.fallbackHint,
    overrides: {
      409: { hint: '配置校验或生效失败，线上配置保持不变。' },
      412: { hint: '站点配置已被其他操作更新，请重新加载后再试。' },
      503: { hint: '本地部署器暂时不可用，配置未生效，请稍后重试。' },
      ...context.overrides,
    },
    useDetailFor: [409],
  }).hint;
}

export function friendlySiteError(
  error: unknown,
  action: '加载' | '保存' | '创建' | '删除',
): string {
  return siteWriteProblem(error, {
    fallbackHeading: `${action}失败`,
    fallbackHint: `${action}未完成，请稍后重试。`,
    overrides: {
      400: { hint: '配置未通过校验，请检查标红的表单项。' },
      404: { hint: '当前站点不存在，请返回站点列表重试。' },
      422: { hint: '配置未通过校验，请检查标红的表单项。' },
      ...(action === '删除'
        ? {
            409: { hint: '站点删除失败，线上配置保持不变。' },
            503: { hint: '本地部署器暂时不可用，站点未删除，请稍后重试。' },
          }
        : {}),
    },
  });
}

/** Builds the standard 412 error used when a record has no strong ETag. */
export function missingETagError(
  detail = '内容已更新，请刷新后重试。',
): ApiError {
  return new ApiError({
    type: 'about:blank',
    title: '内容已更新',
    status: 412,
    detail,
  });
}
