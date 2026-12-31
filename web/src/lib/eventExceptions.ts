import { toProblem } from '../api/transport';
import type { WafEvent } from '../api/types';
import { describeProblem } from './problemPresentation';
import { HTTP_METHODS } from './policy';

export const EVENT_EXCEPTION_TTL_HOURS = 24;
export const EVENT_EXCEPTION_PATH_MAX_BYTES = 4096;

const STANDARD_HTTP_METHODS = new Set<string>(HTTP_METHODS);

const CONTROL_CHARACTERS = /[\u0000-\u001F\u007F-\u009F]/;

/**
 * Mirrors `isValidEventExceptionPath` in the Go control plane: only absolute,
 * control-free paths up to 4096 UTF-8 bytes are used as exact exception paths.
 */
export function isValidEventExceptionPath(value: string | undefined): value is string {
  if (!value || value[0] !== '/') return false;
  if (value.includes('?') || value.includes('#')) return false;
  if (CONTROL_CHARACTERS.test(value)) return false;
  return new TextEncoder().encode(value).length <= EVENT_EXCEPTION_PATH_MAX_BYTES;
}

/** Mirrors the control plane's standard uppercase HTTP method check. */
export function isEventExceptionMethod(value: string | undefined): value is string {
  return typeof value === 'string' && STANDARD_HTTP_METHODS.has(value);
}

export interface EventExceptionDraftPlan {
  exceptionId: string;
  target: {
    kind: 'rule_id' | 'family';
    value: string;
  };
  path:
    | { type: 'exact'; value: string }
    | { type: 'any' };
  /** Empty means the server leaves the exception unrestricted by method. */
  methods: string[];
}

/**
 * Previews the exception rule the Go API will add to the site policy draft.
 * Returns null when the event has neither rule_id nor family (409 on the API).
 */
export function eventExceptionDraftPlan(event: WafEvent): EventExceptionDraftPlan | null {
  const ruleId = event.rule_id ?? '';
  const family = event.family ?? '';
  if (!ruleId && !family) return null;

  const target = ruleId
    ? { kind: 'rule_id' as const, value: ruleId }
    : { kind: 'family' as const, value: family };
  const path: EventExceptionDraftPlan['path'] = isValidEventExceptionPath(event.path)
    ? { type: 'exact', value: event.path }
    : { type: 'any' };
  const methods = isEventExceptionMethod(event.method) ? [event.method] : [];

  return {
    exceptionId: `exc_evt_${event.event_id}`,
    target,
    path,
    methods,
  };
}

export interface EventExceptionDraftProblem {
  heading: string;
  hint: string;
  tone: 'warn' | 'danger';
}

/** Maps draft creation failures to operator-facing copy for the event page. */
export function eventExceptionDraftProblemMessage(
  error: unknown,
): EventExceptionDraftProblem {
  const problem = toProblem(error);
  const detail = problem.detail ?? '';
  if (problem.status === 409 && /already exists|已存在/i.test(detail)) {
    return {
      heading: '例外规则已存在',
      hint: '该事件对应的例外规则已存在；未做任何修改。',
      tone: 'danger',
    };
  }
  if (problem.status === 409 && /neither rule_id nor family|缺少 rule_id 和 family/i.test(detail)) {
    return {
      heading: '无法创建例外规则',
      hint: '该事件没有可用于例外的规则或规则家族；未修改站点配置。',
      tone: 'warn',
    };
  }
  return describeProblem(error, {
    fallbackHeading: '创建例外失败',
    fallbackHint: '请稍后重试；站点配置未修改。',
    overrides: {
      0: {
        heading: '无法连接控制面',
        hint: '请检查控制面状态后重试；站点配置未修改。',
      },
      400: { heading: '请求无效', hint: '请检查事件信息后重试；站点配置未修改。' },
      401: { heading: '会话已失效', hint: '请重新登录后再添加例外规则。' },
      404: {
        heading: '事件或站点不存在',
        hint: '该事件或站点可能已被清理；未修改站点配置。',
      },
      409: {
        heading: '保存或生效失败',
        hint: '无法将例外规则应用到站点配置，请稍后重试；线上配置保持不变。',
      },
      412: {
        heading: '站点配置已更新',
        hint: '站点配置在保存前发生了变化，请刷新后重试；未做任何修改。',
      },
      503: {
        heading: '服务暂时不可用',
        hint: '暂时无法读取事件或应用配置，请稍后重试；站点配置未修改。',
        tone: 'warn',
      },
    },
  });
}
