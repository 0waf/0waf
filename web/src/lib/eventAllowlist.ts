import { toProblem } from '../api/transport';
import type { WafEvent } from '../api/types';
import { describeProblem } from './problemPresentation';
import { isValidEventExceptionPath, isEventExceptionMethod } from './eventExceptions';
import { validateCidr } from './ip';
import { BYPASS_BITS } from './policyRules';

export const EVENT_ALLOWLIST_TTL_HOURS = 24;

export const EVENT_ALLOWLIST_BYPASS_LABELS = [
  '地区限制',
  'CC 限速',
  'HTTP 限制',
  '通用漏洞防护',
  '漏洞防护规则',
  '自动封禁',
] as const;

export const EVENT_ALLOWLIST_BYPASS_MASK =
  BYPASS_BITS.geo
  | BYPASS_BITS.cc
  | BYPASS_BITS.http
  | BYPASS_BITS.common
  | BYPASS_BITS.vuln
  | BYPASS_BITS.ban;

export interface EventAllowlistDraftPlan {
  allowlistId: string;
  cidr: string;
  path:
    | { type: 'exact'; value: string }
    | { type: 'any' };
  methods: string[];
  bypassMask: number;
  bypassLabels: readonly string[];
}

/**
 * Previews the whitelist rule the Go API will add to the site policy.
 * Returns null when the event carries no valid trusted client IP.
 */
export function eventAllowlistDraftPlan(event: WafEvent): EventAllowlistDraftPlan | null {
  const rawIp = event.trusted_client_ip?.trim()
    || event.request?.client_ip?.trim()
    || '';
  if (!rawIp || validateCidr(rawIp) !== null) return null;

  const rawPath = event.path ?? event.request?.path ?? '';
  const path: EventAllowlistDraftPlan['path'] = isValidEventExceptionPath(rawPath)
    ? { type: 'exact', value: rawPath }
    : { type: 'any' };
  const rawMethod = event.method ?? event.request?.method ?? '';
  const methods = isEventExceptionMethod(rawMethod) ? [rawMethod] : [];

  return {
    allowlistId: `alw_evt_${event.event_id}`,
    cidr: rawIp,
    path,
    methods,
    bypassMask: EVENT_ALLOWLIST_BYPASS_MASK,
    bypassLabels: EVENT_ALLOWLIST_BYPASS_LABELS,
  };
}

export interface EventAllowlistDraftProblem {
  heading: string;
  hint: string;
  tone: 'warn' | 'danger';
}

/** Maps whitelist draft creation failures to operator-facing copy. */
export function eventAllowlistDraftProblemMessage(
  error: unknown,
): EventAllowlistDraftProblem {
  const problem = toProblem(error);
  const detail = problem.detail ?? '';
  if (problem.status === 409 && /already exists|已存在/i.test(detail)) {
    return {
      heading: '白名单规则已存在',
      hint: '该事件对应的白名单规则已存在；未做任何修改。',
      tone: 'danger',
    };
  }
  if (problem.status === 409 && /trusted client ip|缺少可信客户端 IP/i.test(detail)) {
    return {
      heading: '无法创建白名单规则',
      hint: '该事件没有可信客户端 IP；未修改站点配置。',
      tone: 'warn',
    };
  }
  return describeProblem(error, {
    fallbackHeading: '创建白名单失败',
    fallbackHint: '请稍后重试；站点配置未修改。',
    overrides: {
      0: {
        heading: '无法连接控制面',
        hint: '请检查控制面状态后重试；站点配置未修改。',
      },
      400: { heading: '请求无效', hint: '请检查事件信息后重试；站点配置未修改。' },
      401: { heading: '会话已失效', hint: '请重新登录后再添加白名单规则。' },
      404: {
        heading: '事件或站点不存在',
        hint: '该事件或站点可能已被清理；未修改站点配置。',
      },
      409: {
        heading: '保存或生效失败',
        hint: '无法将白名单规则应用到站点配置，请稍后重试；线上配置保持不变。',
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
