import { ApiError } from '../api/transport';
import type { WafEvent } from '../api/types';
import { describeProblem } from './problemPresentation';

export interface EventFeedbackProblem {
  heading: string;
  hint: string;
  tone: 'warn' | 'danger';
}

export function eventFeedbackEligible(event: WafEvent): boolean {
  if (event.stage === 'allowlist') return false;
  if (
    event.event_type
    && event.event_type !== 'attack'
    && event.event_type !== 'waf_exception_hit'
  ) {
    return false;
  }
  if (event.action !== 'allow' && event.action !== 'block') return false;
  return Boolean(
    event.rule_id
    || event.family
    || event.hits?.some((hit) => hit.rule_id || hit.family),
  );
}

export function createFeedbackIdempotencyKey(): string {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function eventFeedbackProblemMessage(error: unknown): EventFeedbackProblem {
  if (error instanceof ApiError && error.status === 429) {
    const retry = error.retryAfter;
    return {
      heading: '提交过于频繁',
      hint: retry && retry > 0
        ? `同一来源每小时最多提交 30 次；请在 ${retry} 秒后重试。`
        : '同一来源每小时最多提交 30 次；请稍后重试。',
      tone: 'warn',
    };
  }
  return describeProblem(error, {
    fallbackHeading: '提交误报反馈失败',
    fallbackHint: '请稍后重试；反馈未被排队，也不会在后台自动发送。',
    overrides: {
      0: {
        heading: '无法连接控制面',
        hint: '请检查控制面状态后重试；反馈未发送。',
      },
      400: { heading: '反馈请求无效', hint: '请重新预览并确认内容；反馈未发送。' },
      401: { heading: '会话已失效', hint: '请重新登录后再提交误报反馈。' },
      404: { heading: '事件或站点不存在', hint: '该事件可能已被清理；反馈未发送。' },
      409: {
        heading: '预览内容已变化',
        hint: '请关闭后重新预览，确认内容后再提交；反馈未发送。',
      },
      502: {
        heading: '反馈服务暂时不可达',
        hint: '官方反馈服务未返回有效结果，请稍后重新提交。',
        tone: 'warn',
      },
      503: {
        heading: '反馈服务暂时不可用',
        hint: '可能处于维护或容量保护状态，请稍后重试；反馈未排队。',
        tone: 'warn',
      },
    },
  });
}
