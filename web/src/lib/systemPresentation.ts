import type {
  AuditStatus,
  AuthStatus,
  CertificateStatus,
  SystemStatus,
} from '../api/types';

export type StatusTone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export interface StatusPresentation {
  label: string;
  tone: StatusTone;
}

export interface PublishPresentation extends StatusPresentation {
  hint: string;
}

export function serviceState(status: string | undefined): StatusPresentation {
  if (status === 'ok') return { label: '正常', tone: 'ok' };
  if (!status) return { label: '未知', tone: 'neutral' };
  return { label: '异常', tone: 'danger' };
}

export function packState(status: string | undefined): StatusPresentation {
  if (status === 'compiler_ready' || status === 'ok') return { label: '已就绪', tone: 'ok' };
  if (!status) return { label: '未知', tone: 'neutral' };
  return { label: '异常', tone: 'danger' };
}

export function eventsState(status: string | undefined): StatusPresentation {
  if (status === 'ok') return { label: '正常', tone: 'ok' };
  if (status === 'unavailable') return { label: '不可用', tone: 'warn' };
  return { label: '未知', tone: 'neutral' };
}

export function publishState(status: string | undefined): PublishPresentation {
  if (status === 'automatic') {
    return { label: '自动生效', hint: '保存监听器或站点配置后立即校验并生效。', tone: 'ok' };
  }
  if (status === 'unconfigured') {
    return { label: '未配置', hint: '尚未配置部署器或产物目录，保存配置无法生效。', tone: 'danger' };
  }
  return { label: '未知', hint: '暂未获取到配置生效状态。', tone: 'neutral' };
}

export function deployerState(status: string | undefined): StatusPresentation {
  if (status === 'unavailable') return { label: '不可用', tone: 'warn' };
  if (status === 'available') return { label: '可用', tone: 'ok' };
  if (status === 'applying') return { label: '正在应用', tone: 'info' };
  return { label: '未知', tone: 'neutral' };
}

export function authState(auth: AuthStatus | undefined): StatusPresentation {
  if (!auth) return { label: '未知', tone: 'neutral' };
  if (!auth.available) return { label: '不可用', tone: 'danger' };
  if (!auth.enabled) return { label: '未启用', tone: 'warn' };
  return { label: '正常', tone: 'ok' };
}

export function auditState(audit: AuditStatus | undefined): StatusPresentation {
  if (!audit) return { label: '未知', tone: 'neutral' };
  if (!audit.available) return { label: '不可用', tone: 'danger' };
  return { label: '正常', tone: 'ok' };
}

export function syslogState(status: string | undefined): StatusPresentation {
  if (status === 'ok') return { label: '正常', tone: 'ok' };
  if (status === 'disabled') return { label: '未启用', tone: 'neutral' };
  if (status === 'degraded') return { label: '降级', tone: 'warn' };
  if (status === 'unavailable') return { label: '不可用', tone: 'danger' };
  return { label: '未知', tone: 'neutral' };
}

export function certificateSummary(
  certificates: CertificateStatus | undefined,
): StatusPresentation {
  if (!certificates) return { label: '未知', tone: 'neutral' };
  if (!certificates.available) return { label: '不可用', tone: 'danger' };
  if (!certificates.configured) return { label: '未配置', tone: 'warn' };
  return { label: '正常', tone: 'ok' };
}

export function overallSystemState(input: {
  healthStatus?: string;
  healthError?: unknown;
  status?: SystemStatus;
  statusError?: unknown;
}): StatusPresentation {
  if (input.healthError || input.statusError) {
    return { label: '异常', tone: 'danger' };
  }
  if (input.status) {
    return serviceState(input.status.status);
  }
  if (input.healthStatus) {
    return serviceState(input.healthStatus);
  }
  return { label: '未知', tone: 'neutral' };
}
