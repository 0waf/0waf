export type DeployerDriftTone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

const REASON_LABELS: Record<string, string> = {
  status_unconfigured: '尚未配置运行状态读取',
  no_active_config: '尚未有生效配置',
  active_config_lookup_failed: '读取当前生效配置失败',
  status_unavailable: '运行状态暂不可用',
  deployer_applying: '正在应用配置',
  config_mismatch: '运行配置与生效配置不一致',
  pack_mismatch: '规则数据与生效配置不一致',
  config_and_pack_mismatch: '运行配置与规则数据均不一致',
};

export function deployerDriftLabel(state: string | undefined): string {
  switch (state) {
    case 'in_sync':
      return '已同步';
    case 'propagating':
      return '同步中';
    case 'drifted':
      return '有差异';
    case 'unknown':
      return '未知';
    case undefined:
    case '':
      return '未上报';
    default:
      return '未知状态';
  }
}

export function deployerDriftHint(state: string | undefined): string {
  switch (state) {
    case 'in_sync':
      return '运行状态与当前生效配置一致。';
    case 'propagating':
      return '正在应用最新配置，完成前暂不确认同步状态。';
    case 'drifted':
      return '运行状态与当前生效配置不一致，请人工检查服务配置。';
    case 'unknown':
      return '暂时无法确认运行状态与当前生效配置是否一致。';
    default:
      return '当前没有可用的同步状态信息。';
  }
}

export function deployerDriftTone(state: string | undefined): DeployerDriftTone {
  switch (state) {
    case 'in_sync':
      return 'ok';
    case 'propagating':
      return 'info';
    case 'drifted':
      return 'danger';
    case 'unknown':
      return 'warn';
    default:
      return 'neutral';
  }
}

export function deployerDriftReasonLabel(reason: string | undefined): string {
  if (!reason) return '—';
  return REASON_LABELS[reason] ?? '未知原因';
}
