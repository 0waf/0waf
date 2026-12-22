import { formatDateTime } from './format';

export type AuditTone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export function auditResultTone(result: string): AuditTone {
  if (result === 'success') return 'ok';
  if (result === 'failure') return 'danger';
  return 'neutral';
}

const AUDIT_ACTION_DEFINITIONS = [
  ['auth.login', '管理员登录'],
  ['auth.logout', '退出登录'],
  ['site.create', '创建站点'],
  ['site.update', '修改站点'],
  ['site.delete', '删除站点'],
  ['site.rollback', '回滚站点配置'],
  ['listener.create', '创建监听器'],
  ['listener.update', '修改监听器'],
  ['listener.delete', '删除监听器'],
  ['policy.exception.add', '从事件添加例外'],
  ['ban.create', '创建封禁'],
  ['ban.update', '修改封禁'],
  ['ban.delete', '删除封禁'],
  ['ban.unban', '解除自动封禁'],
  ['ban_policy.update', '修改封禁配置'],
  ['rule_policy.update', '修改默认防护策略'],
  ['block_page.update', '修改拦截页面'],
  ['rule_catalog.import', '导入漏洞规则包'],
  ['custom_rule.create', '创建自定义规则'],
  ['custom_rule.update', '修改自定义规则'],
  ['custom_rule.delete', '删除自定义规则'],
  ['certificate.import', '导入证书'],
  ['certificate.rotate', '轮换证书'],
  ['certificate.rematerialize', '重新生成证书文件'],
  ['certificate.master_key_rotate', '轮换证书主密钥'],
  ['certificate.delete', '删除证书'],
  ['event.export', '导出攻击事件'],
  ['event_archive.download', '下载攻击日志归档'],
  ['event_retention.configure', '配置攻击日志保留策略'],
  ['event_retention.reset', '恢复攻击日志保留默认策略'],
  ['audit.export', '导出审计日志'],
  ['syslog.configure', '配置日志外发'],
  ['syslog.reset', '恢复日志外发默认配置'],
] as const;

const AUDIT_ACTION_LABELS: Record<string, string> = Object.fromEntries(
  AUDIT_ACTION_DEFINITIONS,
);

export const AUDIT_ACTION_OPTIONS: Array<{ value: string; label: string }> =
  AUDIT_ACTION_DEFINITIONS.map(([value, label]) => ({ value, label }));

const AUDIT_ACTION_RESOURCES: Record<string, string> = {
  site: '站点',
  listener: '监听器',
  policy: '策略',
  ban: '封禁',
  ban_policy: '封禁配置',
  rule_policy: '默认防护策略',
  block_page: '拦截页面',
  rule_catalog: '漏洞规则目录',
  custom_rule: '自定义规则',
  certificate: '证书',
  auth: '管理员',
  event: '攻击事件',
  event_archive: '攻击日志归档',
  event_retention: '攻击日志保留策略',
  audit: '审计日志',
  syslog: '日志外发',
  system: '系统',
  api: '管理操作',
};

const AUDIT_ACTION_VERBS: Record<string, string> = {
  create: '创建',
  update: '修改',
  delete: '删除',
  import: '导入',
  export: '导出',
  rollback: '回滚',
  login: '登录',
  logout: '退出',
  rotate: '轮换',
  rematerialize: '重新生成',
  list: '查询',
  get: '查看',
  read: '查看',
};

export function auditActionLabel(action: string): string {
  const trimmed = action.trim();
  if (!trimmed) return '未知操作';
  const exact = AUDIT_ACTION_LABELS[trimmed];
  if (exact) return exact;
  const parts = trimmed.split('.').filter(Boolean);
  const resource = AUDIT_ACTION_RESOURCES[parts[0] ?? ''];
  const verb = AUDIT_ACTION_VERBS[parts[parts.length - 1] ?? ''];
  if (verb && resource) return `${verb}${resource}`;
  if (verb) return verb;
  if (resource) return `${resource}操作`;
  return '其他操作';
}

const AUDIT_RESOURCE_DEFINITIONS = [
  ['site', '站点'],
  ['listener', '监听器'],
  ['policy', '策略'],
  ['ban', '封禁'],
  ['ban_policy', '封禁配置'],
  ['rule_policy', '默认防护策略'],
  ['block_page', '拦截页面'],
  ['rule_catalog', '漏洞规则目录'],
  ['custom_rule', '自定义规则'],
  ['certificate', '证书'],
  ['session', '会话'],
  ['event', '攻击事件'],
  ['event_archive', '攻击日志归档'],
  ['event_retention', '攻击日志保留策略'],
  ['audit', '审计日志'],
  ['syslog', '日志外发'],
  ['system', '系统'],
  ['api', '管理操作'],
] as const;

const AUDIT_RESOURCE_LABELS: Record<string, string> = Object.fromEntries(
  AUDIT_RESOURCE_DEFINITIONS,
);

export const AUDIT_RESOURCE_TYPE_OPTIONS: Array<{ value: string; label: string }> =
  AUDIT_RESOURCE_DEFINITIONS.map(([value, label]) => ({ value, label }));

export function auditResourceTypeLabel(resourceType: string): string {
  const trimmed = resourceType.trim();
  if (!trimmed) return '其他';
  return AUDIT_RESOURCE_LABELS[trimmed] ?? '其他';
}

export function auditResultLabel(result: string): string {
  if (result === 'success') return '成功';
  if (result === 'failure') return '失败';
  return '未知';
}

const AUDIT_ERROR_LABELS: Record<string, string> = {
  invalid_credentials: '用户名或密码错误',
  unauthorized: '未登录或登录已失效',
  forbidden: '没有操作权限',
  not_found: '内容不存在',
  conflict: '内容冲突',
  precondition_failed: '内容已更新',
  validation_failed: '内容校验未通过',
  unavailable: '服务不可用',
  locked_out: '尝试次数过多',
  event_retention_unavailable: '攻击日志保留控制通道不可用',
  event_retention_apply_failed: '应用攻击日志保留设置失败',
  event_retention_persistence_failed: '保存攻击日志保留设置失败',
};

export function auditErrorLabel(code: string): string {
  const trimmed = code.trim();
  if (!trimmed) return '';
  return AUDIT_ERROR_LABELS[trimmed] ?? '操作失败';
}

const AUDIT_DETAIL_LABELS: Record<string, string> = {
  name: '名称',
  site_name: '站点名称',
  reason: '原因',
  target_revision: '目标版本',
  new_revision: '新版本',
  revision: '版本',
  mode: '模式',
  protocol: '协议',
  action: '操作',
  result: '结果',
  status: '状态',
  error: '错误',
  target: '目标',
  expires_at: '过期时间',
  port: '端口',
  host: '域名',
  path: '路径',
  message: '说明',
  scope: '作用域',
  cidr: 'IP/CIDR',
  ip: 'IP',
  enabled: '启用状态',
  threshold: '阈值',
  window_seconds: '统计窗口（秒）',
  tiers_seconds: '分档时长',
  event_id: '事件 ID',
  transport: '传输方式',
  sources_events: 'WAF 安全事件来源',
  sources_audit: '审计日志来源',
  sources_ops: '运维日志来源',
  ops_min_level: '运维日志最小级别',
  tls_configured: '已配置 TLS',
  tls_insecure_skip_verify: '跳过 TLS 校验',
  retention_days: '事件库保留天数',
  archive_retention_days: '归档保留天数',
  date: 'UTC 日期',
  filename: '文件名',
  size_bytes: '文件大小（字节）',
  unchanged: '证书内容未变化',
};

const AUDIT_DETAIL_TECHNICAL_KEYS = new Set([
  'http_method',
  'http_path',
  'request_id',
  'resource_id',
  'id',
  'before_hash',
  'after_hash',
  'password',
  'private_key',
  'token',
  'csrf_token',
  'cookie',
  'authorization',
  'site_id',
  'listener_id',
  'certificate_id',
]);

export interface AuditDetailEntry {
  key: string;
  label: string;
  value: string;
}

export function auditDetailEntries(detail: unknown): AuditDetailEntry[] {
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return [];
  const entries: AuditDetailEntry[] = [];
  for (const [key, value] of Object.entries(detail as Record<string, unknown>)) {
    if (AUDIT_DETAIL_TECHNICAL_KEYS.has(key)) continue;
    if (key.endsWith('_id') || key.endsWith('_hash')) continue;
    if (value === null || value === undefined) continue;
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
      continue;
    }
    const label = AUDIT_DETAIL_LABELS[key];
    if (!label) continue;
    let display: string;
    if (typeof value === 'boolean') {
      display = value ? '是' : '否';
    } else if (key === 'expires_at' && typeof value === 'string' && value) {
      display = formatDateTime(value);
    } else {
      display = String(value);
    }
    entries.push({ key, label, value: display });
  }
  return entries;
}

export function auditDetailSummary(detail: unknown): string {
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return '';
  const record = detail as Record<string, unknown>;
  for (const key of ['name', 'site_name', 'host', 'path']) {
    const value = record[key];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return '';
}

export function formatAuditDetail(detail: unknown): string {
  if (detail === undefined || detail === null) return '{}';
  if (typeof detail === 'string') return detail;
  try {
    return JSON.stringify(detail, null, 2);
  } catch {
    return String(detail);
  }
}
