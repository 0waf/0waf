import type { GlobalCustomRule, RuleFamily } from '../api/types';

export const RULE_FAMILY_OPTIONS: Array<{ value: RuleFamily; label: string }> = [
  { value: 'sqli', label: 'SQL 注入' },
  { value: 'xss', label: '跨站脚本' },
  { value: 'cmd_injection', label: '命令注入' },
  { value: 'code_injection', label: '代码注入' },
  { value: 'path_traversal', label: '路径穿越' },
  { value: 'file_include', label: '文件包含' },
  { value: 'file_upload', label: '文件上传' },
  { value: 'ssrf', label: '服务端请求伪造' },
  { value: 'ssti', label: '模板注入' },
  { value: 'serialization', label: '反序列化' },
  { value: 'xxe', label: 'XML 外部实体' },
  { value: 'scanner', label: '扫描器' },
  { value: 'protocol', label: '协议异常' },
  { value: 'ldap_injection', label: 'LDAP 注入' },
];

const RULE_FAMILY_LABELS: Record<string, string> = Object.fromEntries(
  RULE_FAMILY_OPTIONS.map((option) => [option.value, option.label]),
);

export function ruleFamilyLabel(family: string): string {
  return RULE_FAMILY_LABELS[family] ?? family;
}

export function customRuleDisplayName(
  rule: Pick<GlobalCustomRule, 'id' | 'name'>,
): string {
  return rule.name?.trim() ? rule.name : rule.id;
}

const CONFIDENCE_LABELS: Record<string, string> = {
  high: '高',
  medium: '中',
  low: '低',
};

export function confidenceLabel(confidence: string | undefined): string {
  if (!confidence) return '未知';
  return CONFIDENCE_LABELS[confidence.toLowerCase()] ?? '未知';
}

export function confidenceTone(
  confidence: string | undefined,
): 'danger' | 'warn' | 'info' {
  if (confidence === 'high') return 'danger';
  if (confidence === 'medium') return 'warn';
  return 'info';
}

const RULE_FIELD_LABELS: Record<string, string> = {
  method: '请求方法',
  target: '请求目标',
  path: '路径',
  query: '查询串',
  query_pair: '查询参数',
  header_name: '请求头名称',
  header_value: '请求头值',
  cookie_name: 'Cookie 名称',
  cookie_value: 'Cookie 值',
  user_agent: 'User-Agent',
  referer: 'Referer',
  content_type: 'Content-Type',
  body: '请求体',
  form_pair: '表单参数',
};

export function vulnFieldLabel(field: string): string {
  return RULE_FIELD_LABELS[field] ?? field;
}
