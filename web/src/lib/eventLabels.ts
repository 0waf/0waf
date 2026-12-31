import type { EventAction, RuleCatalog, Site, WafEvent } from '../api/types';
import {
  confidenceLabel as ruleConfidenceLabel,
  ruleFamilyLabel,
  vulnFieldLabel,
} from './ruleLabels';

export type EventTone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

export type EventActionFilter = EventAction | 'observe';

export const EVENT_ACTION_OPTIONS: Array<{ value: EventActionFilter; label: string }> = [
  { value: 'allow', label: '允许' },
  { value: 'block', label: '阻断' },
  { value: 'observe', label: '观察' },
];

export const EVENT_TYPE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'attack', label: '攻击事件' },
  { value: 'waf_exception_hit', label: '例外命中' },
];

export function eventTypeLabel(value: string): string {
  return EVENT_TYPE_OPTIONS.find((option) => option.value === value)?.label
    ?? '其他类型';
}

export function eventActionLabel(action: string): string {
  return EVENT_ACTION_OPTIONS.find((option) => option.value === action)?.label ?? '未知动作';
}

export function isObserveOnlyEvent(
  action: string,
  wouldBlock?: boolean,
): boolean {
  return Boolean(wouldBlock) && action !== 'block';
}

export function eventDisplayAction(action: string, wouldBlock?: boolean): string {
  return action === 'allow' && wouldBlock ? 'observe' : action;
}

export function eventActionTone(action: string): EventTone {
  switch (action) {
    case 'allow':
      return 'ok';
    case 'block':
      return 'danger';
    case 'observe':
      return 'warn';
    default:
      return 'neutral';
  }
}

export function eventConfidenceTone(confidence: string | undefined): EventTone {
  const normalized = confidence?.toLowerCase();
  if (normalized === 'high') return 'warn';
  if (normalized === 'medium') return 'info';
  if (normalized === 'low') return 'neutral';
  return 'neutral';
}

export function eventConfidenceLabel(confidence: string | undefined): string {
  if (!confidence) return '—';
  return ruleConfidenceLabel(confidence);
}

const EVENT_FAMILY_ALIASES: Record<string, string> = {
  sql_injection: 'sqli',
  command_injection: 'cmd_injection',
  directory_traversal: 'path_traversal',
  file_inclusion: 'file_include',
  deserialization: 'serialization',
};

const EVENT_SPECIFIC_FAMILY_LABELS: Record<string, string> = {
  bot: '爬虫',
  cc: '频率限制',
  geo: '地域限制',
  http: 'HTTP 限制',
  allowlist: '白名单',
  common: '通用规则',
  vuln: '漏洞防护规则',
  literal: '自定义规则',
  exception: '例外规则',
  ban: '封禁命中',
};

function hasCjk(value: string | undefined): boolean {
  return Boolean(value && /[\u3400-\u9fff]/.test(value));
}

export function eventFamilyLabel(
  family: string | undefined,
  catalogFamilyName?: string,
): string {
  const catalogName = catalogFamilyName?.trim();
  if (hasCjk(catalogName)) return catalogName!;
  const key = family?.trim().toLowerCase();
  if (key) {
    const canonicalKey = EVENT_FAMILY_ALIASES[key] ?? key;
    const canonical = ruleFamilyLabel(canonicalKey);
    if (canonical !== canonicalKey) return canonical;
    const specific = EVENT_SPECIFIC_FAMILY_LABELS[key];
    if (specific) return specific;
  }
  if (catalogName) return catalogName;
  return family?.trim() || '—';
}

const EVENT_STAGE_LABELS: Record<string, string> = {
  waf_common: '通用规则检测',
  waf_vuln: '漏洞防护规则检测',
  protocol: '协议检查',
  allowlist: '白名单放行',
  geo: '地域限制',
  http: 'HTTP 限制',
  cc: '频率限制',
  body: '请求体检测',
  exception: '例外放行',
  ban: '封禁检查',
  none: '无',
};

export function eventStageLabel(stage: string | undefined): string {
  if (!stage) return '—';
  return EVENT_STAGE_LABELS[stage] ?? stage;
}

export const EVENT_STAGE_OPTIONS: Array<{ value: string; label: string }> =
  Object.entries(EVENT_STAGE_LABELS)
    .filter(([value]) => value !== 'allowlist')
    .map(([value, label]) => ({ value, label }));

const EVENT_FAMILY_FALLBACK_KEYS = [
  'sqli',
  'xss',
  'cmd_injection',
  'code_injection',
  'path_traversal',
  'file_include',
  'file_upload',
  'ssrf',
  'ssti',
  'serialization',
  'xxe',
  'scanner',
  'protocol',
  'ldap_injection',
  'literal',
  'bot',
  'cc',
  'geo',
  'http',
  'vuln',
  'common',
  'exception',
];

export interface RuleCatalogEntry {
  id: string;
  name: string;
  family: string;
  familyName?: string;
}

export interface RuleCatalogIndex {
  rules: Map<string, RuleCatalogEntry>;
  families: Map<string, string>;
}

export function buildRuleCatalogIndex(catalog?: RuleCatalog | null): RuleCatalogIndex {
  const rules = new Map<string, RuleCatalogEntry>();
  const families = new Map<string, string>();
  if (!catalog) return { rules, families };

  for (const family of catalog.families ?? []) {
    const id = family?.id?.trim();
    const name = family?.name?.trim();
    if (id && name) families.set(id, name);
  }
  indexRules(catalog.common ?? [], rules);
  indexRules(catalog.vuln ?? [], rules);
  return { rules, families };
}

function indexRules(
  list: Array<{ id: string; name: string; family: string; family_name: string }>,
  rules: Map<string, RuleCatalogEntry>,
): void {
  for (const rule of list) {
    if (!rule?.id) continue;
    rules.set(rule.id, {
      id: rule.id,
      name: rule.name?.trim() || rule.id,
      family: rule.family,
      familyName: rule.family_name,
    });
  }
}

export function buildEventFamilyOptions(
  index: RuleCatalogIndex,
): Array<{ value: string; label: string }> {
  const options = new Map<string, string>();
  for (const [id, name] of index.families) {
    const trimmedId = id.trim();
    if (trimmedId) options.set(trimmedId, eventFamilyLabel(trimmedId, name));
  }
  for (const id of EVENT_FAMILY_FALLBACK_KEYS) {
    if (!options.has(id)) {
      options.set(id, eventFamilyLabel(id));
    }
  }
  return Array.from(options, ([value, label]) => ({ value, label }));
}

const EVENT_SPECIFIC_FIELD_LABELS: Record<string, string> = {
  host: 'Host',
  status: '状态码',
};

export function eventFieldLabel(field: string | undefined): string {
  if (!field) return '—';
  return EVENT_SPECIFIC_FIELD_LABELS[field] ?? vulnFieldLabel(field);
}

const EVENT_DECODE_STEP_LABELS: Record<string, string> = {
  url: 'URL 解码',
  html: 'HTML 解码',
  unicode: 'Unicode 解码',
  ctrlstrip: '控制字符清理',
  utf7: 'UTF-7 解码',
  base64: 'Base64 解码',
  hex: '十六进制解码',
  json: 'JSON 解码',
  gzip: 'GZip 解压',
};

export function eventDecodeStepLabel(step: string): string {
  return EVENT_DECODE_STEP_LABELS[step] ?? step;
}

export function formatDecodePath(path: string[] | undefined): string {
  if (!path || path.length === 0) return '—';
  return path.map(eventDecodeStepLabel).join(' → ');
}

export interface ResolvedRuleDisplay {
  ruleId?: string;
  ruleName?: string;
  family?: string;
  familyName: string;
}

export function resolveRuleDisplay(
  index: RuleCatalogIndex,
  input: {
    ruleId?: string;
    ruleName?: string;
    family?: string;
    familyName?: string;
  } = {},
): ResolvedRuleDisplay {
  const ruleId = input.ruleId?.trim() || undefined;
  const catalogRule = ruleId ? index.rules.get(ruleId) : undefined;
  const explicitName = input.ruleName?.trim();
  const ruleName = explicitName || catalogRule?.name?.trim() || ruleId;
  const family = input.family?.trim() || catalogRule?.family?.trim() || undefined;
  const catalogFamilyName = input.familyName?.trim()
    || catalogRule?.familyName?.trim()
    || (family ? index.families.get(family)?.trim() : undefined);
  const familyName = family
    ? eventFamilyLabel(family, catalogFamilyName)
    : (catalogFamilyName || '—');
  return { ruleId, ruleName, family, familyName };
}

export function resolveEventPrimaryRule(
  event: WafEvent,
  index: RuleCatalogIndex,
): ResolvedRuleDisplay {
  const firstHit = event.hits?.[0];
  return resolveRuleDisplay(index, {
    ruleId: event.rule_id || firstHit?.rule_id,
    ruleName: event.rule_name || firstHit?.rule_name,
    family: event.family || firstHit?.family,
  });
}

export function resolveEventSiteName(event: WafEvent, sites: Site[]): string {
  const explicit = event.site_name?.trim();
  if (explicit) return explicit;
  const found = sites.find((site) => site.id === event.site_id);
  return found?.name?.trim() || '未知站点';
}
