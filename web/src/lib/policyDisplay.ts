import type { BodyMode, BodyOverflow } from '../api/types';

/** Complete ISO-3166 alpha-2 country/region code set (249 codes). */
export const ISO_COUNTRY_CODES = [
  'AD', 'AE', 'AF', 'AG', 'AI', 'AL', 'AM', 'AO', 'AQ', 'AR',
  'AS', 'AT', 'AU', 'AW', 'AX', 'AZ', 'BA', 'BB', 'BD', 'BE',
  'BF', 'BG', 'BH', 'BI', 'BJ', 'BL', 'BM', 'BN', 'BO', 'BQ',
  'BR', 'BS', 'BT', 'BV', 'BW', 'BY', 'BZ', 'CA', 'CC', 'CD',
  'CF', 'CG', 'CH', 'CI', 'CK', 'CL', 'CM', 'CN', 'CO', 'CR',
  'CU', 'CV', 'CW', 'CX', 'CY', 'CZ', 'DE', 'DJ', 'DK', 'DM',
  'DO', 'DZ', 'EC', 'EE', 'EG', 'EH', 'ER', 'ES', 'ET', 'FI',
  'FJ', 'FK', 'FM', 'FO', 'FR', 'GA', 'GB', 'GD', 'GE', 'GF',
  'GG', 'GH', 'GI', 'GL', 'GM', 'GN', 'GP', 'GQ', 'GR', 'GS',
  'GT', 'GU', 'GW', 'GY', 'HK', 'HM', 'HN', 'HR', 'HT', 'HU',
  'ID', 'IE', 'IL', 'IM', 'IN', 'IO', 'IQ', 'IR', 'IS', 'IT',
  'JE', 'JM', 'JO', 'JP', 'KE', 'KG', 'KH', 'KI', 'KM', 'KN',
  'KP', 'KR', 'KW', 'KY', 'KZ', 'LA', 'LB', 'LC', 'LI', 'LK',
  'LR', 'LS', 'LT', 'LU', 'LV', 'LY', 'MA', 'MC', 'MD', 'ME',
  'MF', 'MG', 'MH', 'MK', 'ML', 'MM', 'MN', 'MO', 'MP', 'MQ',
  'MR', 'MS', 'MT', 'MU', 'MV', 'MW', 'MX', 'MY', 'MZ', 'NA',
  'NC', 'NE', 'NF', 'NG', 'NI', 'NL', 'NO', 'NP', 'NR', 'NU',
  'NZ', 'OM', 'PA', 'PE', 'PF', 'PG', 'PH', 'PK', 'PL', 'PM',
  'PN', 'PR', 'PS', 'PT', 'PW', 'PY', 'QA', 'RE', 'RO', 'RS',
  'RU', 'RW', 'SA', 'SB', 'SC', 'SD', 'SE', 'SG', 'SH', 'SI',
  'SJ', 'SK', 'SL', 'SM', 'SN', 'SO', 'SR', 'SS', 'ST', 'SV',
  'SX', 'SY', 'SZ', 'TC', 'TD', 'TF', 'TG', 'TH', 'TJ', 'TK',
  'TL', 'TM', 'TN', 'TO', 'TR', 'TT', 'TV', 'TW', 'TZ', 'UA',
  'UG', 'UM', 'US', 'UY', 'UZ', 'VA', 'VC', 'VE', 'VG', 'VI',
  'VN', 'VU', 'WF', 'WS', 'YE', 'YT', 'ZA', 'ZM', 'ZW',
] as const;

const regionNames = typeof Intl.DisplayNames === 'function'
  ? new Intl.DisplayNames(['zh-CN'], { type: 'region' })
  : null;

const COUNTRY_NAME_OVERRIDES: Record<string, string> = {
  TW: '中国台湾',
};

export function countryDisplayName(code: string): string {
  const normalized = code.trim().toUpperCase();
  const override = COUNTRY_NAME_OVERRIDES[normalized];
  if (override) return override;
  try {
    return regionNames?.of(normalized) ?? code;
  } catch {
    return code;
  }
}

export function countryOptionLabel(code: string): string {
  const name = countryDisplayName(code);
  return name && name !== code ? `${name} (${code})` : code;
}

const POLICY_LABELS = {
  mode: { observe: '仅观察', enforce: '阻断' },
  failMode: { open: '故障时放行', closed: '故障时阻断' },
  blockLevel: { high: '高', medium: '中', low: '低' },
  pathType: { any: '任意路径', exact: '精确路径', prefix: '路径前缀' },
  ccKey: { ip: '按客户端 IP', 'ip+path': '按客户端 IP + 路径' },
  ccAction: { block: '阻断', observe: '仅观察' },
  geoMode: { block: '阻断', observe: '仅观察' },
  geoUnknown: { allow: '放行', block: '阻断' },
  bodyMode: {
    header_only: '仅检查请求头',
    stream: '流式检查',
    buffer: '完整缓冲',
  },
  bodyOverflow: { block: '阻断', observe: '仅观察', allow: '放行' },
  ruleMode: { observe: '仅观察', block: '阻断' },
  ruleMatcher: {
    regex: '正则表达式',
    literal: '字面量',
    literal_insensitive: '字面量（忽略大小写）',
  },
} as const;

export const MODE_OPTIONS = [
  { value: 'observe', label: POLICY_LABELS.mode.observe },
  { value: 'enforce', label: POLICY_LABELS.mode.enforce },
] as const;

export const FAIL_MODE_OPTIONS = [
  { value: 'open', label: POLICY_LABELS.failMode.open },
  { value: 'closed', label: POLICY_LABELS.failMode.closed },
] as const;

export const BLOCK_LEVEL_OPTIONS = [
  {
    value: 'high',
    label: POLICY_LABELS.blockLevel.high,
    description: '仅高置信度命中时阻断',
  },
  {
    value: 'medium',
    label: POLICY_LABELS.blockLevel.medium,
    description: '高或中置信度命中时阻断',
  },
  {
    value: 'low',
    label: POLICY_LABELS.blockLevel.low,
    description: '高/中置信度命中，或同一请求命中 2 条及以上不同规则时阻断',
  },
] as const;

function labelFrom<K extends keyof typeof POLICY_LABELS>(
  table: K,
  value: string,
): string {
  return (POLICY_LABELS[table] as Record<string, string>)[value] ?? value;
}

export function modeLabel(value: string): string {
  return labelFrom('mode', value);
}

export function failModeLabel(value: string): string {
  return labelFrom('failMode', value);
}

export function blockLevelLabel(value: string): string {
  return labelFrom('blockLevel', value);
}

export function blockLevelDescription(value: string): string {
  return BLOCK_LEVEL_OPTIONS.find((option) => option.value === value)?.description ?? '';
}

export function pathTypeLabel(value: string): string {
  return labelFrom('pathType', value);
}

export function ccKeyLabel(key: string): string {
  return labelFrom('ccKey', key);
}

export function ccActionLabel(action: string): string {
  return labelFrom('ccAction', action);
}

export function geoModeLabel(mode: string): string {
  return labelFrom('geoMode', mode);
}

export function geoUnknownLabel(unknown: string): string {
  return labelFrom('geoUnknown', unknown);
}

export function bodyModeLabel(mode: BodyMode | string): string {
  return labelFrom('bodyMode', mode);
}

export function bodyOverflowLabel(overflow: BodyOverflow | string): string {
  return labelFrom('bodyOverflow', overflow);
}

export function ruleModeLabel(mode: string): string {
  return labelFrom('ruleMode', mode);
}

export function ruleMatcherLabel(matcher: string): string {
  return labelFrom('ruleMatcher', matcher);
}

export function ruleExpired(
  expiresAt: string | null | undefined,
  expired?: boolean,
): boolean {
  if (expired !== undefined) return expired;
  if (!expiresAt) return false;
  const timestamp = Date.parse(expiresAt);
  return !Number.isNaN(timestamp) && timestamp <= Date.now();
}
