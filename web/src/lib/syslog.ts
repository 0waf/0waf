import type {
  SyslogConfig,
  SyslogOpsLevel,
  SyslogRuntimeStatus,
  SyslogTransport,
} from '../api/types';

export const SYSLOG_TRANSPORT_OPTIONS: Array<{ value: SyslogTransport; label: string }> = [
  { value: '', label: '未选择（启用时必填）' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp', label: 'TCP' },
  { value: 'tls', label: 'TLS' },
];

export const SYSLOG_FACILITY_OPTIONS = [
  'kern',
  'user',
  'mail',
  'daemon',
  'auth',
  'syslog',
  'lpr',
  'news',
  'uucp',
  'cron',
  'authpriv',
  'ftp',
  'local0',
  'local1',
  'local2',
  'local3',
  'local4',
  'local5',
  'local6',
  'local7',
] as const;

export const SYSLOG_OPS_LEVEL_OPTIONS: Array<{ value: SyslogOpsLevel; label: string }> = [
  { value: 'debug', label: 'debug' },
  { value: 'info', label: 'info' },
  { value: 'warn', label: 'warn' },
  { value: 'error', label: 'error' },
];

export function syslogSourceLabel(source: string): string {
  if (source === 'override') return 'UI 覆盖';
  if (source === 'config') return '配置文件';
  if (source === 'override_invalid') return '覆盖无效';
  return source || '未知';
}

export function syslogRuntimePresentation(
  config: SyslogConfig,
  runtime: SyslogRuntimeStatus,
): { label: string; tone: 'ok' | 'warn' | 'danger' | 'info' | 'neutral' } {
  if (!runtime.available) return { label: '控制通道不可用', tone: 'danger' };
  if (!config.enabled) return { label: '未启用', tone: 'neutral' };
  if (runtime.enabled && runtime.connected) return { label: '已连接', tone: 'ok' };
  if (runtime.enabled) return { label: '已启用，未连接', tone: 'warn' };
  return { label: '配置待应用', tone: 'warn' };
}

function validHostPort(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed !== value) return false;
  const ipv6 = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/.exec(trimmed);
  const host = /^([A-Za-z0-9.-]+):(\d{1,5})$/.exec(trimmed);
  const portText = ipv6?.[2] ?? host?.[2];
  if (!portText) return false;
  const port = Number(portText);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function validAbsoluteCleanPath(value: string): boolean {
  if (!value) return true;
  if (!/^\/[A-Za-z0-9._+/-]+$/.test(value)) return false;
  if (value === '/' || value.endsWith('/')) return false;
  return !value.includes('//') && !value.includes('/./') &&
    !value.includes('/../') && !value.endsWith('/.') && !value.endsWith('/..');
}

function parseGoDurationMs(value: string): number | null {
  const match = /^(\d+(?:\.\d+)?)(ms|s)$/.exec(value.trim());
  if (!match) return null;
  const amount = Number(match[1]);
  if (!Number.isFinite(amount)) return null;
  return match[2] === 's' ? amount * 1000 : amount;
}

export function validateSyslogConfig(config: SyslogConfig): string | null {
  if (config.transport && !['udp', 'tcp', 'tls'].includes(config.transport)) {
    return '传输方式只能是 UDP、TCP 或 TLS。';
  }
  if (config.enabled && !config.transport) {
    return '启用日志外发时必须选择传输方式。';
  }
  if (config.enabled && !config.address.trim()) {
    return '启用日志外发时必须填写目标地址。';
  }
  if (config.address && !validHostPort(config.address)) {
    return '目标地址必须使用 host:port 格式；IPv6 使用 [addr]:port。';
  }
  if (!SYSLOG_FACILITY_OPTIONS.includes(config.facility as typeof SYSLOG_FACILITY_OPTIONS[number])) {
    return 'Facility 必须是标准 RFC 5424 名称。';
  }
  if (config.hostname && (!/^[!-~]{1,255}$/.test(config.hostname))) {
    return 'HOSTNAME 必须是 1–255 个不含空白的可打印 ASCII 字符。';
  }
  if (
    !Number.isInteger(config.max_message_bytes)
    || config.max_message_bytes < 512
    || config.max_message_bytes > 65535
  ) {
    return '最大消息字节数必须是 512–65535 的整数。';
  }
  if (config.transport === 'udp' && config.max_message_bytes > 65507) {
    return 'UDP 最大消息字节数不能超过 65507。';
  }
  const timeoutMs = parseGoDurationMs(config.timeout);
  if (timeoutMs === null || timeoutMs < 100 || timeoutMs > 30000) {
    return '超时必须是 100ms–30s 的 Go duration，例如 5s 或 500ms。';
  }
  if (
    !Number.isInteger(config.queue_capacity)
    || config.queue_capacity < 1
    || config.queue_capacity > 65536
  ) {
    return '每来源队列条数上限必须是 1–65536 的整数。';
  }
  if (
    !Number.isInteger(config.queue_max_bytes)
    || config.queue_max_bytes < 64 * 1024
    || config.queue_max_bytes > 256 * 1024 * 1024
  ) {
    return '每来源队列字节上限必须在 64 KiB–256 MiB 之间。';
  }
  if (config.queue_max_bytes < config.max_message_bytes) {
    return '每来源队列字节上限不能小于最大消息字节数。';
  }
  if (!['debug', 'info', 'warn', 'error'].includes(config.sources.ops.min_level)) {
    return '运维日志最小级别必须是 debug、info、warn 或 error。';
  }
  if (
    config.sources.ops.enabled
    && config.sources.ops.nginx
    && !config.sources.ops.nginx_log_file
  ) {
    return '开启 NGINX 错误日志时必须配置日志文件路径。';
  }
  if (!validAbsoluteCleanPath(config.sources.ops.nginx_log_file)) {
    return 'NGINX 错误日志路径必须是绝对干净路径。';
  }
  const hasTLSFields = Boolean(
    config.tls.server_name
    || config.tls.ca_file
    || config.tls.client_cert_file
    || config.tls.client_key_file
    || config.tls.insecure_skip_verify,
  );
  if (hasTLSFields && config.transport !== 'tls') {
    return 'TLS 配置仅在传输方式为 TLS 时可用。';
  }
  for (const [label, value] of [
    ['CA 文件', config.tls.ca_file],
    ['客户端证书文件', config.tls.client_cert_file],
    ['客户端私钥文件', config.tls.client_key_file],
  ] as const) {
    if (!validAbsoluteCleanPath(value)) {
      return `${label}必须是绝对干净路径。`;
    }
  }
  if (
    (config.tls.client_cert_file === '') !== (config.tls.client_key_file === '')
  ) {
    return '客户端证书文件和客户端私钥文件必须同时配置或同时留空。';
  }
  return null;
}
