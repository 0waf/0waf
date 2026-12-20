export type SiteMode = 'observe' | 'enforce';
export type SiteFailMode = 'open' | 'closed';
export type SiteBlockLevel = 'high' | 'medium' | 'low';

export type AllowlistPathType = 'any' | 'exact' | 'prefix';

export interface AllowlistPath {
  type: AllowlistPathType;
  value?: string;
}

export interface AllowlistRule {
  id: string;
  cidr: string;
  path: AllowlistPath;
  methods: string[];
  expires_at: string | null;
  bypass_mask: number;
  enabled: boolean;
  /** Response-only computed marker; stripped from write bodies. */
  expired?: boolean;
}

export interface AllowlistPolicy {
  enabled: boolean;
  rules: AllowlistRule[];
}

export interface HttpPolicy {
  enabled: boolean;
  allowed_methods: string[];
  max_url_bytes: number;
  max_header_count: number;
  max_header_bytes: number;
  max_body_bytes: number;
  max_upload_bytes: number;
  allowed_content_types: string[];
}

export type ExceptionTargetKind = 'rule_id' | 'family';
export type ExceptionPathType = 'any' | 'exact' | 'prefix';

export interface ExceptionTarget {
  kind: ExceptionTargetKind;
  value: string;
}

export interface ExceptionPath {
  type: ExceptionPathType;
  value?: string;
}

export interface ExceptionRule {
  id: string;
  target: ExceptionTarget;
  path: ExceptionPath;
  methods: string[];
  cidrs: string[];
  expires_at: string | null;
  enabled: boolean;
  /** Response-only computed marker; stripped from write bodies. */
  expired?: boolean;
}

export interface ExceptionsPolicy {
  enabled: boolean;
  rules: ExceptionRule[];
}

export type GeoMode = 'block' | 'observe';
export type GeoUnknown = 'allow' | 'block';

export interface GeoPolicy {
  enabled: boolean;
  mode: GeoMode;
  /** Canonical uppercase ISO-3166 alpha-2 country codes. */
  countries: string[];
  unknown: GeoUnknown;
}

export type CCPathKey = 'ip' | 'ip+path';
export type CCAction = 'block' | 'observe';

export interface CCRule {
  id: string;
  path: AllowlistPath;
  key: CCPathKey;
  threshold: number;
  window_seconds: number;
  action: CCAction;
  status: number;
  expires_at: string | null;
  enabled: boolean;
  /** Response-only computed marker; stripped from PATCH/PUT bodies. */
  expired?: boolean;
}

export interface CCPolicy {
  enabled: boolean;
  rules: CCRule[];
}

export interface CommonWafPolicy {
  enabled: boolean;
  block_level: SiteBlockLevel;
  family_overrides: Record<string, boolean>;
}

export type RuleMode = 'observe' | 'block';

export interface CustomRuleRef {
  rule_id: string;
  enabled?: boolean;
  mode?: RuleMode;
}

export interface VulnWafPolicy {
  enabled: boolean;
  family_overrides: Record<string, boolean>;
  rule_overrides: Record<string, boolean>;
  custom_rules?: CustomRuleRef[];
}

export type RuleFamily =
  | 'sqli'
  | 'xss'
  | 'cmd_injection'
  | 'code_injection'
  | 'path_traversal'
  | 'file_include'
  | 'file_upload'
  | 'ssrf'
  | 'ssti'
  | 'serialization'
  | 'xxe'
  | 'scanner'
  | 'protocol'
  | 'ldap_injection';

export type RuleConfidence = 'low' | 'medium' | 'high';
export type RuleMatcher = 'literal' | 'literal_insensitive' | 'regex';

export interface GlobalCustomRule {
  id: string;
  name?: string;
  family: RuleFamily;
  confidence: RuleConfidence;
  matcher: RuleMatcher;
  patterns: string[];
  requires: string | null;
  keys: string[];
  fields: string[];
  status: number;
  default_enabled: boolean;
  default_mode: RuleMode;
}

export interface WAFEvalDecision {
  ok: boolean;
  action: string;
  status: number;
  stage: number;
  would_block: number;
  internal_error: number;
  allowlisted: number;
  bypass_mask: number;
  rule_id: string;
  family: string;
  field: string;
  confidence: number;
  confidence_name: string;
  offset: number;
  bytes_inspected: number;
  bytes_forwarded_before_block: number;
  decode_path: string[];
  error?: string;
}

export interface CustomRuleTestResult {
  rule_id: string;
  matched: boolean;
  decision: WAFEvalDecision;
}

export type DefaultProtectionPolicy = PolicyDocument;

export interface RulePolicyResponse {
  schema_version: number;
  default_policy: DefaultProtectionPolicy;
  custom_rules: GlobalCustomRule[];
}

export type BodyMode = 'header_only' | 'stream' | 'buffer';
export type BodyOverflow = 'block' | 'observe' | 'allow';

export interface BodyWafPolicy {
  mode: BodyMode;
  window_bytes: number;
  overlap_bytes: number;
  stream_limit: number;
  stream_forward: boolean;
  overflow: BodyOverflow;
}

export interface WafPolicy {
  common: CommonWafPolicy;
  vuln: VulnWafPolicy;
  body: BodyWafPolicy;
}

export interface PolicyDocument {
  schema_version: number;
  mode: SiteMode;
  fail_mode: SiteFailMode;
  allowlist: AllowlistPolicy;
  http: HttpPolicy;
  exceptions: ExceptionsPolicy;
  geo: GeoPolicy;
  cc: CCPolicy;
  waf: WafPolicy;
}
