package api

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/0waf/0waf/internal/logd"
	"github.com/0waf/0waf/internal/store"
)

var eventTypeExportLabels = map[string]string{
	"attack":            "攻击事件",
	"waf_exception_hit": "例外命中",
	"request":           "请求事件",
}

var eventStageExportLabels = map[string]string{
	"waf_common": "通用规则检测",
	"waf_vuln":   "漏洞防护规则检测",
	"protocol":   "协议检查",
	"allowlist":  "白名单放行",
	"geo":        "地域限制",
	"http":       "HTTP 限制",
	"cc":         "频率限制",
	"body":       "请求体检测",
	"exception":  "例外放行",
	"ban":        "封禁检查",
	"none":       "无",
}

var eventRuleSetExportLabels = map[string]string{
	"protocol":  "协议检查",
	"allowlist": "白名单放行",
	"http":      "HTTP 限制",
	"cc":        "频率限制",
	"geo":       "地域限制",
	"common":    "通用规则",
	"vuln":      "漏洞防护规则",
	"ban":       "封禁检查",
}

var ruleFamilyExportLabels = map[string]string{
	"sqli":           "SQL 注入",
	"xss":            "跨站脚本",
	"cmd_injection":  "命令注入",
	"code_injection": "代码注入",
	"path_traversal": "路径穿越",
	"file_include":   "文件包含",
	"file_upload":    "文件上传",
	"ssrf":           "服务端请求伪造",
	"ssti":           "模板注入",
	"serialization":  "反序列化",
	"xxe":            "XML 外部实体",
	"scanner":        "扫描器",
	"protocol":       "协议异常",
	"ldap_injection": "LDAP 注入",
}

var eventFamilyAliases = map[string]string{
	"sql_injection":       "sqli",
	"command_injection":   "cmd_injection",
	"directory_traversal": "path_traversal",
	"file_inclusion":      "file_include",
	"deserialization":     "serialization",
}

var eventSpecificFamilyLabels = map[string]string{
	"bot":       "爬虫",
	"cc":        "频率限制",
	"geo":       "地域限制",
	"http":      "HTTP 限制",
	"allowlist": "白名单",
	"common":    "通用规则",
	"vuln":      "漏洞防护规则",
	"literal":   "自定义规则",
	"exception": "例外规则",
	"ban":       "封禁命中",
}

var eventFieldExportLabels = map[string]string{
	"method":       "请求方法",
	"target":       "请求目标",
	"path":         "路径",
	"query":        "查询串",
	"query_pair":   "查询参数",
	"header_name":  "请求头名称",
	"header_value": "请求头值",
	"cookie_name":  "Cookie 名称",
	"cookie_value": "Cookie 值",
	"user_agent":   "User-Agent",
	"referer":      "Referer",
	"content_type": "Content-Type",
	"body":         "请求体",
	"form_pair":    "表单参数",
	"host":         "Host",
	"status":       "状态码",
}

var eventConfidenceExportLabels = map[string]string{
	"high":   "高",
	"medium": "中",
	"low":    "低",
}

var eventDecodeStepExportLabels = map[string]string{
	"url":       "URL 解码",
	"html":      "HTML 解码",
	"unicode":   "Unicode 解码",
	"ctrlstrip": "控制字符清理",
	"utf7":      "UTF-7 解码",
	"base64":    "Base64 解码",
	"hex":       "十六进制解码",
	"json":      "JSON 解码",
	"gzip":      "GZip 解压",
}

var eventBodyModeExportLabels = map[string]string{
	"header_only": "仅检查请求头",
	"stream":      "流式检查",
	"buffer":      "完整缓冲",
}

func labelOrOriginal(labels map[string]string, value string) string {
	if value == "" {
		return ""
	}
	if label, ok := labels[value]; ok {
		return label
	}
	return value
}

func eventTypeExportLabel(value string) string {
	if value != "" {
		if label, ok := eventTypeExportLabels[value]; ok {
			return label
		}
		return "其他类型"
	}
	return labelOrOriginal(eventTypeExportLabels, value)
}

func eventActionExportLabel(action string, wouldBlock bool) string {
	if action == "allow" && wouldBlock {
		return "仅观察"
	}
	if action == "block" {
		return "阻断"
	}
	if action == "allow" {
		return "允许"
	}
	if action == "observe" {
		return "仅观察"
	}
	if action == "" {
		return ""
	}
	return "未知动作"
}

func eventFamilyExportLabel(value string) string {
	key := strings.ToLower(strings.TrimSpace(value))
	if key == "" {
		return ""
	}
	if canonical, ok := eventFamilyAliases[key]; ok {
		key = canonical
	}
	if label, ok := ruleFamilyExportLabels[key]; ok {
		return label
	}
	if label, ok := eventSpecificFamilyLabels[key]; ok {
		return label
	}
	return value
}

func eventDecodeStepExportLabel(step string) string {
	return labelOrOriginal(eventDecodeStepExportLabels, step)
}

func translateDecodePathForExport(path []string) []string {
	if len(path) == 0 {
		return path
	}
	translated := make([]string, len(path))
	for i, step := range path {
		translated[i] = eventDecodeStepExportLabel(step)
	}
	return translated
}

func eventBoolExportLabel(value bool) string {
	if value {
		return "是"
	}
	return "否"
}

// translateEventForExport converts stored enum values and raw technical labels
// into the same operator-facing Chinese labels used by the web console. The
// event identifiers and request evidence remain untouched.
func translateEventForExport(event logd.Event) logd.Event {
	event.EventType = eventTypeExportLabel(event.EventType)
	event.Action = eventActionExportLabel(event.Action, event.WouldBlock)
	event.Stage = labelOrOriginal(eventStageExportLabels, event.Stage)
	event.RuleSet = labelOrOriginal(eventRuleSetExportLabels, event.RuleSet)
	event.Family = eventFamilyExportLabel(event.Family)
	event.Field = labelOrOriginal(eventFieldExportLabels, event.Field)
	event.Confidence = labelOrOriginal(eventConfidenceExportLabels, event.Confidence)
	event.BodyMode = labelOrOriginal(eventBodyModeExportLabels, event.BodyMode)
	event.Country = countryExportLabel(event.Country)
	event.DecodePath = translateDecodePathForExport(event.DecodePath)
	for i := range event.Hits {
		hit := &event.Hits[i]
		hit.Family = eventFamilyExportLabel(hit.Family)
		hit.Confidence = labelOrOriginal(eventConfidenceExportLabels, hit.Confidence)
		hit.Field = labelOrOriginal(eventFieldExportLabels, hit.Field)
		hit.Stage = labelOrOriginal(eventStageExportLabels, hit.Stage)
		hit.DecodePath = translateDecodePathForExport(hit.DecodePath)
	}
	if event.Request != nil {
		event.Request.Country = countryExportLabel(event.Request.Country)
	}
	return event
}

var auditActionExportLabels = map[string]string{
	"auth.login":                    "管理员登录",
	"auth.logout":                   "退出登录",
	"site.create":                   "创建站点",
	"site.update":                   "修改站点",
	"site.delete":                   "删除站点",
	"site.rollback":                 "回滚站点配置",
	"listener.create":               "创建监听器",
	"listener.update":               "修改监听器",
	"listener.delete":               "删除监听器",
	"policy.exception.add":          "从事件添加例外",
	"policy.allowlist.add":          "从事件添加白名单",
	"ban.create":                    "创建封禁",
	"ban.update":                    "修改封禁",
	"ban.delete":                    "删除封禁",
	"ban.unban":                     "解除自动封禁",
	"ban_policy.update":             "修改封禁配置",
	"rule_policy.update":            "修改默认防护策略",
	"block_page.update":             "修改拦截页面",
	"rule_catalog.import":           "导入漏洞规则包",
	"custom_rule.create":            "创建自定义规则",
	"custom_rule.update":            "修改自定义规则",
	"custom_rule.delete":            "删除自定义规则",
	"certificate.import":            "导入证书",
	"certificate.update":            "更新证书",
	"certificate.rotate":            "轮换证书",
	"certificate.rematerialize":     "重新生成证书文件",
	"certificate.master_key_rotate": "轮换证书主密钥",
	"certificate.delete":            "删除证书",
	"certificate_api_key.update":    "配置证书接口密钥",
	"certificate_api_key.delete":    "删除证书接口密钥",
	"rule_feed.configure":           "配置规则更新",
	"rule_feed.check":               "检查规则更新",
	"rule_feed.rollback":            "回滚规则版本",
	"rule_feed.token_clear":         "清除订阅 token",
	"event.export":                  "导出攻击事件",
	"event_archive.download":        "下载攻击日志归档",
	"event_retention.configure":     "配置攻击日志保留策略",
	"event_retention.reset":         "恢复攻击日志保留默认策略",
	"audit.export":                  "导出审计日志",
	"syslog.configure":              "配置日志外发",
	"syslog.reset":                  "恢复日志外发默认配置",
}

var auditActionExportResources = map[string]string{
	"site":                "站点",
	"listener":            "监听器",
	"policy":              "策略",
	"ban":                 "封禁",
	"ban_policy":          "封禁配置",
	"rule_policy":         "默认防护策略",
	"block_page":          "拦截页面",
	"rule_catalog":        "漏洞规则目录",
	"custom_rule":         "自定义规则",
	"certificate":         "证书",
	"certificate_api_key": "证书接口密钥",
	"auth":                "管理员",
	"event":               "攻击事件",
	"event_archive":       "攻击日志归档",
	"event_retention":     "攻击日志保留策略",
	"audit":               "审计日志",
	"syslog":              "日志外发",
	"system":              "系统",
	"api":                 "管理操作",
	"rule_feed":           "规则更新",
}

var auditActionExportVerbs = map[string]string{
	"create":        "创建",
	"update":        "修改",
	"delete":        "删除",
	"import":        "导入",
	"export":        "导出",
	"rollback":      "回滚",
	"login":         "登录",
	"logout":        "退出",
	"rotate":        "轮换",
	"rematerialize": "重新生成",
	"list":          "查询",
	"get":           "查看",
	"read":          "查看",
	"check":         "检查",
	"clear":         "清除",
	"configure":     "配置",
	"reset":         "恢复",
	"unban":         "解除",
	"add":           "添加",
}

func auditActionExportLabel(action string) string {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return "未知操作"
	}
	if label, ok := auditActionExportLabels[trimmed]; ok {
		return label
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '.' })
	resource := ""
	verb := ""
	if len(parts) > 0 {
		resource = auditActionExportResources[parts[0]]
		verb = auditActionExportVerbs[parts[len(parts)-1]]
	}
	switch {
	case verb != "" && resource != "":
		return verb + resource
	case verb != "":
		return verb
	case resource != "":
		return resource + "操作"
	default:
		return "其他操作"
	}
}

var auditResourceExportLabels = map[string]string{
	"site":                "站点",
	"listener":            "监听器",
	"policy":              "策略",
	"ban":                 "封禁",
	"ban_policy":          "封禁配置",
	"rule_policy":         "默认防护策略",
	"block_page":          "拦截页面",
	"rule_catalog":        "漏洞规则目录",
	"custom_rule":         "自定义规则",
	"certificate":         "证书",
	"certificate_api_key": "证书接口密钥",
	"session":             "会话",
	"event":               "攻击事件",
	"event_archive":       "攻击日志归档",
	"event_retention":     "攻击日志保留策略",
	"audit":               "审计日志",
	"syslog":              "日志外发",
	"system":              "系统",
	"api":                 "管理操作",
	"rule_feed":           "规则更新",
}

func auditResourceExportLabel(resourceType string) string {
	trimmed := strings.TrimSpace(resourceType)
	if trimmed == "" {
		return ""
	}
	if label, ok := auditResourceExportLabels[trimmed]; ok {
		return label
	}
	return "其他"
}

var auditResultExportLabels = map[string]string{
	"success": "成功",
	"failure": "失败",
}

func auditResultExportLabel(result string) string {
	if result == "" {
		return ""
	}
	if label, ok := auditResultExportLabels[result]; ok {
		return label
	}
	return "未知"
}

var auditErrorExportLabels = map[string]string{
	"invalid_credentials":                     "用户名或密码错误",
	"invalid_request":                         "请求无效",
	"unauthorized":                            "未登录或登录已失效",
	"unauthenticated":                         "未登录或登录已失效",
	"forbidden":                               "没有操作权限",
	"not_found":                               "内容不存在",
	"method_not_allowed":                      "请求方法不允许",
	"conflict":                                "内容冲突",
	"precondition_failed":                     "内容已更新",
	"request_too_large":                       "请求内容过大",
	"unsupported_media_type":                  "不支持的媒体类型",
	"rate_limited":                            "请求过于频繁",
	"validation_failed":                       "内容校验未通过",
	"storage_failed":                          "存储失败",
	"internal_error":                          "内部错误",
	"server_error":                            "服务端错误",
	"request_failed":                          "请求失败",
	"invalid_policy":                          "防护策略无效",
	"materialization_unsafe":                  "证书文件生成不安全",
	"materialization_conflict":                "证书文件生成冲突",
	"materialization_failed":                  "证书文件生成失败",
	"certificate_materialization_unavailable": "证书文件生成不可用",
	"certificate_key_unavailable":             "证书密钥不可用",
	"stored_certificate_invalid":              "已存证书无效",
	"stored_certificate_mismatch":             "已存证书不匹配",
	"encryption_failed":                       "加密失败",
	"decryption_failed":                       "解密失败",
	"key_mismatch":                            "主密钥不匹配",
	"rule_feed_unconfigured":                  "规则源未配置",
	"rule_feed_public_key_unavailable":        "规则源验签公钥不可用",
	"rule_feed_upstream":                      "规则源请求失败",
	"rule_feed_invalid":                       "规则包无效",
	"rule_feed_replay":                        "规则包重放被拒绝",
	"rule_feed_downgrade":                     "规则版本降级被拒绝",
	"rule_feed_token_key_unavailable":         "订阅 token 密钥不可用",
	"rule_feed_history_not_found":             "规则历史版本不存在",
	"rule_feed_history_active":                "不能回滚到当前生效版本",
	"rule_feed_history_invalid":               "规则历史版本无效",
	"rule_feed_apply_failed":                  "规则版本应用失败",
	"syslog_unavailable":                      "日志外发服务不可用",
	"syslog_apply_failed":                     "应用日志外发配置失败",
	"syslog_persistence_failed":               "保存日志外发配置失败",
	"event_retention_unavailable":             "攻击日志保留控制通道不可用",
	"event_retention_apply_failed":            "应用攻击日志保留设置失败",
	"event_retention_persistence_failed":      "保存攻击日志保留设置失败",
	"unavailable":                             "服务不可用",
	"locked_out":                              "尝试次数过多",
	"auth_unavailable":                        "认证服务不可用",
	"nginx_test_failed":                       "NGINX 配置校验失败",
	"nginx_reload_failed":                     "NGINX 重载失败",
	"reload_failed":                           "NGINX 重载失败",
}

func auditErrorExportLabel(code string) string {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return ""
	}
	if label, ok := auditErrorExportLabels[trimmed]; ok {
		return label
	}
	return "操作失败"
}

var auditDetailExportLabels = map[string]string{
	"name":                     "名称",
	"site_name":                "站点名称",
	"common_name":              "通用名称",
	"reason":                   "原因",
	"target_revision":          "目标版本",
	"new_revision":             "新版本",
	"revision":                 "版本",
	"mode":                     "模式",
	"protocol":                 "协议",
	"action":                   "操作",
	"result":                   "结果",
	"status":                   "状态",
	"error":                    "错误",
	"target":                   "目标",
	"expires_at":               "过期时间",
	"port":                     "端口",
	"host":                     "域名",
	"path":                     "路径",
	"message":                  "说明",
	"scope":                    "作用域",
	"cidr":                     "IP/CIDR",
	"ip":                       "IP",
	"enabled":                  "启用状态",
	"threshold":                "阈值",
	"window_seconds":           "统计窗口（秒）",
	"tiers_seconds":            "分档时长",
	"event_id":                 "事件 ID",
	"exception_id":             "例外 ID",
	"allowlist_id":             "白名单 ID",
	"request_id":               "请求 ID",
	"site_id":                  "站点 ID",
	"listener_id":              "监听器 ID",
	"certificate_id":           "证书 ID",
	"history_id":               "历史记录 ID",
	"resource_id":              "资源 ID",
	"http_method":              "HTTP 方法",
	"http_path":                "HTTP 路径",
	"rule_id":                  "规则 ID",
	"event_type":               "事件类型",
	"stage":                    "阶段",
	"family":                   "家族",
	"client_ip":                "客户端 IP",
	"resource_type":            "资源类型",
	"transport":                "传输方式",
	"sources_events":           "WAF 安全事件来源",
	"sources_audit":            "审计日志来源",
	"sources_ops":              "运维日志来源",
	"ops_min_level":            "运维日志最小级别",
	"tls_configured":           "已配置 TLS",
	"tls_insecure_skip_verify": "跳过 TLS 校验",
	"retention_days":           "事件库保留天数",
	"archive_retention_days":   "归档保留天数",
	"date":                     "UTC 日期",
	"filename":                 "文件名",
	"size_bytes":               "文件大小（字节）",
	"unchanged":                "证书内容未变化",
	"chain_length":             "证书链长度",
	"fingerprint_sha256":       "证书指纹",
	"cert_sha256":              "证书摘要",
	"expired":                  "已过期",
	"not_yet_valid":            "尚未生效",
	"pages":                    "拦截页面",
	"url_configured":           "已配置规则源地址",
	"has_token":                "已配置订阅 token",
	"url_updated":              "已更新规则源地址",
	"token_updated":            "已更新订阅 token",
	"token_cleared":            "已清除订阅 token",
	"changed":                  "是否变更",
	"sequence":                 "规则序列",
	"channel":                  "规则通道",
	"rule_count":               "规则数量",
	"ruleset_version":          "规则集版本",
	"restored_history_id":      "已恢复历史记录 ID",
	"restored_sequence":        "已恢复规则序列",
	"restored_channel":         "已恢复规则通道",
	"restored_source":          "已恢复规则来源",
	"restored_ruleset_version": "已恢复规则集版本",
	"configured":               "已配置",
	"kind":                     "类型",
	"type":                     "类型",
	"value":                    "值",
	"password":                 "密码",
	"private_key":              "私钥",
	"token":                    "令牌",
	"csrf_token":               "CSRF 令牌",
	"cookie":                   "Cookie",
	"authorization":            "Authorization",
	"before_hash":              "变更前摘要",
	"after_hash":               "变更后摘要",
	"note":                     "备注",
	"format":                   "格式",
	"returned":                 "返回条数",
	"has_more":                 "还有更多",
	"actor":                    "操作人",
	"from":                     "开始时间",
	"to":                       "结束时间",
	"cursor":                   "游标",
	"limit":                    "条数上限",
}

func auditDetailExportKeyLabel(key string) string {
	if label, ok := auditDetailExportLabels[key]; ok {
		return label
	}
	return key
}

var auditDetailStringLabels = map[string]map[string]string{
	"mode": {
		"observe": "仅观察",
		"enforce": "阻断",
	},
	"scope": {
		"global": "全局",
		"site":   "站点",
	},
	"kind": {
		"rule_id": "规则 ID",
		"family":  "规则家族",
	},
	"type": {
		"any":    "任意路径",
		"exact":  "精确路径",
		"prefix": "路径前缀",
	},
	"result": {
		"success": "成功",
		"failure": "失败",
	},
	"channel": {
		"free":         "免费",
		"subscription": "订阅",
		"offline":      "离线",
	},
	"restored_channel": {
		"free":         "免费",
		"subscription": "订阅",
		"offline":      "离线",
	},
	"source": {
		"feed":     "规则源",
		"offline":  "离线导入",
		"override": "界面配置",
		"config":   "配置文件",
		"none":     "未配置",
	},
	"restored_source": {
		"feed":     "规则源",
		"offline":  "离线导入",
		"override": "界面配置",
		"config":   "配置文件",
		"none":     "未配置",
	},
	"ops_min_level": {
		"debug": "调试",
		"info":  "信息",
		"warn":  "警告",
		"error": "错误",
	},
	"level": {
		"debug": "调试",
		"info":  "信息",
		"warn":  "警告",
		"error": "错误",
	},
	"status": {
		"ok":            "正常",
		"degraded":      "降级",
		"starting":      "启动中",
		"unavailable":   "不可用",
		"error":         "错误",
		"valid":         "有效",
		"expired":       "已过期",
		"not_yet_valid": "尚未生效",
	},
}

func translateAuditDetailString(key, value string) string {
	if value == "" {
		return value
	}
	switch key {
	case "transport":
		return strings.ToUpper(value)
	case "protocol":
		return strings.ToUpper(value)
	case "action":
		if strings.Contains(value, ".") {
			return auditActionExportLabel(value)
		}
		return eventActionExportLabel(value, false)
	case "event_type":
		return eventTypeExportLabel(value)
	case "stage":
		return labelOrOriginal(eventStageExportLabels, value)
	case "family":
		return eventFamilyExportLabel(value)
	case "resource_type":
		return auditResourceExportLabel(value)
	}
	if labels, ok := auditDetailStringLabels[key]; ok {
		if label, ok := labels[value]; ok {
			return label
		}
	}
	return value
}

func translateAuditDetailValue(key string, value any) any {
	switch typed := value.(type) {
	case map[string]any:
		translated := make(map[string]any, len(typed))
		for childKey, childValue := range typed {
			translated[auditDetailExportKeyLabel(childKey)] = translateAuditDetailValue(childKey, childValue)
		}
		return translated
	case []any:
		translated := make([]any, len(typed))
		for i, item := range typed {
			translated[i] = translateAuditDetailValue(key, item)
		}
		return translated
	case string:
		return translateAuditDetailString(key, typed)
	case bool:
		return eventBoolExportLabel(typed)
	default:
		return value
	}
}

func translateAuditDetailForExport(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return raw
	}
	encoded, err := json.Marshal(translateAuditDetailValue("", value))
	if err != nil {
		return raw
	}
	return json.RawMessage(encoded)
}

func translateAuditEntryForExport(entry store.AuditEntry) store.AuditEntry {
	entry.Action = auditActionExportLabel(entry.Action)
	entry.ResourceType = auditResourceExportLabel(entry.ResourceType)
	entry.Result = auditResultExportLabel(entry.Result)
	entry.ErrorCode = auditErrorExportLabel(entry.ErrorCode)
	entry.Detail = translateAuditDetailForExport(entry.Detail)
	return entry
}
