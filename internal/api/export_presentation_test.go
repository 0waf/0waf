package api

import "testing"

func TestExportPresentationLabels(t *testing.T) {
	t.Parallel()

	if got := countryExportLabel("TW"); got != "中国台湾" {
		t.Fatalf("countryExportLabel(TW) = %q, want 中国台湾", got)
	}
	if got := countryExportLabel("sg"); got != "新加坡" {
		t.Fatalf("countryExportLabel(sg) = %q, want 新加坡", got)
	}
	if got := eventActionExportLabel("allow", true); got != "仅观察" {
		t.Fatalf("eventActionExportLabel(allow, true) = %q", got)
	}
	if got := eventActionExportLabel("observe", false); got != "仅观察" {
		t.Fatalf("eventActionExportLabel(observe, false) = %q", got)
	}
	if got := eventFamilyExportLabel("sql_injection"); got != "SQL 注入" {
		t.Fatalf("eventFamilyExportLabel(sql_injection) = %q", got)
	}
	if got := auditActionExportLabel("policy.allowlist.add"); got != "从事件添加白名单" {
		t.Fatalf("auditActionExportLabel(policy.allowlist.add) = %q", got)
	}
	if got := auditActionExportLabel("policy.validate"); got != "策略操作" {
		t.Fatalf("auditActionExportLabel(policy.validate) = %q", got)
	}
	if got := auditErrorExportLabel("event_retention_apply_failed"); got != "应用攻击日志保留设置失败" {
		t.Fatalf("auditErrorExportLabel(event_retention_apply_failed) = %q", got)
	}
}
