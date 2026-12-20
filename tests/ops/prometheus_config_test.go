package ops_test

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var forbiddenMetricLabels = map[string]struct{}{
	"rule_id":      {},
	"path":         {},
	"query":        {},
	"client_ip":    {},
	"request_id":   {},
	"uri":          {},
	"url":          {},
	"raw_query":    {},
	"header":       {},
	"headers":      {},
	"cookie":       {},
	"cookies":      {},
	"body":         {},
	"user_agent":   {},
	"request_path": {},
}

// documentedMetricLabels pins the public metric contract labels consumed by
// the alert expressions. The NGINX module documentation lives in the private
// module repository, so the public test keeps the label allowlist local.
var documentedMetricLabels = map[string][]string{
	"waf_requests_total":           {"site", "action", "stage"},
	"waf_hits_total":               {"site", "family", "confidence"},
	"waf_auto_ban_triggered_total": {"site", "tier"},
	"waf_ban_rejections_total":     {"site", "kind"},
	"waf_ban_zone_full_total":      {},
	"waf_cc_rejections_total":      {"site"},
	"waf_geo_rejections_total":     {"site", "country"},
	"waf_http_rejections_total":    {"site", "reason"},
	"waf_allowlist_bypass_total":   {"site", "kind"},
	"waf_body_inspected_bytes":     {"site", "mode"},
	"waf_body_overflow_total":      {"site", "policy"},
	"waf_body_windows_total":       {"site"},
	"waf_stream_forward_bytes":     {"site"},
	"waf_event_dropped_total":      {"reason"},
	"waf_engine_errors_total":      {"site", "kind"},
	"waf_cc_shm_full_total":        {},
	"waf_request_duration_seconds": {"site", "stage"},
	"waf_metrics_overflow_total":   {},
}

var (
	metricTokenRE     = regexp.MustCompile(`\b(waf_[a-zA-Z0-9_]+)\b`)
	metricSelectorRE  = regexp.MustCompile(`\b(waf_[a-zA-Z0-9_]+)\s*\{([^}]*)\}`)
	labelMatcherRE    = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)`)
	aggregatorLabelRE = regexp.MustCompile(`(?i)\b(?:by|without)\s*\(([^)]*)\)`)
)

type prometheusScrapeConfig struct {
	ScrapeConfigs []struct {
		JobName     string `yaml:"job_name"`
		Scheme      string `yaml:"scheme"`
		MetricsPath string `yaml:"metrics_path"`
		Static      []struct {
			Targets []string `yaml:"targets"`
		} `yaml:"static_configs"`
	} `yaml:"scrape_configs"`
}

type prometheusAlertFile struct {
	Groups []prometheusAlertGroup `yaml:"groups"`
}

type prometheusAlertGroup struct {
	Name  string                `yaml:"name"`
	Rules []prometheusAlertRule `yaml:"rules"`
}

type prometheusAlertRule struct {
	Alert       string            `yaml:"alert"`
	Expr        string            `yaml:"expr"`
	For         string            `yaml:"for"`
	Labels      map[string]string `yaml:"labels"`
	Annotations map[string]string `yaml:"annotations"`
}

func TestPrometheusScrapeExample(t *testing.T) {
	t.Parallel()

	path := filepath.Join("..", "..", "deploy", "prometheus", "scrape.example.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(strings.ToLower(string(data)), "placeholder") {
		t.Fatalf("%s must clearly mark its placeholder loopback port", path)
	}

	var cfg prometheusScrapeConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(cfg.ScrapeConfigs) == 0 {
		t.Fatalf("%s has no scrape_configs", path)
	}
	for _, job := range cfg.ScrapeConfigs {
		if strings.TrimSpace(job.JobName) == "" {
			t.Fatalf("%s has a scrape job without job_name", path)
		}
		if job.MetricsPath != "/__waf/metrics" {
			t.Fatalf("%s job %q metrics_path = %q, want /__waf/metrics", path, job.JobName, job.MetricsPath)
		}
		scheme := job.Scheme
		if scheme == "" {
			scheme = "http"
		}
		if scheme != "http" && scheme != "https" {
			t.Fatalf("%s job %q scheme = %q, want http or https", path, job.JobName, job.Scheme)
		}
		targetCount := 0
		for _, static := range job.Static {
			for _, target := range static.Targets {
				targetCount++
				host, port, err := net.SplitHostPort(target)
				if err != nil {
					t.Fatalf("%s job %q has invalid target %q: %v", path, job.JobName, target, err)
				}
				if !isLoopbackHost(host) {
					t.Fatalf("%s job %q target %q must be loopback, got host %q", path, job.JobName, target, host)
				}
				portNum, err := strconv.Atoi(port)
				if err != nil || portNum < 1 || portNum > 65535 {
					t.Fatalf("%s job %q target %q has invalid port %q", path, job.JobName, target, port)
				}
			}
		}
		if targetCount == 0 {
			t.Fatalf("%s job %q has no targets", path, job.JobName)
		}
	}
}

func TestPrometheusAlertRules(t *testing.T) {
	t.Parallel()

	documented := readDocumentedMetricLabels(t)
	path := filepath.Join("..", "..", "deploy", "prometheus", "waf-alerts.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var file prometheusAlertFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(file.Groups) == 0 {
		t.Fatalf("%s has no alert groups", path)
	}

	ruleCount := 0
	for _, group := range file.Groups {
		if strings.TrimSpace(group.Name) == "" {
			t.Fatalf("%s has a group without name", path)
		}
		if len(group.Rules) == 0 {
			t.Fatalf("%s group %q has no rules", path, group.Name)
		}
		for _, rule := range group.Rules {
			ruleCount++
			if err := validateAlertRule(rule, documented); err != nil {
				t.Fatalf("%s group %q alert %q: %v", path, group.Name, rule.Alert, err)
			}
		}
	}
	if ruleCount == 0 {
		t.Fatalf("%s has no alert rules", path)
	}
}

func TestPrometheusAlertValidationRejectsForbiddenLabels(t *testing.T) {
	t.Parallel()

	documented := map[string]map[string]struct{}{
		"waf_engine_errors_total": {
			"site": {},
			"kind": {},
		},
	}
	expressions := []string{
		`increase(waf_engine_errors_total{rule_id="rule-1"}[5m]) > 0`,
		`increase(waf_engine_errors_total{path="/login"}[5m]) > 0`,
		`increase(waf_engine_errors_total{query="a=1"}[5m]) > 0`,
		`increase(waf_engine_errors_total{client_ip="203.0.113.1"}[5m]) > 0`,
		`increase(waf_engine_errors_total{request_id="req_1"}[5m]) > 0`,
		`sum by (client_ip) (increase(waf_engine_errors_total[5m])) > 0`,
	}
	for _, expr := range expressions {
		if err := validateAlertExpression(expr, documented); err == nil {
			t.Fatalf("validateAlertExpression accepted forbidden label in %q", expr)
		}
	}
}

func validateAlertRule(rule prometheusAlertRule, documented map[string]map[string]struct{}) error {
	if strings.TrimSpace(rule.Alert) == "" {
		return errors.New("missing alert")
	}
	if strings.TrimSpace(rule.Expr) == "" {
		return errors.New("missing expr")
	}
	if len(rule.Labels) == 0 {
		return errors.New("missing labels")
	}
	if len(rule.Annotations) == 0 {
		return errors.New("missing annotations")
	}
	for _, required := range []string{"severity", "group"} {
		if strings.TrimSpace(rule.Labels[required]) == "" {
			return fmt.Errorf("missing %s label", required)
		}
	}
	for key, value := range rule.Labels {
		if _, forbidden := forbiddenMetricLabels[key]; forbidden {
			return fmt.Errorf("forbidden label %q", key)
		}
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("label %q is empty", key)
		}
	}
	for key, value := range rule.Annotations {
		if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return errors.New("annotation key and value must be non-empty")
		}
	}
	return validateAlertExpression(rule.Expr, documented)
}

func validateAlertExpression(expr string, documented map[string]map[string]struct{}) error {
	metricMatches := metricTokenRE.FindAllStringSubmatch(expr, -1)
	if len(metricMatches) == 0 {
		return fmt.Errorf("expression references no waf_* metric: %q", expr)
	}

	referencedLabels := make(map[string]struct{})
	for _, match := range metricMatches {
		metric := match[1]
		labels, ok := documented[metric]
		if !ok {
			return fmt.Errorf("expression references undocumented metric %q", metric)
		}
		for label := range labels {
			referencedLabels[label] = struct{}{}
		}
	}

	for _, match := range metricSelectorRE.FindAllStringSubmatch(expr, -1) {
		metric, selector := match[1], match[2]
		allowed := documented[metric]
		for _, matcher := range labelMatcherRE.FindAllStringSubmatch(selector, -1) {
			label := matcher[1]
			if _, forbidden := forbiddenMetricLabels[label]; forbidden {
				return fmt.Errorf("expression uses forbidden label %q", label)
			}
			if _, ok := allowed[label]; !ok {
				return fmt.Errorf("expression uses label %q not documented for metric %q", label, metric)
			}
		}
	}

	for _, match := range aggregatorLabelRE.FindAllStringSubmatch(expr, -1) {
		for _, part := range strings.Split(match[1], ",") {
			label := strings.TrimSpace(part)
			if label == "" {
				continue
			}
			if _, forbidden := forbiddenMetricLabels[label]; forbidden {
				return fmt.Errorf("expression aggregates by forbidden label %q", label)
			}
			if _, ok := referencedLabels[label]; !ok {
				return fmt.Errorf("expression aggregates by undocumented label %q", label)
			}
		}
	}
	return nil
}

func readDocumentedMetricLabels(t *testing.T) map[string]map[string]struct{} {
	t.Helper()

	metrics := make(map[string]map[string]struct{}, len(documentedMetricLabels))
	for metric, labels := range documentedMetricLabels {
		set := make(map[string]struct{}, len(labels))
		for _, label := range labels {
			set[label] = struct{}{}
		}
		metrics[metric] = set
	}
	return metrics
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
