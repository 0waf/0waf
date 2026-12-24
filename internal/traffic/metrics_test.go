package traffic

import (
	"strings"
	"testing"
)

func TestParseRequestMetrics(t *testing.T) {
	t.Parallel()

	body := strings.Join([]string{
		"# HELP waf_requests_total Total WAF final request decisions.",
		"# TYPE waf_requests_total counter",
		`waf_requests_total{site="site_shop",action="allow",stage="none"} 100`,
		`waf_requests_total{action="block",stage="waf_common",site="site_shop"} 12`,
		`waf_requests_total{site="site_api",action="observe",stage="waf_vuln"} 3`,
		`waf_requests_total{site="site_quote\"x",action="allow",stage="none"} 4`,
		`waf_hits_total{site="site_shop",family="sqli",confidence="high"} 25`,
		`waf_requests_total{site="site_other",action="allow",stage="none"} 7 1700000000000`,
		"",
	}, "\n")
	series, err := ParseRequestMetrics([]byte(body))
	if err != nil {
		t.Fatalf("ParseRequestMetrics: %v", err)
	}
	if len(series) != 5 {
		t.Fatalf("series = %d, want 5: %+v", len(series), series)
	}
	byAction := map[string][]int64{}
	for _, entry := range series {
		byAction[entry.Action] = append(byAction[entry.Action], entry.Value)
	}
	if len(byAction["allow"]) != 3 || len(byAction["block"]) != 1 ||
		len(byAction["observe"]) != 1 {
		t.Fatalf("actions = %+v", byAction)
	}
	foundEscaped := false
	for _, entry := range series {
		if strings.Contains(entry.Key, `site_quote"x`) {
			foundEscaped = true
		}
	}
	if !foundEscaped {
		t.Fatalf("escaped label value missing from canonical keys: %+v", series)
	}

	same, err := ParseRequestMetrics([]byte(
		"waf_requests_total{site=\"site_shop\",action=\"allow\",stage=\"none\"} 100\n",
	))
	if err != nil {
		t.Fatalf("ParseRequestMetrics single: %v", err)
	}
	var keyA, keyB string
	for key, entry := range series {
		if entry.Action == "allow" && entry.Value == 100 {
			keyA = key
		}
	}
	for key := range same {
		keyB = key
	}
	if keyA != keyB || keyB == "" {
		t.Fatalf("canonical keys differ: %q vs %q", keyA, keyB)
	}
}

func TestParseRequestMetricsErrors(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"missing value":       `waf_requests_total{action="allow"} `,
		"negative value":      `waf_requests_total{action="allow"} -1`,
		"non-integer value":   `waf_requests_total{action="allow"} 1.5`,
		"unterminated labels": `waf_requests_total{action="allow" 1`,
		"missing equals":      `waf_requests_total{action "allow"} 1`,
		"duplicate series": "waf_requests_total{action=\"allow\"} 1\n" +
			"waf_requests_total{action=\"allow\"} 2",
		"nul byte": "waf_requests_total{action=\"allow\"} 1\x00",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRequestMetrics([]byte(body)); err == nil {
				t.Fatalf("ParseRequestMetrics accepted %s", name)
			}
		})
	}
}
