package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const packTestPolicy = `{
  "sites": [
    {
      "id": "bootstrap_site",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "rules": [
        {
          "rule_id": "bootstrap.literal",
          "literal": "bootstrap-marker",
          "status": 403,
          "stage": "waf_common"
        }
      ]
    }
  ]
}`

type packSummary struct {
	FormatVersion uint16 `json:"format_version"`
	VulnRules     *int   `json:"vuln_rules"`
	VulnSites     *int   `json:"vuln_sites"`
	VulnOverrides *int   `json:"vuln_overrides"`
	PackSHA256    string `json:"pack_sha256"`
}

func runPackForTest(t *testing.T, extraArgs ...string) (packSummary, string) {
	t.Helper()
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	outPath := filepath.Join(dir, "pack.pack")
	if err := os.WriteFile(policyPath, []byte(packTestPolicy), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	args := []string{"--policy", policyPath, "--out", outPath}
	args = append(args, extraArgs...)
	var stdout, stderr bytes.Buffer
	if err := runPack(args, &stdout, &stderr); err != nil {
		t.Fatalf("runPack(%v): %v (stderr=%s)", extraArgs, err, stderr.String())
	}

	var summary packSummary
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v (stdout=%s)", err, stdout.String())
	}
	if summary.FormatVersion != 2 {
		t.Fatalf("format_version = %d, want 2", summary.FormatVersion)
	}
	if !strings.HasPrefix(summary.PackSHA256, "sha256:") {
		t.Fatalf("pack_sha256 = %q", summary.PackSHA256)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat pack: %v", err)
	}
	if info.Size() <= 0 {
		t.Fatalf("pack size = %d, want > 0", info.Size())
	}
	return summary, outPath
}

func TestRunPackWithoutRulesEmitsNoVulnSections(t *testing.T) {
	t.Parallel()

	summary, _ := runPackForTest(t)
	if summary.VulnRules != nil || summary.VulnSites != nil || summary.VulnOverrides != nil {
		t.Fatalf("vuln summary without rules = %+v, want omitted", summary)
	}
}

func TestRunPackWithFixtureCatalogEmitsRules(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "rules", "testdata", "catalog.json")
	summary, _ := runPackForTest(t, "--rules", fixture)
	if summary.VulnRules == nil || *summary.VulnRules != 8 {
		t.Fatalf("vuln_rules = %v, want 8", summary.VulnRules)
	}
	if summary.VulnSites == nil || *summary.VulnSites != 0 {
		t.Fatalf("vuln_sites = %v, want 0", summary.VulnSites)
	}
	if summary.VulnOverrides == nil || *summary.VulnOverrides != 0 {
		t.Fatalf("vuln_overrides = %v, want 0", summary.VulnOverrides)
	}
}

func TestRunPackWithEmptyCatalogCompiles(t *testing.T) {
	t.Parallel()

	fixture := filepath.Join("..", "..", "rules", "testdata", "empty-catalog.json")
	summary, _ := runPackForTest(t, "--rules", fixture)
	if summary.VulnRules == nil || *summary.VulnRules != 0 {
		t.Fatalf("vuln_rules = %v, want 0", summary.VulnRules)
	}
	if summary.VulnSites == nil || *summary.VulnSites != 0 {
		t.Fatalf("vuln_sites = %v, want 0", summary.VulnSites)
	}
	if summary.VulnOverrides == nil || *summary.VulnOverrides != 0 {
		t.Fatalf("vuln_overrides = %v, want 0", summary.VulnOverrides)
	}
}

func TestRunPackRejectsPinnedRulesFlag(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(packTestPolicy), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	outPath := filepath.Join(dir, "pack.pack")
	var stdout, stderr bytes.Buffer
	err := runPack([]string{
		"--policy", policyPath,
		"--out", outPath,
		"--pinned-rules",
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "pinned-rules") {
		t.Fatalf("runPack(--pinned-rules) error = %v, want unknown flag", err)
	}
	if _, statErr := os.Stat(outPath); !os.IsNotExist(statErr) {
		t.Fatalf("runPack(--pinned-rules) wrote output: stat err = %v", statErr)
	}
}

func TestRunPackRejectsMutuallyExclusiveFlags(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, []byte(packTestPolicy), 0o600); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	fixture := filepath.Join("..", "..", "rules", "testdata", "catalog.json")
	var stdout, stderr bytes.Buffer
	err := runPack([]string{
		"--policy", policyPath,
		"--out", filepath.Join(dir, "pack.pack"),
		"--rules", fixture,
		"--pinned-rules",
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "pinned-rules") {
		t.Fatalf("runPack error = %v, want unknown pinned-rules flag", err)
	}
}
