package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/0waf/0waf/pkg/pack"
	ruledata "github.com/0waf/0waf/pkg/rulecatalog"
)

func runPack(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "", "path to the policy JSON input")
	outPath := fs.String("out", "", "path to write the pack")
	rulesPath := fs.String("rules", "", "optional vulnerability rule catalog JSON input")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("pack: unexpected arguments: %v", fs.Args())
	}
	if *policyPath == "" {
		return errors.New("pack: --policy is required")
	}
	if *outPath == "" {
		return errors.New("pack: --out is required")
	}

	var catalog *ruledata.Catalog
	if *rulesPath != "" {
		loaded, err := ruledata.LoadCatalogFile(*rulesPath)
		if err != nil {
			return fmt.Errorf("pack: %w", err)
		}
		catalog = &loaded
	}

	policy, err := pack.LoadPolicyFile(*policyPath)
	if err != nil {
		return fmt.Errorf("pack: %w", err)
	}

	var artifact pack.Artifact
	var vulnStats pack.VulnStats
	if catalog != nil {
		artifact, vulnStats, err = pack.CompileV2Vuln(policy, *catalog)
		if err != nil {
			return fmt.Errorf("pack: %w", err)
		}
	} else {
		artifact, err = pack.CompileV2(policy)
		if err != nil {
			return fmt.Errorf("pack: %w", err)
		}
	}
	if err := pack.WriteFile(*outPath, artifact); err != nil {
		return fmt.Errorf("pack: %w", err)
	}

	var vulnRules, vulnSites, vulnOverrides *int
	if catalog != nil {
		vulnRules = &vulnStats.Rules
		vulnSites = &vulnStats.Sites
		vulnOverrides = &vulnStats.Overrides
	}
	result := struct {
		FormatVersion uint16 `json:"format_version"`
		PackPath      string `json:"pack_path"`
		SizeBytes     int    `json:"size_bytes"`
		PackSHA256    string `json:"pack_sha256"`
		PayloadSHA256 string `json:"payload_sha256"`
		BuildID       string `json:"build_id"`
		VulnRules     *int   `json:"vuln_rules,omitempty"`
		VulnSites     *int   `json:"vuln_sites,omitempty"`
		VulnOverrides *int   `json:"vuln_overrides,omitempty"`
	}{
		FormatVersion: artifact.FormatVersion,
		PackPath:      *outPath,
		SizeBytes:     len(artifact.Bytes),
		PackSHA256:    artifact.PackID(),
		PayloadSHA256: artifact.PayloadID(),
		BuildID:       artifact.BuildIDHex(),
		VulnRules:     vulnRules,
		VulnSites:     vulnSites,
		VulnOverrides: vulnOverrides,
	}
	if _, err := writeJSONSummary(stdout, result); err != nil {
		return fmt.Errorf("pack: write result: %w", err)
	}
	return nil
}
