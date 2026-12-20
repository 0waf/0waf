// Package pack compiles policy JSON into deterministic Pack v2 bytes.
package pack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
	sitepolicy "github.com/0waf/0waf/pkg/policy"
	vulnrules "github.com/0waf/0waf/pkg/rulecatalog"
	"github.com/0waf/0waf/pkg/ruleconfig"
)

const maxPolicyBytes = 64 << 20

// Policy is the pack compiler input. Each site carries literal rules and a
// Pack v2 site policy document. ProtectionDefaults and CustomRules are
// control-plane inputs injected by the publish pipeline.
type Policy struct {
	Sites              []Site                    `json:"sites"`
	ProtectionDefaults *ruleconfig.DefaultPolicy `json:"-"`
	CustomRules        []vulnrules.CustomRule    `json:"-"`
}

// Site maps a site ID to its enforcement mode and literal rules. Policy is the
// Pack v2 site policy; when absent, the mode/fail_mode/block_level fields are
// mapped onto the documented policy defaults.
type Site struct {
	ID         string               `json:"id"`
	Mode       string               `json:"mode"`
	FailMode   string               `json:"fail_mode"`
	BlockLevel string               `json:"block_level"`
	Rules      []Rule               `json:"rules"`
	Policy     *sitepolicy.Document `json:"policy,omitempty"`
}

// Rule is a literal substring rule and its block response metadata.
type Rule struct {
	RuleID  string `json:"rule_id"`
	Literal string `json:"literal"`
	Status  uint16 `json:"status"`
	Stage   Stage  `json:"stage"`
}

// Stage is the Phase 0 detection stage. JSON accepts either the numeric Pack
// values (6/7) or the documented names (waf_common/waf_vuln).
type Stage uint8

// UnmarshalJSON decodes a numeric or named stage.
func (s *Stage) UnmarshalJSON(data []byte) error {
	var numeric uint8
	if err := json.Unmarshal(data, &numeric); err == nil {
		*s = Stage(numeric)
		return nil
	}

	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return errors.New("stage must be 6, 7, waf_common, or waf_vuln")
	}
	switch name {
	case "waf_common":
		*s = StageWAFCommon
	case "waf_vuln":
		*s = StageWAFVuln
	default:
		return fmt.Errorf("unknown stage %q", name)
	}
	return nil
}

// LoadPolicyFile reads and strictly decodes a policy JSON file.
func LoadPolicyFile(path string) (Policy, error) {
	if path == "" {
		return Policy{}, errors.New("policy path is required")
	}
	f, err := os.Open(path)
	if err != nil {
		return Policy{}, fmt.Errorf("open policy: %w", err)
	}
	defer f.Close()

	policy, err := LoadPolicy(f)
	if err != nil {
		return Policy{}, fmt.Errorf("load policy %s: %w", path, err)
	}
	return policy, nil
}

// LoadPolicy strictly decodes one JSON policy document. Unknown fields,
// trailing JSON, over-size input, and invalid UTF-8 are rejected.
func LoadPolicy(r io.Reader) (Policy, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPolicyBytes+1))
	if err != nil {
		return Policy{}, fmt.Errorf("read policy: %w", err)
	}
	if len(data) > maxPolicyBytes {
		return Policy{}, fmt.Errorf("policy exceeds %d bytes", maxPolicyBytes)
	}
	if !utf8.Valid(data) {
		return Policy{}, errors.New("policy is not valid UTF-8")
	}

	var policy *Policy
	if err := jsonstrict.DecodeLabeled(data, &policy, "policy"); err != nil {
		return Policy{}, err
	}
	if policy == nil {
		return Policy{}, errors.New("policy must be a JSON object")
	}
	return *policy, nil
}
