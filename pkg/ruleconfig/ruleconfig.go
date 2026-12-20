// Package ruleconfig defines the global rule protection configuration document:
// default protection policy defaults and the global custom vulnerability rule
// library referenced by site policies.
package ruleconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
	"github.com/0waf/0waf/pkg/policy"
	rules "github.com/0waf/0waf/pkg/rulecatalog"
)

const (
	SchemaVersion      = 1
	MaxDocumentBytes   = 4 << 20
	MaxOverrideEntries = 4096
	MaxOverrideIDBytes = 256
)

type DefaultPolicy = policy.Document

type Document struct {
	SchemaVersion int                `json:"schema_version"`
	DefaultPolicy DefaultPolicy      `json:"default_policy"`
	CustomRules   []rules.CustomRule `json:"custom_rules"`
}

func Default() Document {
	return Document{
		SchemaVersion: SchemaVersion,
		DefaultPolicy: policy.Default(),
		CustomRules:   []rules.CustomRule{},
	}
}

type documentInput struct {
	SchemaVersion *int               `json:"schema_version"`
	DefaultPolicy json.RawMessage    `json:"default_policy"`
	CustomRules   *[]json.RawMessage `json:"custom_rules"`
}

func Parse(data []byte) (Document, error) {
	if len(data) == 0 {
		return Document{}, errors.New("rule protection config must not be empty")
	}
	if len(data) > MaxDocumentBytes {
		return Document{}, fmt.Errorf("rule protection config exceeds %d bytes", MaxDocumentBytes)
	}
	if !utf8.Valid(data) {
		return Document{}, errors.New("rule protection config is not valid UTF-8")
	}
	var input documentInput
	if err := jsonstrict.DecodeLabeled(data, &input, "rule protection config"); err != nil {
		return Document{}, err
	}
	if input.SchemaVersion == nil {
		return Document{}, errors.New("schema_version is required")
	}
	doc := Default()
	doc.SchemaVersion = *input.SchemaVersion
	if len(input.DefaultPolicy) > 0 && !bytes.Equal(bytes.TrimSpace(input.DefaultPolicy), []byte("null")) {
		defaultPolicy, err := ParseDefaultPolicy(input.DefaultPolicy)
		if err != nil {
			return Document{}, fmt.Errorf("default_policy: %w", err)
		}
		doc.DefaultPolicy = defaultPolicy
	}
	if input.CustomRules != nil {
		customRules := make([]rules.CustomRule, 0, len(*input.CustomRules))
		for i, raw := range *input.CustomRules {
			rule, err := rules.ParseCustomRuleJSON(raw)
			if err != nil {
				return Document{}, fmt.Errorf("custom_rules[%d]: %w", i, err)
			}
			customRules = append(customRules, rule)
		}
		doc.CustomRules = customRules
	}
	if doc.SchemaVersion != SchemaVersion {
		return Document{}, fmt.Errorf("schema_version must be %d, got %d", SchemaVersion, doc.SchemaVersion)
	}
	customRules, err := rules.NormalizeCustomRules(doc.CustomRules)
	if err != nil {
		return Document{}, err
	}
	doc.CustomRules = customRules
	return doc, nil
}

func ParseDefaultPolicy(data []byte) (DefaultPolicy, error) {
	return policy.Parse(data)
}

func (d Document) Normalize() (Document, error) {
	if d.SchemaVersion == 0 {
		d.SchemaVersion = SchemaVersion
	}
	if d.SchemaVersion != SchemaVersion {
		return Document{}, fmt.Errorf("schema_version must be %d, got %d", SchemaVersion, d.SchemaVersion)
	}
	defaultPolicy, err := normalizeDefaultPolicy(d.DefaultPolicy)
	if err != nil {
		return Document{}, err
	}
	customRules, err := rules.NormalizeCustomRules(d.CustomRules)
	if err != nil {
		return Document{}, err
	}
	return Document{
		SchemaVersion: d.SchemaVersion,
		DefaultPolicy: defaultPolicy,
		CustomRules:   customRules,
	}, nil
}

func NormalizeDefaultPolicy(defaultPolicy DefaultPolicy) (DefaultPolicy, error) {
	return normalizeDefaultPolicy(defaultPolicy)
}

func normalizeDefaultPolicy(defaultPolicy DefaultPolicy) (DefaultPolicy, error) {
	normalized, err := defaultPolicy.NormalizeAndValidate()
	if err != nil {
		return DefaultPolicy{}, err
	}
	return normalized, nil
}

func (d Document) CanonicalJSON() ([]byte, error) {
	normalized, err := d.Normalize()
	if err != nil {
		return nil, err
	}
	return normalized.CanonicalJSONNormalized()
}

// CanonicalJSONNormalized encodes an already-normalized document.
func (d Document) CanonicalJSONNormalized() ([]byte, error) {
	defaultPolicyJSON, err := d.DefaultPolicy.CanonicalJSONNormalized()
	if err != nil {
		return nil, err
	}
	type canonicalDocument struct {
		SchemaVersion int                `json:"schema_version"`
		DefaultPolicy json.RawMessage    `json:"default_policy"`
		CustomRules   []rules.CustomRule `json:"custom_rules"`
	}
	customRules := d.CustomRules
	if customRules == nil {
		customRules = []rules.CustomRule{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(canonicalDocument{
		SchemaVersion: d.SchemaVersion,
		DefaultPolicy: json.RawMessage(defaultPolicyJSON),
		CustomRules:   customRules,
	}); err != nil {
		return nil, fmt.Errorf("encode rule protection config: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (d Document) SHA256() (string, error) {
	canonical, err := d.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func (d Document) SHA256Normalized() (string, error) {
	canonical, err := d.CanonicalJSONNormalized()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
