// Package policy defines the strict site policy document, its validation
// rules, and its canonical JSON representation and hash.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	// SchemaVersion is the only supported policy document schema.
	SchemaVersion = 1

	// MaxDocumentBytes bounds a policy document accepted over the API.
	MaxDocumentBytes = 1 << 20

	ModeObserve = "observe"
	ModeEnforce = "enforce"

	FailModeOpen   = "open"
	FailModeClosed = "closed"

	BlockLevelHigh   = "high"
	BlockLevelMedium = "medium"
	BlockLevelLow    = "low"

	BodyModeHeaderOnly = "header_only"
	BodyModeStream     = "stream"
	BodyModeBuffer     = "buffer"

	OverflowBlock   = "block"
	OverflowObserve = "observe"
	OverflowAllow   = "allow"

	// DefaultWindowBytes, DefaultOverlapBytes and DefaultStreamLimitBytes are
	// the documented Body inspection defaults shared with the renderer.
	DefaultWindowBytes      = 64 << 10
	DefaultOverlapBytes     = 4 << 10
	DefaultStreamLimitBytes = 16 << 20

	// MinWindowBytes and MaxWindowBytes follow the documented 8 KiB..1 MiB
	// recommended window range.
	MinWindowBytes = 8 << 10
	MaxWindowBytes = 1 << 20

	// MinOverlapBytes follows the documented recommended overlap floor.
	MinOverlapBytes = 1 << 10

	// MaxStreamLimitBytes bounds the maximum Body bytes considered by the
	// streaming inspector.
	MaxStreamLimitBytes = 1 << 30

	// MaxRuleOverrides bounds one family or rule override map.
	MaxRuleOverrides = 4096

	// MaxRuleIDBytes bounds one family or rule identifier.
	MaxRuleIDBytes = 256
)

// Document is the canonical site policy document.
type Document struct {
	SchemaVersion int        `json:"schema_version"`
	Mode          string     `json:"mode"`
	FailMode      string     `json:"fail_mode"`
	Allowlist     Allowlist  `json:"allowlist"`
	HTTP          HTTP       `json:"http"`
	Exceptions    Exceptions `json:"exceptions"`
	Geo           Geo        `json:"geo"`
	CC            CC         `json:"cc"`
	WAF           WAF        `json:"waf"`
}

// WAF groups the common, vulnerability-rule, and Body policy sections.
type WAF struct {
	Common Common `json:"common"`
	Vuln   Vuln   `json:"vuln"`
	Body   Body   `json:"body"`
}

// Common configures the common vulnerability detection stage.
// FamilyOverrides maps a detector family to whether it is enabled; omitted
// families default to enabled.
type Common struct {
	Enabled         bool            `json:"enabled"`
	BlockLevel      string          `json:"block_level"`
	FamilyOverrides map[string]bool `json:"family_overrides"`
}

// Vuln configures the vulnerability-rule stage. FamilyOverrides maps a
// vulnerability family to whether the whole subcategory is enabled (omitted
// families default to enabled). RuleOverrides maps a vulnerability rule ID to
// whether that rule is enabled when its family is enabled. CustomRules
// references global custom vulnerability rules.
type Vuln struct {
	Enabled         bool            `json:"enabled"`
	FamilyOverrides map[string]bool `json:"family_overrides"`
	RuleOverrides   map[string]bool `json:"rule_overrides"`
	CustomRules     []CustomRuleRef `json:"custom_rules,omitempty"`
}

// Body configures Body inspection mode, windowing, and overflow handling.
type Body struct {
	Mode          string `json:"mode"`
	WindowBytes   int    `json:"window_bytes"`
	OverlapBytes  int    `json:"overlap_bytes"`
	StreamLimit   int    `json:"stream_limit"`
	StreamForward bool   `json:"stream_forward"`
	Overflow      string `json:"overflow"`
}

// Default returns the contract defaults.
func Default() Document {
	return Document{
		SchemaVersion: SchemaVersion,
		Mode:          ModeObserve,
		FailMode:      FailModeOpen,
		Allowlist:     DefaultAllowlist(),
		HTTP:          DefaultHTTP(),
		Exceptions:    DefaultExceptions(),
		Geo:           DefaultGeo(),
		CC:            DefaultCC(),
		WAF: WAF{
			Common: Common{
				Enabled:         true,
				BlockLevel:      BlockLevelMedium,
				FamilyOverrides: map[string]bool{},
			},
			Vuln: Vuln{
				Enabled:         true,
				FamilyOverrides: map[string]bool{},
				RuleOverrides:   map[string]bool{},
				CustomRules:     []CustomRuleRef{},
			},
			Body: Body{
				Mode:          BodyModeStream,
				WindowBytes:   DefaultWindowBytes,
				OverlapBytes:  DefaultOverlapBytes,
				StreamLimit:   DefaultStreamLimitBytes,
				StreamForward: false,
				Overflow:      OverflowBlock,
			},
		},
	}
}

type documentInput struct {
	SchemaVersion *int             `json:"schema_version"`
	Mode          *string          `json:"mode"`
	FailMode      *string          `json:"fail_mode"`
	Allowlist     *allowlistInput  `json:"allowlist"`
	HTTP          *httpInput       `json:"http"`
	Exceptions    *exceptionsInput `json:"exceptions"`
	Geo           *geoInput        `json:"geo"`
	CC            *ccInput         `json:"cc"`
	WAF           *wafInput        `json:"waf"`
}

type wafInput struct {
	Common *commonInput `json:"common"`
	Vuln   *vulnInput   `json:"vuln"`
	Body   *bodyInput   `json:"body"`
}

type commonInput struct {
	Enabled         *bool           `json:"enabled"`
	BlockLevel      *string         `json:"block_level"`
	FamilyOverrides map[string]bool `json:"family_overrides"`
}

type vulnInput struct {
	Enabled         *bool                `json:"enabled"`
	FamilyOverrides map[string]bool      `json:"family_overrides"`
	RuleOverrides   map[string]bool      `json:"rule_overrides"`
	CustomRules     []customRuleRefInput `json:"custom_rules"`
}

type bodyInput struct {
	Mode          *string `json:"mode"`
	WindowBytes   *int    `json:"window_bytes"`
	OverlapBytes  *int    `json:"overlap_bytes"`
	StreamLimit   *int    `json:"stream_limit"`
	StreamForward *bool   `json:"stream_forward"`
	Overflow      *string `json:"overflow"`
}

// Parse strictly decodes and validates one policy document. Unknown fields,
// trailing JSON values, invalid UTF-8, and over-size input are rejected.
func Parse(data []byte) (Document, error) {
	if len(data) == 0 {
		return Document{}, errors.New("policy must not be empty")
	}
	if len(data) > MaxDocumentBytes {
		return Document{}, fmt.Errorf("policy exceeds %d bytes", MaxDocumentBytes)
	}
	if !utf8.Valid(data) {
		return Document{}, errors.New("policy is not valid UTF-8")
	}

	var input *documentInput
	if err := jsonstrict.DecodeLabeled(data, &input, "policy"); err != nil {
		return Document{}, err
	}
	if input == nil {
		return Document{}, errors.New("policy must be a JSON object")
	}

	doc := applyDefaults(input)
	doc, err := doc.NormalizeAndValidate()
	if err != nil {
		return Document{}, err
	}
	return doc.RefreshExpiry(time.Now()), nil
}

// Decode reads, strictly decodes, and validates one policy document.
func Decode(r io.Reader) (Document, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxDocumentBytes+1))
	if err != nil {
		return Document{}, fmt.Errorf("read policy: %w", err)
	}
	if len(data) > MaxDocumentBytes {
		return Document{}, fmt.Errorf("policy exceeds %d bytes", MaxDocumentBytes)
	}
	return Parse(data)
}

// UnmarshalJSON strictly decodes one policy document, applying defaults and
// validating the result. It lets a Document be embedded in another strict JSON
// input without weakening the policy rules.
func (d *Document) UnmarshalJSON(data []byte) error {
	doc, err := Parse(data)
	if err != nil {
		return err
	}
	*d = doc
	return nil
}

// CanonicalJSON returns the stable canonical encoding of the document. Map
// keys are sorted by encoding/json and HTML escaping is disabled.
func (d Document) CanonicalJSON() ([]byte, error) {
	normalized, err := d.NormalizeAndValidate()
	if err != nil {
		return nil, err
	}
	return normalized.CanonicalJSONNormalized()
}

// CanonicalJSONNormalized encodes a document that has already been normalized
// and validated. It clears response-only expiry markers without re-running the
// normalization and validation passes.
func (d Document) CanonicalJSONNormalized() ([]byte, error) {
	d.clearExpiryMarkers()
	if d.WAF.Common.FamilyOverrides == nil {
		d.WAF.Common.FamilyOverrides = map[string]bool{}
	}
	if d.WAF.Vuln.FamilyOverrides == nil {
		d.WAF.Vuln.FamilyOverrides = map[string]bool{}
	}
	if d.WAF.Vuln.RuleOverrides == nil {
		d.WAF.Vuln.RuleOverrides = map[string]bool{}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, fmt.Errorf("encode canonical policy: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SHA256 returns the lowercase hex SHA-256 of the canonical JSON.
func (d Document) SHA256() (string, error) {
	canonical, err := d.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
