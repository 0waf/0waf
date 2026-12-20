// Package blockpage defines the global custom block-page configuration, site
// overrides, validation limits, and deterministic canonical encoding.
package blockpage

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	// SchemaVersion is the only supported global block-page document schema.
	SchemaVersion = 1

	// Site override modes.
	ModeInherit = "inherit"
	ModeCustom  = "custom"

	// Page scenes.
	SceneDefault = "default"
	SceneBan     = "ban"
	SceneCC      = "cc"

	// MaxPageBytes bounds one normalized HTML page.
	MaxPageBytes = 32 << 10
	// MaxDocumentPageBytes bounds all normalized pages in one document.
	MaxDocumentPageBytes = 96 << 10
	// MaxDocumentBytes bounds the canonical JSON document.
	MaxDocumentBytes = 256 << 10
	// MaxRequestBytes bounds raw JSON input, including worst-case \uXXXX
	// escaping of three 32 KiB pages.
	MaxRequestBytes = 640 << 10

	// MaxUniquePageFiles and MaxUniquePageBytes bound the deduplicated page
	// artifacts referenced by one publish plan and loaded by the NGINX module.
	MaxUniquePageFiles = 256
	MaxUniquePageBytes = 8 << 20
)

var scenes = map[string]struct{}{
	SceneDefault: {},
	SceneBan:     {},
	SceneCC:      {},
}

func sortedSceneKeys(pages map[string]Page) []string {
	keys := make([]string, 0, len(pages))
	for key := range pages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func IsScene(value string) bool {
	_, ok := scenes[value]
	return ok
}

// Page is one static HTML response page.
type Page struct {
	HTML string `json:"html"`
}

// Document is the global custom block-page configuration.
type Document struct {
	SchemaVersion int             `json:"schema_version"`
	Enabled       bool            `json:"enabled"`
	Pages         map[string]Page `json:"pages"`
}

// Override is the optional per-site block-page override embedded in a site
// configuration revision.
type Override struct {
	Mode  string          `json:"mode"`
	Pages map[string]Page `json:"pages,omitempty"`
}

// Default returns the initial global configuration: disabled, pre-filled with
// the built-in default, ban, and cc pages so enabling it takes effect without
// editing HTML. No pages are active until the administrator saves it enabled.
func Default() Document {
	return Document{
		SchemaVersion: SchemaVersion,
		Enabled:       false,
		Pages:         DefaultPages(),
	}
}

type documentInput struct {
	SchemaVersion *int            `json:"schema_version"`
	Enabled       *bool           `json:"enabled"`
	Pages         map[string]Page `json:"pages"`
}

// Parse strictly decodes, normalizes, and validates one global document.
func Parse(data []byte) (Document, error) {
	if len(data) == 0 {
		return Document{}, errors.New("block page config must not be empty")
	}
	if len(data) > MaxRequestBytes {
		return Document{}, fmt.Errorf(
			"block page config exceeds %d bytes", MaxRequestBytes,
		)
	}
	if !utf8.Valid(data) {
		return Document{}, errors.New("block page config is not valid UTF-8")
	}
	var input *documentInput
	if err := jsonstrict.DecodeLabeled(data, &input, "block page config"); err != nil {
		return Document{}, err
	}
	if input == nil {
		return Document{}, errors.New("block page config must be a JSON object")
	}
	doc := Document{
		SchemaVersion: SchemaVersion,
		Enabled:       false,
		Pages:         map[string]Page{},
	}
	if input.SchemaVersion != nil {
		doc.SchemaVersion = *input.SchemaVersion
	}
	if input.Enabled != nil {
		doc.Enabled = *input.Enabled
	}
	if input.Pages != nil {
		doc.Pages = input.Pages
	}
	return doc.Normalize()
}

// Normalize applies defaults, validates all constraints, and returns a fresh
// copy with a non-nil pages map.
func (d Document) Normalize() (Document, error) {
	doc := d
	if doc.SchemaVersion == 0 {
		doc.SchemaVersion = SchemaVersion
	}
	if doc.SchemaVersion != SchemaVersion {
		return Document{}, fmt.Errorf(
			"schema_version must be %d, got %d",
			SchemaVersion,
			doc.SchemaVersion,
		)
	}
	pages, err := normalizePages(doc.Pages)
	if err != nil {
		return Document{}, err
	}
	doc.Pages = pages
	if doc.Enabled {
		if _, ok := doc.Pages[SceneDefault]; !ok {
			return Document{}, errors.New(
				"enabled block page config requires a non-empty pages.default",
			)
		}
	}
	canonical, err := canonicalJSONNormalized(doc)
	if err != nil {
		return Document{}, err
	}
	if len(canonical) > MaxDocumentBytes {
		return Document{}, fmt.Errorf(
			"canonical block page config size %d exceeds %d bytes",
			len(canonical),
			MaxDocumentBytes,
		)
	}
	return doc, nil
}

// Clone returns a defensive copy of the document.
func (d Document) Clone() Document {
	out := d
	out.Pages = make(map[string]Page, len(d.Pages))
	for key, page := range d.Pages {
		out.Pages[key] = page
	}
	return out
}

func normalizePages(input map[string]Page) (map[string]Page, error) {
	pages := make(map[string]Page, len(input))
	total := 0
	for _, scene := range sortedSceneKeys(input) {
		if !IsScene(scene) {
			return nil, fmt.Errorf("pages.%s is not a supported scene", scene)
		}
		html, err := normalizeHTML(scene, input[scene].HTML)
		if err != nil {
			return nil, err
		}
		total += len(html)
		if total > MaxDocumentPageBytes {
			return nil, fmt.Errorf(
				"block page pages total size %d exceeds %d bytes",
				total,
				MaxDocumentPageBytes,
			)
		}
		pages[scene] = Page{HTML: html}
	}
	return pages, nil
}

func normalizeHTML(scene, value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", fmt.Errorf("pages.%s.html must be valid UTF-8", scene)
	}
	normalized := strings.ReplaceAll(value, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	normalized = strings.TrimSpace(normalized)
	if normalized == "" {
		return "", fmt.Errorf("pages.%s.html must not be empty", scene)
	}
	for index := 0; index < len(normalized); index++ {
		b := normalized[index]
		if b == '\n' || b == '\t' {
			continue
		}
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf(
				"pages.%s.html contains control byte 0x%02x at offset %d",
				scene,
				b,
				index,
			)
		}
	}
	if len(normalized) > MaxPageBytes {
		return "", fmt.Errorf(
			"pages.%s.html size %d exceeds %d bytes",
			scene,
			len(normalized),
			MaxPageBytes,
		)
	}
	return normalized, nil
}

// NormalizeOverride validates and canonicalizes an optional site override.
// An empty mode is treated as inherit; inherit normalizes to nil so canonical
// site configs without block_page stay byte-identical.
func NormalizeOverride(input *Override) (*Override, error) {
	if input == nil {
		return nil, nil
	}
	mode := strings.TrimSpace(input.Mode)
	if mode == "" {
		mode = ModeInherit
	}
	switch mode {
	case ModeInherit:
		if len(input.Pages) != 0 {
			return nil, errors.New("pages must be empty when mode is inherit")
		}
		return nil, nil
	case ModeCustom:
		pages, err := normalizePages(input.Pages)
		if err != nil {
			return nil, err
		}
		if _, ok := pages[SceneDefault]; !ok {
			return nil, errors.New(
				"mode=custom requires a non-empty pages.default",
			)
		}
		return &Override{Mode: ModeCustom, Pages: pages}, nil
	default:
		return nil, fmt.Errorf("mode must be inherit or custom, got %q", input.Mode)
	}
}

// EffectivePages resolves the pages that apply to one site. It returns an
// empty map when neither a custom site override nor an enabled global
// configuration applies. Configured scenes always include default, ban, and
// cc, with ban/cc falling back to the selected default.
func EffectivePages(global Document, override *Override) (map[string]string, error) {
	globalDoc, err := global.Normalize()
	if err != nil {
		return nil, err
	}
	normalizedOverride, err := NormalizeOverride(override)
	if err != nil {
		return nil, err
	}
	source := map[string]Page(nil)
	if normalizedOverride != nil {
		source = normalizedOverride.Pages
	} else if globalDoc.Enabled {
		source = globalDoc.Pages
	}
	if len(source) == 0 {
		return map[string]string{}, nil
	}
	defaultHTML := source[SceneDefault].HTML
	pages := map[string]string{
		SceneDefault: defaultHTML,
		SceneBan:     defaultHTML,
		SceneCC:      defaultHTML,
	}
	if page, ok := source[SceneBan]; ok {
		pages[SceneBan] = page.HTML
	}
	if page, ok := source[SceneCC]; ok {
		pages[SceneCC] = page.HTML
	}
	return pages, nil
}

func canonicalJSONNormalized(doc Document) ([]byte, error) {
	type canonicalDocument struct {
		SchemaVersion int             `json:"schema_version"`
		Enabled       bool            `json:"enabled"`
		Pages         map[string]Page `json:"pages"`
	}
	if doc.Pages == nil {
		doc.Pages = map[string]Page{}
	}
	canonical := canonicalDocument{
		SchemaVersion: doc.SchemaVersion,
		Enabled:       doc.Enabled,
		Pages:         doc.Pages,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(canonical); err != nil {
		return nil, fmt.Errorf("encode canonical block page config: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// CanonicalJSON returns the deterministic encoding used for hashing/storage.
func (d Document) CanonicalJSON() ([]byte, error) {
	normalized, err := d.Normalize()
	if err != nil {
		return nil, err
	}
	return canonicalJSONNormalized(normalized)
}

// SHA256 returns the lowercase hex SHA-256 of CanonicalJSON.
func (d Document) SHA256() (string, error) {
	canonical, err := d.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
