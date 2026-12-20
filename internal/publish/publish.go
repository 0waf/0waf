// Package publish builds deterministic, content-addressed publish plans from
// one validated control-plane snapshot as a global multi-site composition
// (PreviewMultiSite).
//
// The package is deliberately offline: it compiles a Pack v2 artifact and
// renders the inner NGINX http directives in memory. It does not write
// artifacts, install or reload NGINX, run nginx -t, or observe deployment
// state.
package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0waf/0waf/pkg/jsonstrict"
)

const (
	// PlanSchemaVersion is the manifest schema version emitted by this
	// package.
	PlanSchemaVersion = 1

	maxArtifactPathBytes = 4096
)

var (
	// ErrInvalidInput reports an input that violates the publish contract.
	ErrInvalidInput = errors.New("invalid publish input")
	// ErrPathOutsideRoot reports an artifact path outside ArtifactRoot.
	ErrPathOutsideRoot = errors.New("path is outside the artifact root")
	// ErrArtifactExists reports a WritePlan target that already exists.
	ErrArtifactExists = errors.New("artifact already exists")
)

// Site is the control-plane metadata carried with a plan. ID is the only field
// that participates in the rendered configuration and manifest.
type Site struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Manifest is the deterministic artifact index for one plan. It contains no
// timestamps or process-specific values.
type Manifest struct {
	SchemaVersion   int      `json:"schema_version"`
	SiteIDs         []string `json:"site_ids"`
	PackPath        string   `json:"pack_path"`
	PackSHA256      string   `json:"pack_sha256"`
	PackSizeBytes   int      `json:"pack_size_bytes"`
	ConfigSHA256    string   `json:"config_sha256"`
	ConfigSizeBytes int      `json:"config_size_bytes"`
	// ConfigFiles indexes active.conf plus every per-site configuration file
	// under nginx/sites/. Names are active.conf and sites/<site-id>.conf.
	ConfigFiles []ConfigFileManifest `json:"config_files,omitempty"`
	// Certificates is omitted when no site binds an HTTPS listener, so
	// zero-certificate manifests keep deterministic minimal bytes.
	Certificates []CertificateInstall `json:"certificates,omitempty"`
}

// ConfigFileManifest is one configuration artifact in a plan.
type ConfigFileManifest struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// SiteConfig is one rendered per-site NGINX configuration file. ArtifactName
// is the content-addressed name under ArtifactRoot.
type SiteConfig struct {
	Name         string
	SiteID       string
	Bytes        []byte
	SHA256       string
	ArtifactName string
}

// Plan is the deterministic result of Preview. PackBytes and ConfigBytes are
// the exact artifacts; ManifestBytes is the canonical JSON index. WritePlan
// installs PackBytes at PackPath and writes ConfigBytes and ManifestBytes to
// content-addressed names under ArtifactRoot. CreatedAt is metadata outside
// every hashed byte slice.
type Plan struct {
	Site              Site
	ArtifactRoot      string
	PackPath          string
	PackFormatVersion uint16
	PackBytes         []byte
	PackSHA256        string
	// PackName is the content-addressed name of PackBytes. The authoritative
	// installed location is PackPath.
	PackName       string
	ConfigBytes    []byte
	ConfigSHA256   string
	ConfigName     string
	SiteConfigs    []SiteConfig
	Pages          []PageArtifact
	Manifest       Manifest
	ManifestBytes  []byte
	ManifestSHA256 string
	ManifestName   string
	EvaluationTime time.Time
	CreatedAt      time.Time
}

func validateArtifactLocation(root, packPath string) (string, string, error) {
	cleanRoot, err := validateArtifactPath("artifact_root", root)
	if err != nil {
		return "", "", err
	}
	cleanPackPath, err := validateArtifactPath("pack_path", packPath)
	if err != nil {
		return "", "", err
	}

	relative, err := filepath.Rel(cleanRoot, cleanPackPath)
	if err != nil {
		return "", "", fmt.Errorf(
			"%w: pack_path %q: %w",
			ErrInvalidInput,
			cleanPackPath,
			ErrPathOutsideRoot,
		)
	}
	if relative == "." || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf(
			"%w: pack_path %q: %w",
			ErrInvalidInput,
			cleanPackPath,
			ErrPathOutsideRoot,
		)
	}
	return cleanRoot, cleanPackPath, nil
}

func validateArtifactPath(field, value string) (string, error) {
	if value == "" {
		return "", invalidf("%s must not be empty", field)
	}
	if !utf8.ValidString(value) {
		return "", invalidf("%s must be valid UTF-8", field)
	}
	if len(value) > maxArtifactPathBytes {
		return "", invalidf(
			"%s length %d exceeds %d bytes",
			field,
			len(value),
			maxArtifactPathBytes,
		)
	}
	if !filepath.IsAbs(value) {
		return "", invalidf("%s must be an absolute path", field)
	}
	clean := filepath.Clean(value)
	if clean != value {
		return "", invalidf(
			"%s must be a clean path without . or .. components or a trailing separator",
			field,
		)
	}
	if clean == string(os.PathSeparator) {
		return "", invalidf("%s must not be the filesystem root", field)
	}
	if hasUnsafeASCII(clean) {
		return "", invalidf(
			"%s contains whitespace, control, or non-ASCII bytes",
			field,
		)
	}
	if strings.ContainsAny(clean, "\"'\\;{}#$") {
		return "", invalidf("%s contains unsupported characters", field)
	}
	return clean, nil
}

func marshalManifest(manifest Manifest) ([]byte, error) {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode artifact manifest: %w", err)
	}
	return append(data, '\n'), nil
}

// ParseManifest strictly decodes one manifest JSON document and validates its
// schema and certificate install entries without touching the filesystem.
func ParseManifest(data []byte) (Manifest, error) {
	var manifest Manifest
	if err := jsonstrict.Decode(data, &manifest); err != nil {
		if errors.Is(err, jsonstrict.ErrMultipleValues) || jsonstrict.IsTrailing(err) {
			return Manifest{}, errors.New("manifest must contain exactly one JSON object")
		}
		return Manifest{}, fmt.Errorf("decode manifest: %w", err)
	}
	if manifest.SchemaVersion != PlanSchemaVersion {
		return Manifest{}, fmt.Errorf(
			"manifest schema version %d, want %d",
			manifest.SchemaVersion,
			PlanSchemaVersion,
		)
	}
	if err := validateManifestSiteIDs(manifest.SiteIDs); err != nil {
		return Manifest{}, err
	}
	for index, entry := range manifest.ConfigFiles {
		if entry.Name != "active.conf" &&
			(!strings.HasPrefix(entry.Name, "sites/") ||
				!strings.HasSuffix(entry.Name, ".conf")) {
			return Manifest{}, fmt.Errorf(
				"manifest config_files[%d].name %q is invalid",
				index,
				entry.Name,
			)
		}
		if index > 0 && manifest.ConfigFiles[index-1].Name >= entry.Name {
			return Manifest{}, errors.New(
				"manifest config_files must be sorted by unique name",
			)
		}
		if entry.Path == "" || entry.SizeBytes <= 0 ||
			!sha256DigestPattern.MatchString(entry.SHA256) {
			return Manifest{}, fmt.Errorf(
				"manifest config_files[%d] is invalid",
				index,
			)
		}
	}
	if err := validateManifestCertificates(manifest.Certificates); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func contentName(digest, suffix string) string {
	return "sha256-" + strings.TrimPrefix(digest, "sha256:") + suffix
}

func validateManifestSiteIDs(ids []string) error {
	for index, siteID := range ids {
		if siteID == "" {
			return fmt.Errorf("manifest site_ids[%d] must not be empty", index)
		}
		if index > 0 && ids[index-1] >= siteID {
			return errors.New("manifest site_ids must be sorted and unique")
		}
	}
	return nil
}

func validateManifestCertificates(entries []CertificateInstall) error {
	previousID := ""
	for index, entry := range entries {
		if err := ValidateCertificateInstall(entry); err != nil {
			return fmt.Errorf("manifest certificates[%d]: %w", index, err)
		}
		if index > 0 && entry.CertificateID <= previousID {
			return errors.New("manifest certificates must be sorted by unique certificate_id")
		}
		previousID = entry.CertificateID
	}
	return nil
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidInput, fmt.Sprintf(format, args...))
}

func hasUnsafeASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		character := value[i]
		if character < 0x21 || character > 0x7e {
			return true
		}
	}
	return false
}
