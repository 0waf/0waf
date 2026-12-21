package deployer

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/0waf/0waf/internal/certificate"
)

const (
	certificateDirName            = "certs"
	maxCertificateInstalls        = 64
	maxCertificatePathBytes       = 4096
	maxCertificateBytes     int64 = 1 << 20
	maxConfigFileInstalls         = 4096
)

var (
	sha256Pattern         = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	certificateIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	configFileNamePattern = regexp.MustCompile(
		`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.conf$`,
	)
)

// ConfigFileInstall describes one per-site NGINX configuration artifact.
// Name is the basename installed under <install_root>/nginx/sites/; Path must
// be a regular artifact under ArtifactsRoot whose bytes hash to SHA256.
type ConfigFileInstall struct {
	Name      string `json:"name"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// CertificateInstall describes one certificate materialized by the control
// plane that the deployer must stage, verify, and install under
// <install_root>/certs/<certificate_id>/. Source and target paths are exact
// and bounded by the configured materialize and install roots.
type CertificateInstall struct {
	CertificateID         string `json:"certificate_id"`
	SourceCertificatePath string `json:"source_certificate_path"`
	SourceKeyPath         string `json:"source_key_path"`
	TargetCertificatePath string `json:"target_certificate_path"`
	TargetKeyPath         string `json:"target_key_path"`
	CertificateSHA256     string `json:"certificate_sha256"`
	CertificateSizeBytes  int64  `json:"certificate_size_bytes"`
	KeySHA256             string `json:"key_sha256"`
	KeySizeBytes          int64  `json:"key_size_bytes"`
}

// RequestRoots bounds every filesystem path carried by an apply request.
type RequestRoots struct {
	ArtifactsRoot              string
	InstallRoot                string
	CertificateMaterializeRoot string
}

// Request mirrors the local deployer protocol from the design document.
type Request struct {
	Generation   uint64               `json:"generation"`
	ConfigPath   string               `json:"config_path"`
	ConfigSHA256 string               `json:"config_sha256"`
	ConfigFiles  []ConfigFileInstall  `json:"config_files,omitempty"`
	PackPath     string               `json:"pack_path"`
	PackID       string               `json:"pack_id"`
	ApplyID      string               `json:"apply_id"`
	Certificates []CertificateInstall `json:"certificates,omitempty"`
}

// Response is the line-delimited JSON response written for one request.
type Response struct {
	Status               string `json:"status"`
	Applying             bool   `json:"applying"`
	Detail               string `json:"detail,omitempty"`
	ErrorCode            string `json:"error_code,omitempty"`
	Error                string `json:"error,omitempty"`
	ApplyID              string `json:"apply_id,omitempty"`
	Generation           uint64 `json:"generation,omitempty"`
	DesiredConfigSHA256  string `json:"desired_config_sha256,omitempty"`
	DesiredPackID        string `json:"desired_pack_id,omitempty"`
	ObservedConfigSHA256 string `json:"observed_config_sha256,omitempty"`
	ObservedPackID       string `json:"observed_pack_id,omitempty"`
	RolledBack           bool   `json:"rolled_back,omitempty"`
	// ServerAuth is an HMAC-SHA256 over the response fields using the
	// per-boot deployer secret. It is required when the control plane has an
	// auth secret configured and prevents a forged local socket from
	// fabricating an active apply result.
	ServerAuth string `json:"server_auth,omitempty"`
}

func (r Request) validate(roots RequestRoots) error {
	if r.Generation == 0 {
		return errors.New("generation must be greater than zero")
	}
	if r.ApplyID == "" {
		return errors.New("apply_id is required")
	}
	if err := validateSHA256Field("config_sha256", r.ConfigSHA256); err != nil {
		return err
	}
	if err := validateSHA256Field("pack_id", r.PackID); err != nil {
		return err
	}
	if err := validateArtifactPath("config_path", roots.ArtifactsRoot, r.ConfigPath); err != nil {
		return err
	}
	if err := validateConfigFiles(r.ConfigFiles, roots); err != nil {
		return err
	}
	if err := validateArtifactPath("pack_path", roots.ArtifactsRoot, r.PackPath); err != nil {
		return err
	}
	return validateCertificateInstalls(r.Certificates, roots)
}

func validateConfigFiles(installs []ConfigFileInstall, roots RequestRoots) error {
	if len(installs) > maxConfigFileInstalls {
		return fmt.Errorf(
			"config_files must not exceed %d entries",
			maxConfigFileInstalls,
		)
	}
	totalBytes := int64(0)
	for index, entry := range installs {
		field := fmt.Sprintf("config_files[%d]", index)
		if !configFileNamePattern.MatchString(entry.Name) {
			return fmt.Errorf(
				"%s.name %q must be a site configuration file name ending in .conf",
				field,
				entry.Name,
			)
		}
		if index > 0 && installs[index-1].Name >= entry.Name {
			return fmt.Errorf(
				"%s.name must be sorted and unique",
				field,
			)
		}
		if err := validateArtifactPath(
			field+".path",
			roots.ArtifactsRoot,
			entry.Path,
		); err != nil {
			return err
		}
		if !sha256Pattern.MatchString(entry.SHA256) {
			return fmt.Errorf(
				"%s.sha256 must be sha256 followed by 64 lowercase hex characters",
				field,
			)
		}
		if entry.SizeBytes <= 0 || entry.SizeBytes > defaultMaxConfigBytes {
			return fmt.Errorf(
				"%s.size_bytes must be between 1 and %d",
				field,
				defaultMaxConfigBytes,
			)
		}
		totalBytes += entry.SizeBytes
		if totalBytes > maxConfigBundleBytes {
			return fmt.Errorf(
				"config_files total size exceeds %d bytes",
				maxConfigBundleBytes,
			)
		}
	}
	return nil
}

// ValidateRequestWithRoots checks the request and all certificate source and
// target paths against the configured artifact, materialize, and install
// roots. It never touches the filesystem.
func ValidateRequestWithRoots(req Request, roots RequestRoots) error {
	normalized, err := normalizeRoots(roots)
	if err != nil {
		return err
	}
	return req.validate(normalized)
}

func normalizeRoots(roots RequestRoots) (RequestRoots, error) {
	if roots.ArtifactsRoot == "" {
		return RequestRoots{}, errors.New("artifacts root is required")
	}
	if err := validateRootPath("artifacts_root", roots.ArtifactsRoot); err != nil {
		return RequestRoots{}, err
	}

	if roots.InstallRoot == "" {
		roots.InstallRoot = DefaultInstallRoot
	}
	if err := validateRootPath("install_root", roots.InstallRoot); err != nil {
		return RequestRoots{}, err
	}
	if roots.CertificateMaterializeRoot == "" {
		roots.CertificateMaterializeRoot = filepath.Join(roots.ArtifactsRoot, "certs")
	}
	if err := validateRootPath(
		"certificate_materialize_root",
		roots.CertificateMaterializeRoot,
	); err != nil {
		return RequestRoots{}, err
	}
	return roots, nil
}

func validateRootPath(field, value string) error {
	if !filepath.IsAbs(value) {
		return fmt.Errorf("%s must be absolute", field)
	}
	if filepath.Clean(value) != value {
		return fmt.Errorf("%s must be a clean path", field)
	}
	if value == string(filepath.Separator) {
		return fmt.Errorf("%s must not be the filesystem root", field)
	}
	return nil
}

func validateCertificateInstalls(
	installs []CertificateInstall,
	roots RequestRoots,
) error {
	if len(installs) == 0 {
		return nil
	}
	if len(installs) > maxCertificateInstalls {
		return fmt.Errorf(
			"certificates must not exceed %d entries",
			maxCertificateInstalls,
		)
	}
	seen := make(map[string]struct{}, len(installs))
	for index, entry := range installs {
		field := fmt.Sprintf("certificates[%d]", index)
		if len(entry.CertificateID) == 0 ||
			!certificateIDPattern.MatchString(entry.CertificateID) {
			return fmt.Errorf(
				"%s.certificate_id %q is invalid",
				field,
				entry.CertificateID,
			)
		}
		if _, exists := seen[entry.CertificateID]; exists {
			return fmt.Errorf(
				"%s: duplicate certificate_id %q",
				field,
				entry.CertificateID,
			)
		}
		seen[entry.CertificateID] = struct{}{}

		expectedSourceDir := filepath.Join(
			roots.CertificateMaterializeRoot,
			entry.CertificateID,
		)
		expectedSourceCert := filepath.Join(
			expectedSourceDir,
			certificate.FullchainFilename,
		)
		expectedSourceKey := filepath.Join(
			expectedSourceDir,
			certificate.PrivateKeyFilename,
		)
		if err := validateExactCertificatePath(
			field+".source_certificate_path", roots.CertificateMaterializeRoot, entry.SourceCertificatePath, expectedSourceCert,
		); err != nil {
			return err
		}
		if err := validateExactCertificatePath(
			field+".source_key_path", roots.CertificateMaterializeRoot, entry.SourceKeyPath, expectedSourceKey,
		); err != nil {
			return err
		}

		expectedTargetDir := filepath.Join(
			roots.InstallRoot,
			certificateDirName,
			entry.CertificateID,
		)
		expectedTargetCert := filepath.Join(
			expectedTargetDir,
			certificate.FullchainFilename,
		)
		expectedTargetKey := filepath.Join(
			expectedTargetDir,
			certificate.PrivateKeyFilename,
		)
		if err := validateExactCertificatePath(
			field+".target_certificate_path", roots.InstallRoot, entry.TargetCertificatePath, expectedTargetCert,
		); err != nil {
			return err
		}
		if err := validateExactCertificatePath(
			field+".target_key_path", roots.InstallRoot, entry.TargetKeyPath, expectedTargetKey,
		); err != nil {
			return err
		}

		if err := validateSHA256Field(
			field+".certificate_sha256", entry.CertificateSHA256,
		); err != nil {
			return err
		}
		if err := validateSHA256Field(field+".key_sha256", entry.KeySHA256); err != nil {
			return err
		}
		if entry.CertificateSizeBytes <= 0 ||
			entry.CertificateSizeBytes > maxCertificateBytes {
			return fmt.Errorf(
				"%s.certificate_size_bytes must be between 1 and %d",
				field,
				maxCertificateBytes,
			)
		}
		if entry.KeySizeBytes <= 0 || entry.KeySizeBytes > maxCertificateBytes {
			return fmt.Errorf(
				"%s.key_size_bytes must be between 1 and %d",
				field,
				maxCertificateBytes,
			)
		}
	}
	return nil
}

func validateExactCertificatePath(field, root, got, want string) error {
	if err := validateCertificatePath(field, root, got); err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%s must be %q", field, want)
	}
	return nil
}

func validateSHA256Field(field, value string) error {
	if !sha256Pattern.MatchString(value) {
		return fmt.Errorf(
			"%s must be sha256 followed by 64 lowercase hex characters",
			field,
		)
	}
	return nil
}

func validateCertificatePath(field, root, path string) error {
	if path == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(path) > maxCertificatePathBytes {
		return fmt.Errorf("%s exceeds %d bytes", field, maxCertificatePathBytes)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("%s must not contain NUL bytes", field)
	}
	return validateArtifactPath(field, root, path)
}

func validateArtifactPath(field, root, path string) error {
	if path == "" {
		return fmt.Errorf("%s is required", field)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be absolute", field)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("%s must be a clean path", field)
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return fmt.Errorf("%s: %w", field, errArtifactOutsideRoot)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s: %w", field, errArtifactOutsideRoot)
	}
	return nil
}
