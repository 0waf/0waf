package publish

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"unicode/utf8"

	"github.com/0waf/0waf/internal/certificate"
	"github.com/0waf/0waf/internal/domain"
	"github.com/0waf/0waf/internal/safepath"
)

const (
	// MaxCertificateSizeBytes bounds each materialized certificate source file
	// accepted by publish and the deployer.
	MaxCertificateSizeBytes int64 = 1 << 20

	certificateDirName = "certs"
)

var (
	sha256DigestPattern  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	certificateIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
)

// CertificateSource describes one control-plane materialized certificate that
// a site binds by certificate_id when it selects an HTTPS listener. Preview
// derives its deployer install target paths deterministically as
// <CertificateInstallRoot>/certs/<CertificateID>/.
type CertificateSource struct {
	CertificateID  string
	SourceCertPath string
	SourceKeyPath  string
	CertSHA256     string
	CertSizeBytes  int64
	KeySHA256      string
	KeySizeBytes   int64
}

// CertificateInstall is the deterministic install mapping recorded in the
// publish manifest and carried through the control-plane apply request to the
// local deployer.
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

// ReadCertificateSource validates one certificate's materialized paths and
// reads both source files without following symlinks. It returns bounded
// SHA-256/size metadata suitable for a deterministic publish manifest. The
// materialized directory and both files must be exactly
// <materializeRoot>/<certID>/{fullchain.pem,key.pem}.
func ReadCertificateSource(
	materializeRoot string,
	certID string,
	materializedDir string,
	certPath string,
	keyPath string,
) (CertificateSource, error) {
	if err := certificate.ValidateMaterializedPaths(
		materializeRoot,
		certID,
		materializedDir,
		certPath,
		keyPath,
	); err != nil {
		return CertificateSource{}, err
	}
	certSize, certHash, err := inspectCertificateSourceFile(
		"certificate source",
		certPath,
	)
	if err != nil {
		return CertificateSource{}, err
	}
	keySize, keyHash, err := inspectCertificateSourceFile(
		"certificate key source",
		keyPath,
	)
	if err != nil {
		return CertificateSource{}, err
	}
	return CertificateSource{
		CertificateID:  certID,
		SourceCertPath: certPath,
		SourceKeyPath:  keyPath,
		CertSHA256:     certHash,
		CertSizeBytes:  certSize,
		KeySHA256:      keyHash,
		KeySizeBytes:   keySize,
	}, nil
}

func inspectCertificateSourceFile(
	field string,
	path string,
) (int64, string, error) {
	if err := validateCertificateSourcePath(field, path); err != nil {
		return 0, "", err
	}
	cleanPath := filepath.Clean(path)
	var info os.FileInfo
	err := safepath.Walk(path, func(current string, fi os.FileInfo, err error) (bool, error) {
		if err != nil {
			return false, fmt.Errorf("%s: %w", field, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%s must not contain symbolic links: %s", field, current)
		}
		if current == cleanPath {
			if !fi.Mode().IsRegular() {
				return false, fmt.Errorf("%s must be a regular file: %s", field, current)
			}
		} else if !fi.IsDir() {
			return false, fmt.Errorf("%s path component is not a directory: %s", field, current)
		}
		if current == cleanPath {
			info = fi
		}
		return true, nil
	})
	if err != nil {
		return 0, "", err
	}
	if info == nil {
		return 0, "", fmt.Errorf("%s: missing path components", field)
	}
	if info.Size() <= 0 || info.Size() > MaxCertificateSizeBytes {
		return 0, "", fmt.Errorf(
			"%s size %d must be between 1 and %d bytes",
			field,
			info.Size(),
			MaxCertificateSizeBytes,
		)
	}
	size := info.Size()

	file, err := os.Open(path)
	if err != nil {
		return 0, "", fmt.Errorf("open %s: %w", field, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("stat %s: %w", field, err)
	}
	if !opened.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%s must be a regular file: %s", field, path)
	}
	if opened.Size() != size {
		return 0, "", errors.New(field + " changed while being inspected")
	}

	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(file, MaxCertificateSizeBytes+1))
	if err != nil {
		return 0, "", fmt.Errorf("read %s: %w", field, err)
	}
	if written > MaxCertificateSizeBytes {
		return 0, "", fmt.Errorf(
			"%s size exceeds %d bytes",
			field,
			MaxCertificateSizeBytes,
		)
	}
	if written != size {
		return 0, "", errors.New(field + " changed while being read")
	}
	return size, "sha256:" + hex.EncodeToString(hasher.Sum(nil)), nil
}

// ValidateCertificateInstall checks the bounded structural contract of one
// manifest/deployer certificate install entry without touching the filesystem.
func ValidateCertificateInstall(entry CertificateInstall) error {
	if err := validateCertificateSourcePaths(
		entry.CertificateID,
		entry.SourceCertificatePath,
		entry.SourceKeyPath,
		"source_certificate_path",
		"source_key_path",
	); err != nil {
		return err
	}
	for _, candidate := range []struct {
		field string
		value string
	}{
		{field: "target_certificate_path", value: entry.TargetCertificatePath},
		{field: "target_key_path", value: entry.TargetKeyPath},
	} {
		if _, err := validateArtifactPath(candidate.field, candidate.value); err != nil {
			return err
		}
	}
	if filepath.Base(entry.TargetCertificatePath) != certificate.FullchainFilename ||
		filepath.Base(entry.TargetKeyPath) != certificate.PrivateKeyFilename {
		return invalidf(
			"certificate %q target paths must end in %s and %s",
			entry.CertificateID,
			certificate.FullchainFilename,
			certificate.PrivateKeyFilename,
		)
	}
	targetCertDir := filepath.Dir(entry.TargetCertificatePath)
	targetKeyDir := filepath.Dir(entry.TargetKeyPath)
	if targetCertDir != targetKeyDir ||
		filepath.Base(targetCertDir) != entry.CertificateID ||
		filepath.Base(filepath.Dir(targetCertDir)) != certificateDirName {
		return invalidf(
			"certificate %q target paths must be <install_root>/%s/%s/{fullchain.pem,key.pem}",
			entry.CertificateID,
			certificateDirName,
			entry.CertificateID,
		)
	}
	if entry.SourceCertificatePath == entry.SourceKeyPath ||
		entry.TargetCertificatePath == entry.TargetKeyPath {
		return invalidf("certificate %q source and target files must be distinct", entry.CertificateID)
	}
	if err := validateCertificateDigestAndSize(
		"certificate_sha256",
		entry.CertificateSHA256,
		entry.CertificateSizeBytes,
	); err != nil {
		return err
	}
	return validateCertificateDigestAndSize(
		"key_sha256",
		entry.KeySHA256,
		entry.KeySizeBytes,
	)
}

func validateCertificateSource(src CertificateSource) error {
	if err := validateCertificateSourcePaths(
		src.CertificateID,
		src.SourceCertPath,
		src.SourceKeyPath,
		"source_certificate_path",
		"source_key_path",
	); err != nil {
		return err
	}
	if err := validateCertificateDigestAndSize(
		"certificate_sha256",
		src.CertSHA256,
		src.CertSizeBytes,
	); err != nil {
		return err
	}
	return validateCertificateDigestAndSize(
		"key_sha256",
		src.KeySHA256,
		src.KeySizeBytes,
	)
}

func validateCertificateSourcePaths(
	certID string,
	certPath string,
	keyPath string,
	certField string,
	keyField string,
) error {
	if err := validateCertificateID(certID); err != nil {
		return err
	}
	if err := validateCertificateSourcePath(certField, certPath); err != nil {
		return err
	}
	if err := validateCertificateSourcePath(keyField, keyPath); err != nil {
		return err
	}
	if filepath.Base(certPath) != certificate.FullchainFilename ||
		filepath.Base(keyPath) != certificate.PrivateKeyFilename {
		return invalidf(
			"certificate %q source paths must end in %s and %s",
			certID,
			certificate.FullchainFilename,
			certificate.PrivateKeyFilename,
		)
	}
	certDir := filepath.Dir(certPath)
	if certDir != filepath.Dir(keyPath) || filepath.Base(certDir) != certID {
		return invalidf(
			"certificate %q source paths must be <materialize_root>/%s/{fullchain.pem,key.pem}",
			certID,
			certID,
		)
	}
	return nil
}

func validateCertificateID(certID string) error {
	if certID == "" ||
		len(certID) > domain.MaxIDBytes ||
		!certificateIDPattern.MatchString(certID) {
		return invalidf("certificate_id %q is invalid", certID)
	}
	return nil
}

func validateCertificateSourcePath(field, value string) error {
	if value == "" {
		return invalidf("%s must not be empty", field)
	}
	if !utf8.ValidString(value) {
		return invalidf("%s must be valid UTF-8", field)
	}
	if len(value) > maxArtifactPathBytes {
		return invalidf(
			"%s length %d exceeds %d bytes",
			field,
			len(value),
			maxArtifactPathBytes,
		)
	}
	if !filepath.IsAbs(value) {
		return invalidf("%s must be an absolute path", field)
	}
	clean := filepath.Clean(value)
	if clean != value {
		return invalidf(
			"%s must be a clean path without . or .. components or a trailing separator",
			field,
		)
	}
	if clean == string(os.PathSeparator) {
		return invalidf("%s must not be the filesystem root", field)
	}
	return nil
}

func validateCertificateDigestAndSize(
	field string,
	digest string,
	size int64,
) error {
	if !sha256DigestPattern.MatchString(digest) {
		return invalidf(
			"%s must be sha256 followed by 64 lowercase hex characters",
			field,
		)
	}
	if size <= 0 || size > MaxCertificateSizeBytes {
		return invalidf(
			"%s must be between 1 and %d bytes",
			field,
			MaxCertificateSizeBytes,
		)
	}
	return nil
}

func certificateTargetPaths(
	installRoot string,
	certID string,
) (string, string, error) {
	cleanRoot, err := validateArtifactPath("certificate_install_root", installRoot)
	if err != nil {
		return "", "", err
	}
	if err := validateCertificateID(certID); err != nil {
		return "", "", err
	}
	targetDir := filepath.Join(cleanRoot, certificateDirName, certID)
	return filepath.Join(targetDir, certificate.FullchainFilename),
		filepath.Join(targetDir, certificate.PrivateKeyFilename),
		nil
}
