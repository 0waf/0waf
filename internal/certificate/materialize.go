package certificate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// MaterializeDirMode is the permission mode for materialized directories.
	MaterializeDirMode fs.FileMode = 0o750
	// CertificateFileMode is the permission mode for fullchain.pem.
	CertificateFileMode fs.FileMode = 0o644
	// PrivateKeyFileMode is the permission mode for key.pem.
	PrivateKeyFileMode fs.FileMode = 0o600

	// FullchainFilename is the materialized certificate chain file name.
	FullchainFilename = "fullchain.pem"
	// PrivateKeyFilename is the materialized private key file name.
	PrivateKeyFilename = "key.pem"
)

var (
	// ErrMaterializeConflict reports that a target path already exists with
	// different content or permissions and will not be overwritten.
	ErrMaterializeConflict = errors.New("certificate materialization already exists with different content")
	// ErrUnsafePath reports a path that escapes the materialization root,
	// contains traversal, or crosses a symbolic link.
	ErrUnsafePath = errors.New("unsafe certificate materialization path")
)

// Materialized describes the files written for one certificate.
type Materialized struct {
	Dir               string
	CertificatePath   string
	KeyPath           string
	CertificateSHA256 string
	KeySHA256         string
}

type materializeOps struct {
	link   func(oldname, newname string) error
	rename func(oldname, newname string) error
}

var defaultMaterializeOps = materializeOps{link: os.Link, rename: os.Rename}

// Materialize writes fullchain.pem (0644) and key.pem (0600) under
// <root>/<certID> with 0750 directories. It checks every path component for
// symlinks, creates files exclusively without overwriting, verifies the
// written bytes and modes, and removes partial files on failure. Existing
// identical materialization is accepted; different content is refused.
func Materialize(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
) (Materialized, error) {
	return materialize(root, certID, certificatePEM, privateKeyPEM, defaultMaterializeOps)
}

func materialize(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
	ops materializeOps,
) (Materialized, error) {
	prepared, err := prepareMaterialization(
		root, certID, certificatePEM, privateKeyPEM, ops,
	)
	if err != nil {
		return Materialized{}, err
	}
	result, ops, cleanupParents := prepared.result, prepared.ops, prepared.cleanupParents

	info, err := os.Lstat(result.Dir)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			cleanupParents()
			return Materialized{}, fmt.Errorf(
				"%w: certificate directory %q must not be a symbolic link",
				ErrUnsafePath,
				result.Dir,
			)
		}
		if !info.IsDir() {
			cleanupParents()
			return Materialized{}, fmt.Errorf(
				"%w: certificate directory %q is not a directory",
				ErrUnsafePath,
				result.Dir,
			)
		}
		if err := verifyExistingMaterialization(result, certificatePEM, privateKeyPEM); err != nil {
			cleanupParents()
			return Materialized{}, err
		}
		return result, nil
	case errors.Is(err, fs.ErrNotExist):
		// Created below.
	default:
		cleanupParents()
		return Materialized{}, fmt.Errorf("inspect certificate directory %q: %w", result.Dir, err)
	}

	if err := createMaterializedDir(
		result,
		certificatePEM,
		privateKeyPEM,
		ops,
		cleanupParents,
	); err != nil {
		return Materialized{}, err
	}
	return result, nil
}

func verifyExistingMaterialization(
	result Materialized,
	certificatePEM []byte,
	privateKeyPEM []byte,
) error {
	if err := verifyDirectory(result.Dir, MaterializeDirMode); err != nil {
		return fmt.Errorf("%w: %v", ErrMaterializeConflict, err)
	}
	if err := verifyMaterializedFile(
		result.CertificatePath,
		certificatePEM,
		result.CertificateSHA256,
		CertificateFileMode,
	); err != nil {
		return fmt.Errorf("%w: %v", ErrMaterializeConflict, err)
	}
	if err := verifyMaterializedFile(
		result.KeyPath,
		privateKeyPEM,
		result.KeySHA256,
		PrivateKeyFileMode,
	); err != nil {
		return fmt.Errorf("%w: %v", ErrMaterializeConflict, err)
	}
	return nil
}

// ValidateMaterializedPaths verifies that stored certificate materialization
// paths point exactly at <root>/<certID>/{fullchain.pem,key.pem}. The root
// must be absolute, clean, and non-root.
func ValidateMaterializedPaths(
	root string,
	certID string,
	materializedDir string,
	certificatePath string,
	keyPath string,
) error {
	cleanRoot, err := validateMaterializeRoot(root)
	if err != nil {
		return err
	}
	if err := validateMaterializeCertID(certID); err != nil {
		return err
	}
	expectedDir := filepath.Join(cleanRoot, certID)
	if materializedDir != expectedDir {
		return fmt.Errorf(
			"%w: certificate directory %q does not match configured materialization directory",
			ErrUnsafePath,
			materializedDir,
		)
	}
	if certificatePath != filepath.Join(expectedDir, FullchainFilename) ||
		keyPath != filepath.Join(expectedDir, PrivateKeyFilename) {
		return fmt.Errorf(
			"%w: certificate materialized file paths do not match directory %q",
			ErrUnsafePath,
			expectedDir,
		)
	}
	return nil
}

// EnsureMaterialized ensures that fullchain.pem (0644) and key.pem (0600)
// exist under <root>/<certID> with exactly the provided bytes and required
// modes. Existing identical files are left untouched (no rewrite). Missing
// directories or files are created exclusively and verified. Any existing
// conflicting content, wrong mode, symlink, non-regular file, or unexpected
// directory entry is refused without overwriting anything.
func EnsureMaterialized(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
) (Materialized, error) {
	return ensureMaterialized(root, certID, certificatePEM, privateKeyPEM, defaultMaterializeOps)
}

func ensureMaterialized(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
	ops materializeOps,
) (Materialized, error) {
	prepared, err := prepareMaterialization(
		root, certID, certificatePEM, privateKeyPEM, ops,
	)
	if err != nil {
		return Materialized{}, err
	}
	result, ops, cleanupParents := prepared.result, prepared.ops, prepared.cleanupParents

	info, err := os.Lstat(result.Dir)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			cleanupParents()
			return Materialized{}, materializationUnsafeError(
				"certificate directory %q must be a real directory",
				result.Dir,
			)
		}
		if info.Mode().Perm() != MaterializeDirMode {
			cleanupParents()
			return Materialized{}, fmt.Errorf(
				"%w: directory %q has mode %04o, want %04o",
				ErrMaterializeConflict,
				result.Dir,
				info.Mode().Perm(),
				MaterializeDirMode,
			)
		}
		if err := checkCertDirNoUnexpectedEntries(result.Dir); err != nil {
			cleanupParents()
			return Materialized{}, err
		}
		certExists, err := checkExistingMaterializedFile(
			result.CertificatePath,
			certificatePEM,
			result.CertificateSHA256,
			CertificateFileMode,
		)
		if err != nil {
			cleanupParents()
			return Materialized{}, err
		}
		keyExists, err := checkExistingMaterializedFile(
			result.KeyPath,
			privateKeyPEM,
			result.KeySHA256,
			PrivateKeyFileMode,
		)
		if err != nil {
			cleanupParents()
			return Materialized{}, err
		}
		if certExists && keyExists {
			return result, nil
		}

		cleanupPartial := func() {
			if !certExists {
				_ = os.Remove(result.CertificatePath)
			}
			if !keyExists {
				_ = os.Remove(result.KeyPath)
			}
			cleanupParents()
		}
		if !certExists {
			if err := installMaterializedFile(
				result.Dir,
				result.CertificatePath,
				certificatePEM,
				CertificateFileMode,
				ops,
			); err != nil {
				cleanupPartial()
				return Materialized{}, err
			}
		}
		if !keyExists {
			if err := installMaterializedFile(
				result.Dir,
				result.KeyPath,
				privateKeyPEM,
				PrivateKeyFileMode,
				ops,
			); err != nil {
				cleanupPartial()
				return Materialized{}, err
			}
		}
		if err := verifyMaterializedFile(
			result.CertificatePath,
			certificatePEM,
			result.CertificateSHA256,
			CertificateFileMode,
		); err != nil {
			cleanupPartial()
			return Materialized{}, err
		}
		if err := verifyMaterializedFile(
			result.KeyPath,
			privateKeyPEM,
			result.KeySHA256,
			PrivateKeyFileMode,
		); err != nil {
			cleanupPartial()
			return Materialized{}, err
		}
		return result, nil
	case errors.Is(err, fs.ErrNotExist):
		// Created below.
	default:
		cleanupParents()
		return Materialized{}, fmt.Errorf("inspect certificate directory %q: %w", result.Dir, err)
	}

	if err := createMaterializedDir(
		result,
		certificatePEM,
		privateKeyPEM,
		ops,
		cleanupParents,
	); err != nil {
		return Materialized{}, err
	}
	return result, nil
}

type preparedMaterialization struct {
	cleanRoot      string
	result         Materialized
	ops            materializeOps
	createdParents []string
	cleanupParents func()
}

func prepareMaterialization(
	root string,
	certID string,
	certificatePEM []byte,
	privateKeyPEM []byte,
	ops materializeOps,
) (preparedMaterialization, error) {
	cleanRoot, err := validateMaterializeRoot(root)
	if err != nil {
		return preparedMaterialization{ops: ops}, err
	}
	if err := validateMaterializeCertID(certID); err != nil {
		return preparedMaterialization{ops: ops}, err
	}
	if len(certificatePEM) == 0 || len(privateKeyPEM) == 0 {
		return preparedMaterialization{ops: ops},
			errors.New("certificate and private key PEM are required")
	}
	if ops.link == nil {
		ops.link = os.Link
	}
	if ops.rename == nil {
		ops.rename = os.Rename
	}
	result := Materialized{
		Dir:               filepath.Join(cleanRoot, certID),
		CertificatePath:   filepath.Join(cleanRoot, certID, FullchainFilename),
		KeyPath:           filepath.Join(cleanRoot, certID, PrivateKeyFilename),
		CertificateSHA256: sha256Hex(certificatePEM),
		KeySHA256:         sha256Hex(privateKeyPEM),
	}
	createdParents, err := ensureDirChainNoSymlink(cleanRoot)
	cleanupParents := func() {
		removeEmptyDirs(createdParents)
	}
	if err != nil {
		cleanupParents()
		return preparedMaterialization{ops: ops}, err
	}
	return preparedMaterialization{
		cleanRoot:      cleanRoot,
		result:         result,
		ops:            ops,
		createdParents: createdParents,
		cleanupParents: cleanupParents,
	}, nil
}

func createMaterializedDir(
	result Materialized,
	certificatePEM []byte,
	privateKeyPEM []byte,
	ops materializeOps,
	cleanupParents func(),
) error {
	if err := os.Mkdir(result.Dir, MaterializeDirMode); err != nil {
		cleanupParents()
		return fmt.Errorf("create certificate directory %q: %w", result.Dir, err)
	}
	cleanupPartial := func() {
		_ = os.Remove(result.CertificatePath)
		_ = os.Remove(result.KeyPath)
		_ = os.Remove(result.Dir)
		cleanupParents()
	}
	if err := os.Chmod(result.Dir, MaterializeDirMode); err != nil {
		cleanupPartial()
		return fmt.Errorf("set certificate directory mode %q: %w", result.Dir, err)
	}
	if err := verifyDirectory(result.Dir, MaterializeDirMode); err != nil {
		cleanupPartial()
		return err
	}
	if err := installMaterializedFile(
		result.Dir,
		result.CertificatePath,
		certificatePEM,
		CertificateFileMode,
		ops,
	); err != nil {
		cleanupPartial()
		return err
	}
	if err := installMaterializedFile(
		result.Dir,
		result.KeyPath,
		privateKeyPEM,
		PrivateKeyFileMode,
		ops,
	); err != nil {
		cleanupPartial()
		return err
	}
	if err := verifyMaterializedFile(
		result.CertificatePath,
		certificatePEM,
		result.CertificateSHA256,
		CertificateFileMode,
	); err != nil {
		cleanupPartial()
		return err
	}
	if err := verifyMaterializedFile(
		result.KeyPath,
		privateKeyPEM,
		result.KeySHA256,
		PrivateKeyFileMode,
	); err != nil {
		cleanupPartial()
		return err
	}
	return nil
}

func materializationUnsafeError(format string, args ...any) error {
	wrapped := make([]any, 0, len(args)+2)
	wrapped = append(wrapped, ErrMaterializeConflict, ErrUnsafePath)
	wrapped = append(wrapped, args...)
	return fmt.Errorf("%w: %w: "+format, wrapped...)
}
