package certificate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/0waf/0waf/internal/safepath"
)

func validateMaterializeRoot(root string) (string, error) {
	if root == "" {
		return "", errors.New("certificate materialization directory is required")
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: materialization directory %q must be absolute", ErrUnsafePath, root)
	}
	clean := filepath.Clean(root)
	if clean != root || clean == string(filepath.Separator) {
		return "", fmt.Errorf(
			"%w: materialization directory %q must be a clean non-root path",
			ErrUnsafePath,
			root,
		)
	}
	return clean, nil
}

func validateMaterializeCertID(certID string) error {
	if certID == "" || certID == "." || certID == ".." || len(certID) > 128 {
		return fmt.Errorf("%w: invalid certificate id %q", ErrUnsafePath, certID)
	}
	for index := 0; index < len(certID); index++ {
		character := certID[index]
		valid := character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.'
		if !valid {
			return fmt.Errorf("%w: invalid certificate id %q", ErrUnsafePath, certID)
		}
	}
	return nil
}

func mapMaterializePathError(err error) error {
	if errors.Is(err, safepath.ErrSymlink) || errors.Is(err, safepath.ErrNotDir) {
		return fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	return err
}

func checkAllowedEntry(name, dir string) error {
	switch name {
	case FullchainFilename, PrivateKeyFilename:
		return nil
	default:
		return materializationUnsafeError(
			"certificate directory %q contains unexpected entry %q",
			dir,
			name,
		)
	}
}

// ensureDirChainNoSymlink creates any missing directories in path with mode
// 0750. Every existing component must be a real directory (never a symbolic
// link). It returns the directories created by this call in creation order.
func ensureDirChainNoSymlink(path string) ([]string, error) {
	created, err := safepath.EnsureRealDirs(path, MaterializeDirMode)
	if err != nil {
		return created, mapMaterializePathError(err)
	}
	return created, nil
}

// checkExistingDirChainNoSymlink reports whether path exists as a chain of
// real directories without following symbolic links.
func checkExistingDirChainNoSymlink(path string) (bool, error) {
	exists, err := safepath.CheckExistingRealDirs(path)
	if err != nil {
		return false, mapMaterializePathError(err)
	}
	return exists, nil
}

func verifyDirectory(path string, mode fs.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect directory %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q must not be a symbolic link", ErrUnsafePath, path)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafePath, path)
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf(
			"directory %q has mode %04o, want %04o",
			path,
			info.Mode().Perm(),
			mode,
		)
	}
	return nil
}

// readMaterializedDir reads a materialized directory with a uniform error.
func readMaterializedDir(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read certificate directory %q: %w", dir, err)
	}
	return entries, nil
}

func checkCertDirNoUnexpectedEntries(dir string) error {
	entries, err := readMaterializedDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := checkAllowedEntry(entry.Name(), dir); err != nil {
			return err
		}
	}
	return nil
}

func checkCertDirRotatable(dir string) error {
	entries, err := readMaterializedDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := checkAllowedEntry(entry.Name(), dir); err != nil {
			return err
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect materialized file %q: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return materializationUnsafeError(
				"materialized file %q must be a regular file",
				path,
			)
		}
	}
	return nil
}

func verifyMaterializedDirComplete(dir string) error {
	entries, err := readMaterializedDir(dir)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, 2)
	for _, entry := range entries {
		if err := checkAllowedEntry(entry.Name(), dir); err != nil {
			return err
		}
		seen[entry.Name()] = true
	}
	if !seen[FullchainFilename] || !seen[PrivateKeyFilename] {
		return fmt.Errorf(
			"%w: certificate directory %q is missing required materialized files",
			ErrMaterializeConflict,
			dir,
		)
	}
	return nil
}
