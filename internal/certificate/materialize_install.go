package certificate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// CheckMaterializedRemoval verifies that the materialized directory for one
// certificate can be removed safely. It never follows symbolic links and
// rejects unexpected entries so callers can refuse a destructive delete
// before removing the database row.
func CheckMaterializedRemoval(root, certID, certDir string) error {
	cleanRoot, expectedDir, err := validateRemovalPaths(root, certID, certDir)
	if err != nil {
		return err
	}
	exists, err := checkExistingDirChainNoSymlink(cleanRoot)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	return inspectRemovableCertDir(expectedDir)
}

// RemoveMaterializedDir safely removes fullchain.pem, key.pem, and the
// certificate directory. It refuses to traverse symbolic links or remove
// unexpected entries.
func RemoveMaterializedDir(root, certID, certDir string) error {
	_, expectedDir, err := validateRemovalPaths(root, certID, certDir)
	if err != nil {
		return err
	}
	if err := CheckMaterializedRemoval(root, certID, certDir); err != nil {
		return err
	}
	if _, err := os.Lstat(expectedDir); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect certificate directory %q: %w", expectedDir, err)
	}
	// CheckMaterializedRemoval already verified the directory and its entries.
	for _, name := range []string{FullchainFilename, PrivateKeyFilename} {
		path := filepath.Join(expectedDir, name)
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove materialized file %q: %w", path, err)
		}
	}
	if err := os.Remove(expectedDir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove certificate directory %q: %w", expectedDir, err)
	}
	return nil
}

func validateRemovalPaths(root, certID, certDir string) (string, string, error) {
	cleanRoot, err := validateMaterializeRoot(root)
	if err != nil {
		return "", "", err
	}
	if err := validateMaterializeCertID(certID); err != nil {
		return "", "", err
	}
	expectedDir := filepath.Join(cleanRoot, certID)
	if certDir != "" && filepath.Clean(certDir) != expectedDir {
		return "", "", fmt.Errorf(
			"%w: certificate directory %q does not match materialization root",
			ErrUnsafePath,
			certDir,
		)
	}
	return cleanRoot, expectedDir, nil
}

func inspectRemovableCertDir(certDir string) error {
	info, err := os.Lstat(certDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect certificate directory %q: %w", certDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: certificate directory %q must be a real directory", ErrUnsafePath, certDir)
	}
	entries, err := readMaterializedDir(certDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case FullchainFilename, PrivateKeyFilename:
			path := filepath.Join(certDir, entry.Name())
			fileInfo, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("inspect materialized file %q: %w", path, err)
			}
			if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				return fmt.Errorf("%w: materialized file %q must be a regular file", ErrUnsafePath, path)
			}
		default:
			return fmt.Errorf(
				"%w: certificate directory %q contains unexpected entry %q",
				ErrUnsafePath,
				certDir,
				entry.Name(),
			)
		}
	}
	return nil
}

func installMaterializedFile(
	dir string,
	finalPath string,
	data []byte,
	mode fs.FileMode,
	ops materializeOps,
) error {
	if _, err := os.Lstat(finalPath); err == nil {
		return fmt.Errorf("%w: %s", ErrMaterializeConflict, finalPath)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect materialized target %q: %w", finalPath, err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(finalPath)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file for %q: %w", finalPath, err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file for %q: %w", finalPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file for %q: %w", finalPath, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set temporary file mode for %q: %w", finalPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file for %q: %w", finalPath, err)
	}

	if err := ops.link(tmpName, finalPath); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%w: %s", ErrMaterializeConflict, finalPath)
		}
		return fmt.Errorf("install materialized file %q: %w", finalPath, err)
	}
	return nil
}

func reserveTempDirPath(parent, pattern string) (string, error) {
	dir, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		return "", err
	}
	if err := os.Remove(dir); err != nil {
		return "", fmt.Errorf("remove reserved temporary directory %q: %w", dir, err)
	}
	return dir, nil
}

func removeMaterializedBackup(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect certificate backup directory %q: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return materializationUnsafeError(
			"certificate backup %q must be a real directory",
			dir,
		)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read certificate backup directory %q: %w", dir, err)
	}
	for _, entry := range entries {
		switch entry.Name() {
		case FullchainFilename, PrivateKeyFilename:
			path := filepath.Join(dir, entry.Name())
			fileInfo, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("inspect certificate backup file %q: %w", path, err)
			}
			if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
				return materializationUnsafeError(
					"certificate backup file %q must be a regular file",
					path,
				)
			}
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove certificate backup file %q: %w", path, err)
			}
		default:
			return materializationUnsafeError(
				"certificate backup directory %q contains unexpected entry %q",
				dir,
				entry.Name(),
			)
		}
	}
	if err := os.Remove(dir); err != nil {
		return fmt.Errorf("remove certificate backup directory %q: %w", dir, err)
	}
	return nil
}

func removeEmptyDirs(dirs []string) {
	for index := len(dirs) - 1; index >= 0; index-- {
		_ = os.Remove(dirs[index])
	}
}
