package certificate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

func verifyMaterializedFile(
	path string,
	expected []byte,
	expectedHash string,
	mode fs.FileMode,
) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect materialized file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: materialized file %q must not be a symbolic link", ErrUnsafePath, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: materialized file %q is not a regular file", ErrUnsafePath, path)
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf(
			"materialized file %q has mode %04o, want %04o",
			path,
			info.Mode().Perm(),
			mode,
		)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read materialized file %q: %w", path, err)
	}
	actualHash := sha256Hex(data)
	if actualHash != expectedHash || !bytes.Equal(data, expected) {
		return fmt.Errorf(
			"materialized file %q hash %s does not match expected %s",
			path,
			actualHash,
			expectedHash,
		)
	}
	return nil
}

func checkExistingMaterializedFile(
	path string,
	expected []byte,
	expectedHash string,
	mode fs.FileMode,
) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect materialized file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, materializationUnsafeError(
			"materialized file %q must be a regular file",
			path,
		)
	}
	if info.Mode().Perm() != mode {
		return false, fmt.Errorf(
			"%w: materialized file %q has mode %04o, want %04o",
			ErrMaterializeConflict,
			path,
			info.Mode().Perm(),
			mode,
		)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read materialized file %q: %w", path, err)
	}
	if sha256Hex(data) != expectedHash || !bytes.Equal(data, expected) {
		return false, fmt.Errorf(
			"%w: materialized file %q does not match the stored certificate",
			ErrMaterializeConflict,
			path,
		)
	}
	return true, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
