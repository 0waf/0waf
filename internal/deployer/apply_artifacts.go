package deployer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func rejectedArtifactError(artifact string, err error) *applyFailure {
	return rejectedFailure(
		artifactErrorCode(err),
		fmt.Sprintf("%s artifact rejected", artifact),
		fmt.Errorf("%s artifact rejected: %w", artifact, err),
	)
}

func artifactErrorCode(err error) string {
	switch {
	case errors.Is(err, errArtifactOutsideRoot):
		return ErrorCodeInvalidRequest
	case errors.Is(err, errArtifactSymlink):
		return ErrorCodeArtifactSymlink
	case errors.Is(err, errArtifactNotRegular):
		return ErrorCodeArtifactNotRegular
	case errors.Is(err, errArtifactTooLarge):
		return ErrorCodeArtifactTooLarge
	case errors.Is(err, errArtifactHashMismatch):
		return ErrorCodeArtifactHashMismatch
	default:
		return ErrorCodeArtifactInvalid
	}
}

func inspectArtifact(root, field, path string) (os.FileInfo, error) {
	if err := validateArtifactPath(field, root, path); err != nil {
		return nil, err
	}

	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("inspect artifacts root: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("artifacts root: %w", errArtifactSymlink)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("artifacts root: %w", errArtifactNotRegular)
	}

	rel, err := filepath.Rel(root, path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", field, errArtifactOutsideRoot)
	}
	current := root
	parts := strings.Split(rel, string(filepath.Separator))
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", field, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: %w", field, errArtifactSymlink)
		}
		if i == len(parts)-1 {
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s: %w", field, errArtifactNotRegular)
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s: %w", field, errArtifactNotRegular)
		}
	}
	return nil, fmt.Errorf("%s: %w", field, errArtifactNotRegular)
}

// openArtifactForRead performs the contract checks shared by artifact
// validation and reading and returns the inspected and opened file infos.
func openArtifactForRead(
	artifactsRoot, field, path, wantSHA256 string,
) (os.FileInfo, *os.File, os.FileInfo, error) {
	if artifactsRoot == "" || !filepath.IsAbs(artifactsRoot) ||
		filepath.Clean(artifactsRoot) != artifactsRoot {
		return nil, nil, nil, errors.New("artifacts root must be an absolute clean path")
	}
	if err := validateSHA256Field(field+" expected", wantSHA256); err != nil {
		return nil, nil, nil, err
	}
	info, err := inspectArtifact(artifactsRoot, field, path)
	if err != nil {
		return nil, nil, nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open %s: %w", field, err)
	}
	openedInfo, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, nil, fmt.Errorf("stat %s: %w", field, err)
	}
	if !openedInfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, nil, nil, fmt.Errorf("%s: %w", field, errArtifactNotRegular)
	}
	return info, file, openedInfo, nil
}

// ValidateArtifactFile verifies that path is a clean absolute path inside
// artifactsRoot, every component is a non-symlink directory, and the target is
// a regular file whose SHA-256 matches wantSHA256 and, when wantSizeBytes >=
// 0, whose exact byte size matches wantSizeBytes. It never executes NGINX or
// talks to the deployer socket.
func ValidateArtifactFile(
	artifactsRoot string,
	field string,
	path string,
	wantSHA256 string,
	wantSizeBytes int64,
) error {
	info, file, openedInfo, err := openArtifactForRead(
		artifactsRoot, field, path, wantSHA256,
	)
	if err != nil {
		return err
	}
	defer file.Close()
	if wantSizeBytes >= 0 && info.Size() != wantSizeBytes {
		return fmt.Errorf(
			"%s size %d does not match stored size %d",
			field,
			info.Size(),
			wantSizeBytes,
		)
	}

	if wantSizeBytes >= 0 && openedInfo.Size() != wantSizeBytes {
		return fmt.Errorf(
			"%s size %d does not match stored size %d",
			field,
			openedInfo.Size(),
			wantSizeBytes,
		)
	}

	hasher := sha256.New()
	written, err := io.Copy(hasher, file)
	if err != nil {
		return fmt.Errorf("read %s: %w", field, err)
	}
	if wantSizeBytes >= 0 && written != wantSizeBytes {
		return fmt.Errorf(
			"%s read %d bytes, stored size is %d",
			field,
			written,
			wantSizeBytes,
		)
	}
	got := formatSHA256(hasher.Sum(nil))
	if got != wantSHA256 {
		return fmt.Errorf("%s sha256 %s: %w", field, got, errArtifactHashMismatch)
	}
	return nil
}

// ReadArtifactFile validates and reads one bounded regular artifact inside
// artifactsRoot, verifying its declared SHA-256. It never follows symbolic
// links and returns an error if the file exceeds maxBytes or fails validation.
func ReadArtifactFile(
	artifactsRoot string,
	field string,
	path string,
	wantSHA256 string,
	maxBytes int64,
) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("artifact read bound must be positive")
	}
	info, file, openedInfo, err := openArtifactForRead(
		artifactsRoot, field, path, wantSHA256,
	)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info.Size() > maxBytes {
		return nil, fmt.Errorf(
			"%s size %d exceeds %d: %w",
			field,
			info.Size(),
			maxBytes,
			errArtifactTooLarge,
		)
	}

	if openedInfo.Size() > maxBytes {
		return nil, fmt.Errorf(
			"%s size %d exceeds %d: %w",
			field,
			openedInfo.Size(),
			maxBytes,
			errArtifactTooLarge,
		)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", field, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf(
			"%s size exceeds %d: %w",
			field,
			maxBytes,
			errArtifactTooLarge,
		)
	}
	sum := sha256.Sum256(data)
	got := formatSHA256(sum[:])
	if got != wantSHA256 {
		return nil, fmt.Errorf("%s sha256 %s: %w", field, got, errArtifactHashMismatch)
	}
	return data, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", err
	}
	return formatSHA256(hasher.Sum(nil)), nil
}

func formatSHA256(sum []byte) string {
	return "sha256:" + hex.EncodeToString(sum)
}
