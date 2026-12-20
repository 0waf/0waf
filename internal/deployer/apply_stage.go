package deployer

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0waf/0waf/internal/nginxconf"
)

func (a *Applier) newStageDir() (string, error) {
	root := filepath.Join(a.opts.InstallRoot, "nginx", "staging")
	if err := os.MkdirAll(root, installDirMode); err != nil {
		return "", fmt.Errorf("create staging root %s: %w", root, err)
	}
	dir, err := os.MkdirTemp(root, "apply-")
	if err != nil {
		return "", fmt.Errorf("create staging directory: %w", err)
	}
	return dir, nil
}

// openBoundedSource opens a regular source file and enforces the size bound.
func openBoundedSource(field, srcPath string, maxBytes int64) (*os.File, int64, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open %s: %w", field, err)
	}
	info, err := src.Stat()
	if err != nil {
		_ = src.Close()
		return nil, 0, fmt.Errorf("stat %s: %w", field, err)
	}
	if !info.Mode().IsRegular() {
		_ = src.Close()
		return nil, 0, fmt.Errorf("%s: %w", field, errArtifactNotRegular)
	}
	if info.Size() > maxBytes {
		_ = src.Close()
		return nil, 0, fmt.Errorf(
			"%s size %d exceeds %d: %w", field, info.Size(), maxBytes, errArtifactTooLarge,
		)
	}
	return src, info.Size(), nil
}

type fileStageSpec struct {
	field      string
	srcPath    string
	dstPath    string
	maxBytes   int64
	wantSize   int64
	wantSHA256 string
	mode       fs.FileMode
	afterWrite func(string) error
}

// stageVerifiedFile copies one bounded regular file into a new exclusive
// destination, optionally enforcing exact size, SHA-256, mode, and a
// post-write ownership step.
func stageVerifiedFile(spec fileStageSpec) error {
	if spec.mode == 0 {
		spec.mode = 0o600
	}
	src, size, err := openBoundedSource(spec.field, spec.srcPath, spec.maxBytes)
	if err != nil {
		return err
	}
	defer src.Close()
	if spec.wantSize > 0 && size != spec.wantSize {
		return fmt.Errorf(
			"%s size %d does not match expected size %d",
			spec.field,
			size,
			spec.wantSize,
		)
	}

	dst, err := os.OpenFile(spec.dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", spec.field, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = dst.Close()
			_ = os.Remove(spec.dstPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hasher), io.LimitReader(src, spec.maxBytes+1))
	if err != nil {
		return fmt.Errorf("copy %s: %w", spec.field, err)
	}
	if n > spec.maxBytes {
		return fmt.Errorf("%s size exceeds %d: %w", spec.field, spec.maxBytes, errArtifactTooLarge)
	}
	if spec.wantSize > 0 && n != spec.wantSize {
		return fmt.Errorf(
			"%s size %d does not match expected size %d",
			spec.field,
			n,
			spec.wantSize,
		)
	}
	got := formatSHA256(hasher.Sum(nil))
	if spec.wantSHA256 != "" && got != spec.wantSHA256 {
		return fmt.Errorf("%s sha256 %s: %w", spec.field, got, errArtifactHashMismatch)
	}
	if err := dst.Chmod(spec.mode.Perm()); err != nil {
		return fmt.Errorf("chmod %s: %w", spec.field, err)
	}
	if err := dst.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", spec.field, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("close %s: %w", spec.field, err)
	}
	if spec.afterWrite != nil {
		if err := spec.afterWrite(spec.dstPath); err != nil {
			return err
		}
	}
	cleanup = false
	return nil
}

func stageArtifact(root, field, srcPath, dstPath string, maxBytes int64, wantSHA256 string) error {
	info, err := inspectArtifact(root, field, srcPath)
	if err != nil {
		return err
	}
	if info.Size() > maxBytes {
		return fmt.Errorf("%s size %d exceeds %d: %w", field, info.Size(), maxBytes, errArtifactTooLarge)
	}
	return stageVerifiedFile(fileStageSpec{
		field:      field,
		srcPath:    srcPath,
		dstPath:    dstPath,
		maxBytes:   maxBytes,
		wantSHA256: wantSHA256,
	})
}

func stagedBundleSHA256(
	mainPath string,
	sitesDir string,
	files []ConfigFileInstall,
	maxMainBytes int64,
) (string, error) {
	mainInfo, err := os.Lstat(mainPath)
	if err != nil {
		return "", fmt.Errorf("inspect staged active.conf: %w", err)
	}
	if !mainInfo.Mode().IsRegular() || mainInfo.Size() > maxMainBytes {
		return "", fmt.Errorf("staged active.conf is invalid: %w", errArtifactNotRegular)
	}
	mainBytes, err := os.ReadFile(mainPath)
	if err != nil {
		return "", fmt.Errorf("read staged active.conf: %w", err)
	}
	total := int64(len(mainBytes))
	siteFiles := make([]nginxconf.ConfigFile, 0, len(files))
	for _, entry := range files {
		path := filepath.Join(sitesDir, entry.Name)
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("inspect staged site config %q: %w", entry.Name, err)
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("staged site config %q: %w", entry.Name, errArtifactNotRegular)
		}
		total += info.Size()
		if total > maxConfigBundleBytes {
			return "", fmt.Errorf("config bundle exceeds %d bytes: %w", maxConfigBundleBytes, errArtifactTooLarge)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read staged site config %q: %w", entry.Name, err)
		}
		siteFiles = append(siteFiles, nginxconf.ConfigFile{
			Name:   entry.Name,
			SiteID: strings.TrimSuffix(entry.Name, ".conf"),
			Body:   data,
		})
	}
	return nginxconf.ConfigSHA256(mainBytes, siteFiles), nil
}

func versionedArtifactPath(installRoot, subdir, hash, suffix string) string {
	hexPart := strings.TrimPrefix(hash, "sha256:")
	return filepath.Join(installRoot, subdir, "sha256-"+hexPart+suffix)
}

func installVersionedArtifact(src, dst, wantSHA256 string, mode fs.FileMode) error {
	info, err := os.Lstat(dst)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s: %w", dst, errArtifactSymlink)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: %w", dst, errArtifactNotRegular)
		}
		got, err := fileSHA256(dst)
		if err != nil {
			return fmt.Errorf("verify existing %s: %w", dst, err)
		}
		if got != wantSHA256 {
			return fmt.Errorf("existing %s has %s: %w", dst, got, errArtifactHashMismatch)
		}
		return nil
	case errors.Is(err, os.ErrNotExist):
		return replaceFileAtomic(src, dst, wantSHA256, mode)
	default:
		return fmt.Errorf("inspect %s: %w", dst, err)
	}
}

// writeTempFile creates a temp file in dir, runs write, then chmod/sync/close
// it. The caller owns the returned name and must rename or remove it.
func writeTempFile(
	dir, pattern string,
	mode fs.FileMode,
	write func(*os.File) error,
) (string, error) {
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := writeAndCloseFile(tmp, mode, write); err != nil {
		return "", err
	}
	keep = true
	return tmpName, nil
}

func writeAndCloseFile(
	file *os.File,
	mode fs.FileMode,
	write func(*os.File) error,
) error {
	if err := write(file); err != nil {
		return err
	}
	if err := file.Chmod(mode.Perm()); err != nil {
		return fmt.Errorf("chmod %s: %w", file.Name(), err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", file.Name(), err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", file.Name(), err)
	}
	return nil
}

func atomicWriteFileWithCheck(
	dst string,
	mode fs.FileMode,
	check func() error,
	write func(*os.File) error,
) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, installDirMode); err != nil {
		return fmt.Errorf("create install directory %s: %w", dir, err)
	}
	tmpName, err := writeTempFile(dir, ".wafd-atomic-*", mode, write)
	if err != nil {
		return err
	}
	defer os.Remove(tmpName)
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpName, dst, err)
	}
	return syncDir(dir)
}

func atomicWriteFile(dst string, mode fs.FileMode, write func(*os.File) error) error {
	return atomicWriteFileWithCheck(dst, mode, nil, write)
}

func replaceFileAtomic(src, dst, wantSHA256 string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", src, errArtifactNotRegular)
	}

	return atomicWriteFile(dst, mode, func(tmp *os.File) error {
		hasher := sha256.New()
		if _, err := io.Copy(io.MultiWriter(tmp, hasher), in); err != nil {
			return fmt.Errorf("copy %s: %w", src, err)
		}
		got := formatSHA256(hasher.Sum(nil))
		if got != wantSHA256 {
			return fmt.Errorf("copied sha256 %s: %w", got, errArtifactHashMismatch)
		}
		return nil
	})
}

func writeFileAtomic(path string, data []byte, mode fs.FileMode) error {
	return atomicWriteFile(path, mode, func(tmp *os.File) error {
		if _, err := tmp.Write(data); err != nil {
			return fmt.Errorf("write temp file: %w", err)
		}
		return nil
	})
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory %s for sync: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	return nil
}
