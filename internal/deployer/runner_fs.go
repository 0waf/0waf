package deployer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/0waf/0waf/internal/safepath"
)

func validateWrapperPath(field, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if !filepath.IsAbs(value) {
		return fmt.Errorf("%s must be absolute", field)
	}
	if filepath.Clean(value) != value {
		return fmt.Errorf("%s must be a clean path", field)
	}
	if value == string(os.PathSeparator) {
		return fmt.Errorf("%s must not be the filesystem root", field)
	}
	if len(value) > 4096 {
		return fmt.Errorf("%s exceeds 4096 bytes", field)
	}
	for i := 0; i < len(value); i++ {
		character := value[i]
		if character < 0x21 || character > 0x7e {
			return fmt.Errorf(
				"%s contains whitespace, control, or non-ASCII bytes",
				field,
			)
		}
	}
	if strings.ContainsAny(value, "\"'\\;{}#$") {
		return fmt.Errorf("%s contains unsupported characters", field)
	}
	return nil
}

func validateModuleFile(path string) error {
	if err := rejectSymlinkComponents("nginx module path", path); err != nil {
		return err
	}
	if _, err := requireRegularNoSymlink("nginx module path", path); err != nil {
		return err
	}
	return nil
}

func requireRegularNoSymlink(field, path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%s %q: %w", field, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s must not be a symbolic link: %s", field, path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file: %s", field, path)
	}
	return info, nil
}

func rejectSymlinkComponents(field, value string) error {
	return safepath.Walk(value, func(current string, info os.FileInfo, err error) (bool, error) {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, fmt.Errorf("%s: inspect path component %q: %w", field, current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf(
				"%s must not contain symbolic links (component %q)",
				field,
				current,
			)
		}
		return true, nil
	})
}

func ensureRealDir(field, path string, mode fs.FileMode) error {
	if err := validateWrapperPath(field, path); err != nil {
		return err
	}
	if _, err := safepath.EnsureRealDirs(path, mode); err != nil {
		switch {
		case errors.Is(err, safepath.ErrSymlink):
			return fmt.Errorf("%s must not contain symbolic links: %w", field, err)
		case errors.Is(err, safepath.ErrNotDir):
			return fmt.Errorf("%s component is not a directory: %w", field, err)
		default:
			return fmt.Errorf("%s: %w", field, err)
		}
	}
	return nil
}

func ensureWrapperTempDirs(field, root string) error {
	names := []string{
		"logs",
		"client_body_temp",
		"proxy_temp",
		"fastcgi_temp",
		"uwsgi_temp",
		"scgi_temp",
	}
	for _, name := range names {
		path := filepath.Join(root, name)
		if err := ensureRealDir(field+" temp path", path, nginxWrapperDirMode); err != nil {
			return err
		}
	}
	return nil
}

func directoryHasConfFiles(dir string) (bool, error) {
	if dir == "" {
		return false, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".conf") {
			return true, nil
		}
	}
	return false, nil
}
