package safepath

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

var (
	// ErrSymlink marks a path component that is a symbolic link.
	ErrSymlink = errors.New("path component is a symbolic link")
	// ErrNotDir marks a path component that exists but is not a directory.
	ErrNotDir = errors.New("path component is not a directory")
)

// CheckExistingRealDirs verifies every existing component of path is a real
// directory. A missing suffix is allowed and reported as exists=false.
func CheckExistingRealDirs(path string) (bool, error) {
	exists := true
	err := Walk(path, func(current string, info os.FileInfo, err error) (bool, error) {
		if errors.Is(err, os.ErrNotExist) {
			exists = false
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("inspect path component %q: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("%w: %s", ErrSymlink, current)
		}
		if !info.IsDir() {
			return false, fmt.Errorf("%w: %s", ErrNotDir, current)
		}
		return true, nil
	})
	if err != nil {
		return false, err
	}
	return exists, nil
}

// EnsureRealDirs creates missing directory components with mode and rejects
// symlinks or non-directory components. It returns the directories it created
// in creation order, including when a later component fails.
func EnsureRealDirs(path string, mode fs.FileMode) ([]string, error) {
	created := make([]string, 0, 4)
	err := Walk(path, func(current string, info os.FileInfo, err error) (bool, error) {
		switch {
		case err == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return false, fmt.Errorf("%w: %s", ErrSymlink, current)
			}
			if !info.IsDir() {
				return false, fmt.Errorf("%w: %s", ErrNotDir, current)
			}
		case errors.Is(err, os.ErrNotExist):
			if mkdirErr := os.Mkdir(current, mode); mkdirErr != nil {
				if !errors.Is(mkdirErr, fs.ErrExist) {
					return false, fmt.Errorf("create directory %q: %w", current, mkdirErr)
				}
			} else {
				if chmodErr := os.Chmod(current, mode); chmodErr != nil {
					created = append(created, current)
					return false, fmt.Errorf("set mode on directory %q: %w", current, chmodErr)
				}
				created = append(created, current)
			}
			info, err := os.Lstat(current)
			if err != nil {
				return false, fmt.Errorf("inspect directory %q: %w", current, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return false, fmt.Errorf("%w: %s", ErrSymlink, current)
			}
			if !info.IsDir() {
				return false, fmt.Errorf("%w: %s", ErrNotDir, current)
			}
		default:
			return false, fmt.Errorf("inspect path component %q: %w", current, err)
		}
		return true, nil
	})
	return created, err
}
