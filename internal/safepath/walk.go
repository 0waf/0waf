// Package safepath provides filesystem path traversal helpers shared by the
// control-plane validation, artifact, certificate, and deployer packages.
package safepath

import (
	"os"
	"path/filepath"
	"strings"
)

// Walk visits each component of an absolute path from the filesystem root
// toward path, passing the result of os.Lstat for that component. Returning
// false from visit stops the walk without an error.
func Walk(
	path string,
	visit func(current string, info os.FileInfo, err error) (bool, error),
) error {
	volume := filepath.VolumeName(path)
	rest := strings.TrimPrefix(path, volume)
	current := volume + string(os.PathSeparator)
	rest = strings.TrimPrefix(rest, string(os.PathSeparator))
	return WalkRelative(current, rest, visit)
}

// WalkRelative is like Walk but visits only the components of relative below
// an already-existing root directory.
func WalkRelative(
	root string,
	relative string,
	visit func(current string, info os.FileInfo, err error) (bool, error),
) error {
	current := root
	for _, part := range strings.Split(relative, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		keepGoing, visitErr := visit(current, info, err)
		if visitErr != nil {
			return visitErr
		}
		if !keepGoing {
			return nil
		}
	}
	return nil
}
