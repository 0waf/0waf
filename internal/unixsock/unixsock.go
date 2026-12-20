// Package unixsock provides safe helpers for Unix domain socket paths.
package unixsock

import (
	"errors"
	"fmt"
	"os"
)

// RemoveStale removes path when it is a stale Unix socket. It is a no-op when
// path does not exist and an error when path exists but is not a socket.
// label makes error messages specific to the caller (e.g. "logd").
func RemoveStale(path, label string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s socket path: %w", label, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s socket path %s exists and is not a socket", label, path)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale %s socket: %w", label, err)
	}
	return nil
}
