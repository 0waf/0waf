//go:build linux

package deployer

import (
	"fmt"
	"net"
	"syscall"
)

func peerCredentials(conn *net.UnixConn) (uint32, uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, 0, fmt.Errorf("get syscall connection: %w", err)
	}

	var (
		cred    *syscall.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, fmt.Errorf("read peer credentials: %w", err)
	}
	if credErr != nil {
		return 0, 0, fmt.Errorf("read peer credentials: %w", credErr)
	}
	if cred == nil {
		return 0, 0, fmt.Errorf("peer credentials are empty")
	}
	return cred.Uid, cred.Gid, nil
}
