//go:build linux

package deployer

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

type peerCredential struct {
	UID uint32
	GID uint32
	PID int32
}

func peerCredentials(conn *net.UnixConn) (peerCredential, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return peerCredential{}, fmt.Errorf("get syscall connection: %w", err)
	}

	var (
		cred    *syscall.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return peerCredential{}, fmt.Errorf("read peer credentials: %w", err)
	}
	if credErr != nil {
		return peerCredential{}, fmt.Errorf("read peer credentials: %w", credErr)
	}
	if cred == nil {
		return peerCredential{}, fmt.Errorf("peer credentials are empty")
	}
	return peerCredential{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
}

func socketFileOwnerUID(info os.FileInfo) (uint32, bool) {
	if info == nil {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, false
	}
	return stat.Uid, true
}
