//go:build linux

package banadmin

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

type serverPeerCredential struct {
	UID uint32
	GID uint32
	PID int32
}

func peerIdentitySupported() bool {
	return true
}

func getServerPeerCredential(conn net.Conn) (serverPeerCredential, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return serverPeerCredential{}, errors.New("ban admin connection is not a Unix socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return serverPeerCredential{}, fmt.Errorf("get syscall connection: %w", err)
	}
	var (
		cred    *syscall.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return serverPeerCredential{}, fmt.Errorf("read ban server credentials: %w", err)
	}
	if credErr != nil {
		return serverPeerCredential{}, fmt.Errorf("read ban server credentials: %w", credErr)
	}
	if cred == nil {
		return serverPeerCredential{}, errors.New("ban server credentials are empty")
	}
	return serverPeerCredential{UID: cred.Uid, GID: cred.Gid, PID: cred.Pid}, nil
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
