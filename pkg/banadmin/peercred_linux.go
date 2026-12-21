//go:build linux

package banadmin

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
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

func processParentPID(pid int32) (int32, error) {
	if pid <= 0 {
		return 0, fmt.Errorf("invalid process id %d", pid)
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, fmt.Errorf("read /proc/%d/stat: %w", pid, err)
	}
	end := bytes.LastIndexByte(data, ')')
	if end < 0 || end+1 >= len(data) {
		return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 2 {
		return 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	ppid, err := strconv.ParseInt(fields[1], 10, 32)
	if err != nil || ppid <= 0 {
		return 0, fmt.Errorf("invalid parent pid in /proc/%d/stat", pid)
	}
	return int32(ppid), nil
}
