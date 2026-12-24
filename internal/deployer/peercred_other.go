//go:build !linux

package deployer

import (
	"errors"
	"net"
	"os"
)

type peerCredential struct {
	UID uint32
	GID uint32
	PID int32
}

func peerCredentials(_ *net.UnixConn) (peerCredential, error) {
	return peerCredential{}, errors.New("SO_PEERCRED is only implemented on Linux")
}

func socketFileOwnerUID(_ os.FileInfo) (uint32, bool) {
	return 0, false
}
