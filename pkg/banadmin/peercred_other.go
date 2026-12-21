//go:build !linux

package banadmin

import (
	"errors"
	"net"
	"os"
)

type serverPeerCredential struct {
	UID uint32
	GID uint32
	PID int32
}

func peerIdentitySupported() bool {
	return false
}

func getServerPeerCredential(_ net.Conn) (serverPeerCredential, error) {
	return serverPeerCredential{}, errors.New("SO_PEERCRED is only implemented on Linux")
}

func socketFileOwnerUID(_ os.FileInfo) (uint32, bool) {
	return 0, false
}

func processParentPID(_ int32) (int32, error) {
	return 0, errors.New("/proc is only supported on Linux")
}
