//go:build !linux

package deployer

import (
	"errors"
	"net"
)

func peerCredentials(_ *net.UnixConn) (uint32, uint32, error) {
	return 0, 0, errors.New("SO_PEERCRED is only implemented on Linux")
}
