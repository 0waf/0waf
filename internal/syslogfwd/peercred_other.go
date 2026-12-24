//go:build !linux

package syslogfwd

import (
	"errors"
	"net"
)

func peerUID(_ net.Conn) (uint32, error) {
	return 0, errors.New("SO_PEERCRED is only implemented on Linux")
}
