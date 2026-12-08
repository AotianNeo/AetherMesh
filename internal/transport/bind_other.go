//go:build !linux && !darwin

package transport

import (
	"net"
	"syscall"
)

// BindDialerToPreferredInterface is a no-op on non-Linux platforms.
func BindDialerToPreferredInterface(network, address string, c syscall.RawConn) error {
	return nil
}

// BindUDPConnToPreferredInterface is a no-op on non-Linux platforms.
func BindUDPConnToPreferredInterface(conn *net.UDPConn) {}
