//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package transport

import "syscall"

func ReusePortControl(network, address string, c syscall.RawConn) error     { return nil }
func ReusePortDialControl(network, address string, c syscall.RawConn) error { return nil }
func SetSocketTTLControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error { return nil }
}
