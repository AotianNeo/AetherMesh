//go:build windows

package transport

import (
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// ReusePortControl enables SO_REUSEADDR on Windows sockets.
func ReusePortControl(network, address string, c syscall.RawConn) error {
	var setErr error
	if err := c.Control(func(fd uintptr) {
		setErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return setErr
}

// ReusePortDialControl enables SO_REUSEADDR for outbound punching dials on Windows.
func ReusePortDialControl(network, address string, c syscall.RawConn) error {
	return ReusePortControl(network, address, c)
}

// SetSocketTTLControl sets SO_REUSEADDR and custom IP_TTL / IPV6_UNICAST_HOPS on Windows.
func SetSocketTTLControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if err := ReusePortControl(network, address, c); err != nil {
			return err
		}
		if ttl <= 0 || ttl > 255 {
			return nil
		}
		isV6 := strings.HasSuffix(network, "6")
		if !isV6 && address != "" {
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.To4() == nil {
					isV6 = true
				}
			}
		}
		var optErr error
		if err := c.Control(func(fd uintptr) {
			if isV6 {
				optErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
			} else {
				optErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, ttl)
			}
		}); err != nil {
			return err
		}
		return optErr
	}
}
