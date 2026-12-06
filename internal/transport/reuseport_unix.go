//go:build linux || darwin || freebsd || openbsd || netbsd

package transport

import (
	"net"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ReusePortControl enables SO_REUSEADDR and SO_REUSEPORT on a TCP/UDP socket so
// listeners and outbound STUN/keepalive/punch sockets can share the exact same local port.
func ReusePortControl(network, address string, c syscall.RawConn) error {
	var setErr error
	if err := c.Control(func(fd uintptr) {
		if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
			setErr = e
		}
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	}); err != nil {
		return err
	}
	return setErr
}

// ReusePortDialControl applies SO_REUSEADDR + SO_REUSEPORT and binds to the preferred
// physical interface on Linux when applicable.
func ReusePortDialControl(network, address string, c syscall.RawConn) error {
	if err := ReusePortControl(network, address, c); err != nil {
		return err
	}
	return BindDialerToPreferredInterface(network, address, c)
}

// SetSocketTTLControl returns a net.Dialer Control callback that sets SO_REUSEADDR,
// SO_REUSEPORT, and a custom IPv4 IP_TTL / IPv6 IPV6_UNICAST_HOPS (zero root required).
func SetSocketTTLControl(ttl int) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		if err := ReusePortDialControl(network, address, c); err != nil {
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
				optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
			} else {
				optErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
			}
		}); err != nil {
			return err
		}
		return optErr
	}
}
