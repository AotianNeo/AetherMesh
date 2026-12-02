//go:build linux

package transport

import (
	"net"
	"strings"
	"syscall"
)

func shouldSkipBindForAddress(address string) (skip bool, isV6 bool) {
	addr := strings.TrimSpace(address)
	if addr == "" {
		return false, false
	}
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	if strings.EqualFold(host, "localhost") {
		return true, false
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true, ip.To4() == nil
		}
		return false, ip.To4() == nil
	}
	return false, false
}

// BindDialerToPreferredInterface is a net.Dialer Control callback that binds outbound
// sockets to the active non-VPN physical interface via SO_BINDTODEVICE on Linux when
// privileged, gracefully ignoring EPERM/ENODEV and skipping loopback destinations.
func BindDialerToPreferredInterface(network, address string, c syscall.RawConn) error {
	prefIf := PreferredPhysicalInterface()
	if prefIf == "" || isLinuxVirtualTunnelInterface(prefIf) {
		return nil
	}
	skip, isV6 := shouldSkipBindForAddress(address)
	if skip {
		return nil
	}
	if strings.HasSuffix(network, "6") {
		isV6 = true
	} else if strings.HasSuffix(network, "4") {
		isV6 = false
	}
	// Only bind if the preferred physical interface actually carries a usable address for this family.
	if pickLinuxUsableAddrOnInterface(prefIf, isV6) == nil {
		return nil
	}
	_ = c.Control(func(fd uintptr) {
		_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, prefIf)
	})
	return nil
}

// BindUDPConnToPreferredInterface binds an existing UDP socket to the active non-VPN
// physical interface via SO_BINDTODEVICE on Linux when privileged, gracefully ignoring errors.
func BindUDPConnToPreferredInterface(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	prefIf := PreferredPhysicalInterface()
	if prefIf == "" || isLinuxVirtualTunnelInterface(prefIf) {
		return
	}
	if pickLinuxUsableAddrOnInterface(prefIf, false) == nil && pickLinuxUsableAddrOnInterface(prefIf, true) == nil {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, prefIf)
	})
}
