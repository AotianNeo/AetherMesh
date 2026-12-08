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
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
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
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil && la.IP.IsLoopback() {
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

func isLinuxVirtualTunnelInterface(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "meta") ||
		strings.HasPrefix(lower, "wg") ||
		strings.HasPrefix(lower, "tailscale") ||
		strings.HasPrefix(lower, "ppp") ||
		strings.HasPrefix(lower, "docker") ||
		strings.HasPrefix(lower, "veth") ||
		strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "virbr") ||
		strings.HasPrefix(lower, "cni") ||
		strings.HasPrefix(lower, "flannel") ||
		strings.HasPrefix(lower, "dummy") ||
		strings.HasPrefix(lower, "ifb") ||
		strings.HasPrefix(lower, "sit") ||
		strings.HasPrefix(lower, "ip6tnl") ||
		strings.HasPrefix(lower, "ip6gre") ||
		lower == "lo"
}

func isLinuxBenchmarkTUNIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func pickLinuxUsableAddrOnInterface(ifName string, isV6 bool) net.IP {
	ifc, err := net.InterfaceByName(ifName)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || isLinuxBenchmarkTUNIP(ip) {
			continue
		}
		if isV6 {
			if ip.To4() == nil && ip.IsGlobalUnicast() {
				return ip.To16()
			}
		} else if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}
