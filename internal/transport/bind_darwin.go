//go:build darwin

package transport

import (
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	darwinPhysMu    sync.Mutex
	darwinPhysAt    time.Time
	darwinPhysPref  string
	darwinPhysV4Idx int
	darwinPhysV6Idx int
	darwinOtherNets []*net.IPNet
)

func isDarwinVirtualInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return true
	}
	for _, pfx := range []string{"lo", "utun", "tun", "tap", "wg", "tailscale", "zt", "bridge", "awdl", "llw", "anpi", "ap", "gif", "stf", "ipsec", "ppp", "feth", "vmenet", "pktap", "xhc"} {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	return false
}

func isDarwinUsableIP(ip net.IP, isV6 bool) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if isV6 {
		return ip.To4() == nil && ip.IsGlobalUnicast()
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	// Exclude RFC 2544 benchmark / Clash Fake-IP range 198.18.0.0/15.
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	return true
}

func detectDarwinPhysicalIndices() (v4Idx, v6Idx int, otherNets []*net.IPNet) {
	preferredName := strings.TrimSpace(PreferredPhysicalInterface())
	if preferredName == "" {
		preferredName = strings.TrimSpace(os.Getenv("AETHERMESH_OUTBOUND_IFACE"))
	}

	darwinPhysMu.Lock()
	defer darwinPhysMu.Unlock()
	if preferredName == darwinPhysPref && time.Since(darwinPhysAt) < 5*time.Second && (darwinPhysV4Idx > 0 || darwinPhysV6Idx > 0) {
		return darwinPhysV4Idx, darwinPhysV6Idx, darwinOtherNets
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, 0, nil
	}

	var bestV4, bestV6 int
	bestV4Score, bestV6Score := -1, -1
	var physNames = make(map[int]bool)

	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagRunning == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		if preferredName != "" {
			if ifc.Name == preferredName {
				for _, a := range addrs {
					if ipn, ok := a.(*net.IPNet); ok {
						if isDarwinUsableIP(ipn.IP, false) && bestV4 == 0 {
							bestV4 = ifc.Index
						}
						if isDarwinUsableIP(ipn.IP, true) && bestV6 == 0 {
							bestV6 = ifc.Index
						}
					}
				}
				physNames[ifc.Index] = true
			}
			continue
		}
		if isDarwinVirtualInterface(ifc.Name) {
			continue
		}
		score := 10
		if ifc.Name == "en0" {
			score = 100
		} else if strings.HasPrefix(ifc.Name, "en") {
			score = 80
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if isDarwinUsableIP(ipn.IP, false) && score > bestV4Score {
				bestV4Score = score
				bestV4 = ifc.Index
			}
			if isDarwinUsableIP(ipn.IP, true) && score > bestV6Score {
				bestV6Score = score
				bestV6 = ifc.Index
			}
		}
	}

	if bestV4 > 0 {
		physNames[bestV4] = true
	}
	if bestV6 > 0 {
		physNames[bestV6] = true
	}
	var others []*net.IPNet
	for _, ifc := range ifaces {
		if physNames[ifc.Index] || ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		// Keep direct routes to VM/bridge subnets intact (never force bridge100 traffic onto en0).
		if strings.HasPrefix(strings.ToLower(ifc.Name), "utun") {
			continue
		}
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil && !ipn.IP.IsLinkLocalUnicast() {
					others = append(others, ipn)
				}
			}
		}
	}

	darwinPhysAt = time.Now()
	darwinPhysPref = preferredName
	darwinPhysV4Idx = bestV4
	darwinPhysV6Idx = bestV6
	darwinOtherNets = others
	return bestV4, bestV6, others
}

// BindDialerToPreferredInterface binds outbound sockets on macOS to the primary
// non-VPN physical interface (e.g. en0) via IP_BOUND_IF / IPV6_BOUND_IF (zero root
// required) so local VPN/proxy TUN overlays like Clash/Surge utun* do not hijack
// AetherMesh direct P2P/VPS tunnels into a slow proxy loop.
func BindDialerToPreferredInterface(network, address string, c syscall.RawConn) error {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("AETHERMESH_NO_PHYS_BIND")), "1") {
		return nil
	}
	host := strings.TrimSpace(address)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	var dstIP net.IP
	isV6 := strings.HasSuffix(network, "6")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return nil
		}
		dstIP = ip
		isV6 = ip.To4() == nil
	}

	v4Idx, v6Idx, otherNets := detectDarwinPhysicalIndices()
	if dstIP != nil {
		for _, ipn := range otherNets {
			if ipn.Contains(dstIP) {
				return nil
			}
		}
	}
	ifIdx := v4Idx
	if isV6 {
		ifIdx = v6Idx
	}
	if ifIdx <= 0 {
		return nil
	}
	_ = c.Control(func(fd uintptr) {
		if isV6 {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifIdx)
		} else {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx)
		}
	})
	return nil
}

// BindUDPConnToPreferredInterface binds an existing UDP socket on macOS to the primary
// physical interface via IP_BOUND_IF / IPV6_BOUND_IF when not loopback-bound.
func BindUDPConnToPreferredInterface(conn *net.UDPConn) {
	if conn == nil || strings.EqualFold(strings.TrimSpace(os.Getenv("AETHERMESH_NO_PHYS_BIND")), "1") {
		return
	}
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil && la.IP.IsLoopback() {
		return
	}
	v4Idx, v6Idx, _ := detectDarwinPhysicalIndices()
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	isV6 := false
	isDualStackWildcard := false
	if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil && la.IP.To4() == nil {
		isV6 = true
		isDualStackWildcard = la.IP.IsUnspecified()
	}
	_ = raw.Control(func(fd uintptr) {
		if isV6 {
			idx := v6Idx
			// On IPv4-only macOS networks, Go's "udp" ":0" creates a dual-stack AF_INET6
			// wildcard socket (::) where IP_BOUND_IF returns EINVAL and v6Idx is 0;
			// binding IPV6_BOUND_IF to v4Idx pins IPv4-mapped UDP traffic to en0 cleanly.
			if idx <= 0 && isDualStackWildcard {
				idx = v4Idx
			}
			if idx > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, idx)
			}
		} else if v4Idx > 0 {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, v4Idx)
		}
	})
}
