package nat

import (
	"net"
	"strings"
)

// IsPublicIPv4 reports whether ip is a globally routable unicast IPv4 address.
// It rejects RFC 1918 private ranges, RFC 6598 CGNAT (100.64.0.0/10), loopback,
// link-local, benchmark (198.18.0.0/15), multicast, and documentation blocks.
func IsPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsLoopback() || v4.IsUnspecified() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() {
		return false
	}
	// 0.0.0.0/8 ("this network")
	if v4[0] == 0 {
		return false
	}
	// 10.0.0.0/8 (RFC 1918)
	if v4[0] == 10 {
		return false
	}
	// 100.64.0.0/10 (RFC 6598 CGNAT)
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	// 172.16.0.0/12 (RFC 1918)
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return false
	}
	// 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
	if v4[0] == 192 && v4[1] == 0 && (v4[2] == 0 || v4[2] == 2) {
		return false
	}
	// 192.168.0.0/16 (RFC 1918)
	if v4[0] == 192 && v4[1] == 168 {
		return false
	}
	// 198.18.0.0/15 (benchmark / Fake-IP ranges such as Clash/Mihomo)
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return false
	}
	// 198.51.100.0/24 (TEST-NET-2)
	if v4[0] == 198 && v4[1] == 51 && v4[2] == 100 {
		return false
	}
	// 203.0.113.0/24 (TEST-NET-3)
	if v4[0] == 203 && v4[1] == 0 && v4[2] == 113 {
		return false
	}
	// 240.0.0.0/4 (reserved / broadcast)
	if v4[0] >= 240 {
		return false
	}
	return true
}

// LocalOutboundIPv4 returns the primary local IPv4 address used for outbound traffic.
func LocalOutboundIPv4() net.IP {
	// Dialing a UDP socket does not transmit packets; the kernel selects the source IP.
	c, err := net.Dial("udp4", "223.5.5.5:53")
	if err != nil {
		c, err = net.Dial("udp4", "1.1.1.1:53")
		if err != nil {
			return nil
		}
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		if v4 := ua.IP.To4(); v4 != nil && !v4.IsLoopback() {
			return append(net.IP(nil), v4...)
		}
	}
	return nil
}

// GuessDefaultGatewayIPv4 derives likely local router IPv4 candidates from the
// outbound interface address (e.g. 192.168.1.170 -> 192.168.1.1).
func GuessDefaultGatewayIPv4() []net.IP {
	local := LocalOutboundIPv4()
	if local == nil {
		return nil
	}
	v4 := local.To4()
	if v4 == nil {
		return nil
	}
	gw1 := net.IPv4(v4[0], v4[1], v4[2], 1)
	if gw1.Equal(v4) {
		return nil
	}
	return []net.IP{gw1}
}

func isPublicHostPort(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return IsPublicIPv4(ip)
}
