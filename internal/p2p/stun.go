package p2p

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"net"
	"strconv"
	"strings"
)

// DefaultSTUNServers includes reliable domestic (CN) and global public STUN
// servers so NAT reflexive candidates are gathered quickly across regions.
var DefaultSTUNServers = []string{
	"stun:stun.miwifi.com:3478",
	"stun:stun.qq.com:3478",
	"stun:stun.cloudflare.com:3478",
	"stun:stun.l.google.com:19302",
}

// pickRandomSTUNServers selects up to n distinct STUN servers at random without
// mutating the input slice so each connection does not probe all vendors at once.
func pickRandomSTUNServers(pool []string, n int) []string {
	if n <= 0 || len(pool) == 0 {
		return nil
	}
	if len(pool) <= n {
		out := make([]string, len(pool))
		copy(out, pool)
		return out
	}
	shuffled := make([]string, len(pool))
	copy(shuffled, pool)
	for i := len(shuffled) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			continue
		}
		j := int(jBig.Int64())
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}
	return shuffled[:n]
}

// ICEOptions configures STUN servers for UDP/VisionTCP NAT traversal.
type ICEOptions struct {
	STUNServers []string
	DisableSTUN bool
}

func (o ICEOptions) effectiveSTUNHosts() []string {
	if o.DisableSTUN {
		return nil
	}
	raw := o.STUNServers
	if len(raw) == 0 {
		raw = pickRandomSTUNServers(DefaultSTUNServers, 2)
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, "stun:")
		s = strings.TrimPrefix(s, "stuns:")
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "3478")
		}
		out = append(out, s)
	}
	return out
}

const stunMagicCookie uint32 = 0x2112A442

// buildSTUNBindingRequest constructs a minimal 20-byte RFC 5389 STUN Binding Request.
func buildSTUNBindingRequest() (pkt [20]byte, txID [12]byte) {
	binary.BigEndian.PutUint16(pkt[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(pkt[2:4], 0)      // Length = 0
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	_, _ = rand.Read(txID[:])
	copy(pkt[8:20], txID[:])
	return pkt, txID
}

// parseSTUNBindingResponse parses an RFC 5389 STUN Binding Success Response and
// extracts the XOR-MAPPED-ADDRESS (or MAPPED-ADDRESS fallback) and transaction ID.
func parseSTUNBindingResponse(raw []byte) (txID [12]byte, ip net.IP, port uint16, ok bool) {
	if len(raw) < 20 {
		return txID, nil, 0, false
	}
	if binary.BigEndian.Uint16(raw[0:2]) != 0x0101 {
		return txID, nil, 0, false
	}
	if binary.BigEndian.Uint32(raw[4:8]) != stunMagicCookie {
		return txID, nil, 0, false
	}
	msgLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if msgLen < 0 || msgLen%4 != 0 || 20+msgLen > len(raw) {
		return txID, nil, 0, false
	}
	copy(txID[:], raw[8:20])

	var fallbackIP net.IP
	var fallbackPort uint16

	attrs := raw[20 : 20+msgLen]
	off := 0
	for off+4 <= len(attrs) {
		attrType := binary.BigEndian.Uint16(attrs[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(attrs[off+2 : off+4]))
		off += 4
		if off+attrLen > len(attrs) {
			break
		}
		val := attrs[off : off+attrLen]
		off += (attrLen + 3) &^ 3

		switch attrType {
		case 0x0020: // XOR-MAPPED-ADDRESS (preferred over ALG-mutable MAPPED-ADDRESS)
			if len(val) < 8 {
				continue
			}
			fam := val[1]
			p := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
			if p == 0 {
				continue
			}
			if fam == 0x01 && len(val) >= 8 {
				outIP := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					outIP[i] = val[4+i] ^ raw[4+i]
				}
				if !outIP.IsUnspecified() {
					return txID, outIP, p, true
				}
			}
			if fam == 0x02 && len(val) >= 20 {
				outIP := make(net.IP, 16)
				for i := 0; i < 16; i++ {
					outIP[i] = val[4+i] ^ raw[4+i]
				}
				if !outIP.IsUnspecified() {
					return txID, outIP, p, true
				}
			}
		case 0x0001: // MAPPED-ADDRESS fallback
			if len(val) < 8 || fallbackIP != nil {
				continue
			}
			fam := val[1]
			p := binary.BigEndian.Uint16(val[2:4])
			if p == 0 {
				continue
			}
			if fam == 0x01 && len(val) >= 8 {
				candIP := net.IPv4(val[4], val[5], val[6], val[7]).To4()
				if !candIP.IsUnspecified() {
					fallbackIP = candIP
					fallbackPort = p
				}
			} else if fam == 0x02 && len(val) >= 20 {
				candIP := make(net.IP, 16)
				copy(candIP, val[4:20])
				if !candIP.IsUnspecified() {
					fallbackIP = candIP
					fallbackPort = p
				}
			}
		}
	}
	if fallbackIP != nil {
		return txID, fallbackIP, fallbackPort, true
	}
	return txID, nil, 0, false
}

// collectLocalUDPCandidates gathers non-TUN LAN/global IP addresses plus 127.0.0.1 fallback.
func collectLocalUDPCandidates(port int) []string {
	if port <= 0 {
		return nil
	}
	portStr := strconv.Itoa(port)
	var out []string
	seen := make(map[string]struct{})
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		cand := net.JoinHostPort(ip.String(), portStr)
		if _, ok := seen[cand]; !ok {
			seen[cand] = struct{}{}
			out = append(out, cand)
		}
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			lower := strings.ToLower(ifc.Name)
			if strings.HasPrefix(lower, "utun") || strings.HasPrefix(lower, "tun") ||
				strings.HasPrefix(lower, "wg") || strings.HasPrefix(lower, "tailscale") ||
				strings.HasPrefix(lower, "docker") || strings.HasPrefix(lower, "veth") ||
				strings.HasPrefix(lower, "meta") || strings.HasPrefix(lower, "awdl") ||
				strings.HasPrefix(lower, "llw") {
				continue
			}
			addrs, aerr := ifc.Addrs()
			if aerr != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
					continue
				}
				if v4 := ip.To4(); v4 != nil {
					// Skip Clash/VPN Fake-IP (198.18.0.0/15) and Mesh VIP overlay (10.24.0.0/16).
					if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
						continue
					}
					if v4[0] == 10 && v4[1] == 24 {
						continue
					}
					add(v4)
				} else if ip.IsGlobalUnicast() {
					add(ip)
				}
			}
		}
	}
	// Always append 127.0.0.1 last so same-host / loopback tests succeed instantaneously.
	add(net.IPv4(127, 0, 0, 1).To4())
	return out
}
