package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
)

const peerCacheMaxAge = 7 * 24 * time.Hour

type cachedPeerEndpoint struct {
	RouteID       string   `json:"route_id"`
	RealNodeID    string   `json:"real_node_id,omitempty"`
	DirectAddrs   []string `json:"direct_addrs"`
	VisionTCPPort int      `json:"vision_tcp_port,omitempty"`
	EncMeta       string   `json:"enc_meta,omitempty"`
	UpdatedAt     int64    `json:"updated_at"`
}

func (n *Node) peerCachePath() string {
	if p := strings.TrimSpace(n.cfg.PeerCachePath); p != "" {
		return p
	}
	if testing.Testing() {
		return ""
	}
	if d := strings.TrimSpace(os.Getenv("AETHERMESH_DATA_DIR")); d != "" {
		return filepath.Join(d, "known_peers.json")
	}
	return filepath.Join(config.DefaultConfigDir(), "known_peers.json")
}

func filterPublicDirectAddrs(addrs []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(a)
		if err != nil || portStr == "" {
			continue
		}
		h := strings.Trim(host, "[]")
		ip := net.ParseIP(h)
		if ip == nil {
			// Domain name endpoint is routable across networks.
			if _, ok := seen[a]; !ok {
				seen[a] = struct{}{}
				out = append(out, a)
			}
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if isMeshOverlayIP(ip) {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			if !isPublicRoutableIP(v4) {
				continue
			}
		} else if ip.IsPrivate() || isDeprecatedSiteLocalIPv6(ip) {
			continue
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func (n *Node) savePeerCacheSnapshot() {
	path := n.peerCachePath()
	if path == "" || !n.hasE2E() {
		return
	}
	n.mu.RLock()
	now := time.Now()
	entries := make([]cachedPeerEndpoint, 0, len(n.peers))
	for routeID, rec := range n.peers {
		if routeID == "" || routeID == n.cfg.NodeID || rec == nil || rec.hidden || rec.friend {
			continue
		}
		// Never re-persist cold preloaded zombies that were never observed live in this session.
		if rec.lastSeen.IsZero() || now.Sub(rec.lastSeen) > peerCacheMaxAge {
			continue
		}
		pubAddrs := filterPublicDirectAddrs(rec.directAddrs)
		if len(pubAddrs) == 0 {
			continue
		}
		entries = append(entries, cachedPeerEndpoint{
			RouteID:       routeID,
			RealNodeID:    n.routeToReal[routeID],
			DirectAddrs:   pubAddrs,
			VisionTCPPort: rec.visionTCPPort,
			EncMeta:       rec.encMeta,
			UpdatedAt:     rec.lastSeen.Unix(),
		})
		if len(entries) >= 32 {
			break
		}
	}
	n.mu.RUnlock()
	if len(entries) == 0 {
		return
	}
	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".known_peers-*.tmp")
	if err != nil {
		return
	}
	tmp := tmpFile.Name()
	_ = tmpFile.Chmod(0o600)
	_, werr := tmpFile.Write(raw)
	cerr := tmpFile.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

func (n *Node) preloadPeerCache() []string {
	path := n.peerCachePath()
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []cachedPeerEndpoint
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
		return nil
	}
	hasGlobalV6 := hostHasGlobalIPv6()
	var dialTargets []string
	seen := make(map[string]struct{})
	now := time.Now()
	n.mu.Lock()
	for _, ent := range entries {
		if ent.RouteID == "" || ent.RouteID == n.cfg.NodeID || len(ent.DirectAddrs) == 0 {
			continue
		}
		if ent.UpdatedAt > 0 && now.Sub(time.Unix(ent.UpdatedAt, 0)) > peerCacheMaxAge {
			continue
		}
		if n.hasE2E() {
			if ent.EncMeta == "" {
				continue
			}
			if _, _, _, _, ok := n.tryOpenLeaseSet(ent.RouteID, ent.EncMeta); !ok {
				// Belongs to a different mnemonic/UserKey: ignore safely.
				continue
			}
			n.recordPeerMetaWithHiddenLocked(ent.RouteID, "", "", false, true, false, ent.EncMeta, nil)
			if rec := n.peers[ent.RouteID]; rec != nil {
				// Mark as cold preloaded seed (not yet observed live in this session)
				// so Peers() hides it while unreachable and savePeerCacheSnapshot() will not immortalize it.
				rec.lastSeen = time.Time{}
			}
		}
		for _, a := range ent.DirectAddrs {
			if isUnreachableSeedIPv6(a, hasGlobalV6) {
				continue
			}
			if _, ok := seen[a]; !ok {
				seen[a] = struct{}{}
				dialTargets = append(dialTargets, a)
			}
		}
	}
	n.mu.Unlock()
	return dialTargets
}

// DirectTCPPort returns the active TCP direct listener port (0 if disabled).
func (n *Node) DirectTCPPort() int {
	if n.directSrv == nil {
		return 0
	}
	return n.directSrv.TCPPort()
}

// DirectVisionTCPPort returns the active VisionTCP direct listener port (0 if unavailable).
func (n *Node) DirectVisionTCPPort() int {
	if n.directSrv == nil {
		return 0
	}
	return n.directSrv.VisionTCPPort()
}

// DialDirectBootstrap dials a public host:port seed endpoint directly using the shared
// stealth LinkKey without needing prior UDP DHT signaling or knowing the peer's RouteID.
func (n *Node) DialDirectBootstrap(ctx context.Context, rawAddr string) (string, error) {
	return n.dialDirectBootstrap(ctx, rawAddr, false)
}

func (n *Node) dialDirectBootstrap(ctx context.Context, rawAddr string, forceReplace bool) (string, error) {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		return "", fmt.Errorf("empty bootstrap address")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid bootstrap address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return "", fmt.Errorf("invalid bootstrap port in %q", addr)
	}

	var linkKey []byte
	if keys := n.collectStealthLinkKeys(); len(keys) > 0 {
		linkKey = keys[0]
	}

	dialMode := n.transportMode
	visionAddr := ""
	visionPort := 0
	if dialMode == transport.ModeWebRTC {
		dialMode = transport.ModeTCP
	} else if port < 65535 {
		visionPort = port + 1
		visionAddr = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(visionPort))
	}

	fc, remoteID, err := transport.DialAuto(ctx, addr, visionAddr, transport.DialOptions{
		Mode:          dialMode,
		LocalRouteID:  n.cfg.NodeID,
		LinkKey:       linkKey,
		VisionTCPPort: visionPort,
		Timeout:       4 * time.Second,
	})
	if err != nil {
		return "", err
	}
	if !isValidNodeID(remoteID) || remoteID == n.cfg.NodeID {
		_ = fc.Close()
		return "", fmt.Errorf("invalid remote route id %q", remoteID)
	}
	if !forceReplace {
		n.mu.RLock()
		existing, already := n.neighbors[remoteID]
		n.mu.RUnlock()
		if already {
			if n.transportMode != transport.ModeWebRTC || (existing != nil && existing.tunnel != nil && existing.tunnel.ConnInfo().Transport == "webrtc") {
				_ = fc.Close()
				return remoteID, nil
			}
		}
	}
	if n.transportMode == transport.ModeWebRTC {
		return n.bootstrapWebRTCViaSeed(ctx, fc, remoteID, addr, forceReplace)
	}
	tunnel := n.wrapFrameConnAsTunnel(remoteID, fc)
	n.registerNeighbor(remoteID, tunnel)
	log.Printf("[mesh:%s] direct bootstrap %s neighbor UP: %s (%s)", n.cfg.NodeID, fc.TransportName(), remoteID, addr)
	return remoteID, nil
}

func isUnreachableSeedIPv6(raw string, hasGlobalV6 bool) bool {
	ip, _, _, ok := parseCandidateHostIP(raw)
	if !ok || ip == nil || ip.To4() != nil {
		return false
	}
	if isDeprecatedSiteLocalIPv6(ip) {
		return true
	}
	return !hasGlobalV6 && !ip.IsLoopback()
}

func (n *Node) collectSeedAddresses() []string {
	hasGlobalV6 := hostHasGlobalIPv6()
	seen := make(map[string]struct{})
	var out []string
	push := func(raw string) {
		a := strings.TrimSpace(raw)
		if a == "" {
			return
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, a := range n.cfg.BootstrapAddrs {
		push(a)
	}
	n.mu.RLock()
	for routeID, rec := range n.peers {
		if routeID == "" || routeID == n.cfg.NodeID || rec == nil || rec.hidden || rec.friend {
			continue
		}
		for _, a := range filterPublicDirectAddrs(rec.directAddrs) {
			if !isUnreachableSeedIPv6(a, hasGlobalV6) {
				push(a)
			}
		}
	}
	n.mu.RUnlock()
	for _, a := range n.preloadPeerCache() {
		if !isUnreachableSeedIPv6(a, hasGlobalV6) {
			push(a)
		}
	}
	return out
}

func (n *Node) dialSeedAddresses(addrs []string) {
	n.dialSeedAddressesForce(addrs, false)
}

func (n *Node) dialSeedAddressesForce(addrs []string, forceReplace bool) {
	if len(addrs) == 0 {
		return
	}
	if forceReplace {
		n.resetDialFilterBackoff()
	}
	baseCtx := n.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	seen := make(map[string]struct{}, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		if !forceReplace && n.transportMode == transport.ModeWebRTC && !n.shouldDialWebRTCSeed(a) {
			continue
		}
		// Deduplicate concurrent bootstrap dials to the same seed address so rapid
		// handover events never race and kick each other's newly established links.
		dialKey := "seed:" + a
		n.mu.Lock()
		if _, busy := n.dialing[dialKey]; busy {
			n.mu.Unlock()
			continue
		}
		doneCh := make(chan struct{})
		n.dialing[dialKey] = doneCh
		n.mu.Unlock()

		go func(targetAddr, key string, done chan struct{}) {
			defer func() {
				n.mu.Lock()
				delete(n.dialing, key)
				n.mu.Unlock()
				close(done)
			}()
			timeout := 8 * time.Second
			if n.transportMode == transport.ModeWebRTC {
				timeout = webrtcBootstrapTimeout
			}
			ctx, cancel := context.WithTimeout(baseCtx, timeout)
			defer cancel()
			if _, err := n.dialDirectBootstrap(ctx, targetAddr, forceReplace); err != nil {
				log.Printf("[mesh:%s] bootstrap dial %s failed: %v", n.cfg.NodeID, targetAddr, err)
			}
		}(a, dialKey, doneCh)
	}
}

func collectInterfaceIPSet(ifName string) map[string]struct{} {
	ifc, err := net.InterfaceByName(ifName)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	set := make(map[string]struct{}, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			set[ip.String()] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// OnNetworkChanged notifies the node that the host switched network interfaces
// (e.g., Wi-Fi <-> 5G cellular handover). It updates preferred physical egress,
// proactively closes neighbor tunnels bound to the stale dead interface so in-flight
// writes unblock immediately, rebinds signaling sockets, and immediately re-dials
// known public seed endpoints only if not already connected on the active interface.
func (n *Node) OnNetworkChanged(preferredIface string) {
	transport.SetPreferredPhysicalInterface(preferredIface)
	n.resetDialFilterBackoff()
	hasLiveOnActiveIf := false
	if pref := strings.TrimSpace(preferredIface); pref != "" {
		if activeIPs := collectInterfaceIPSet(pref); len(activeIPs) > 0 {
			var stale []*p2p.Tunnel
			n.mu.RLock()
			for _, l := range n.neighbors {
				if l == nil {
					continue
				}
				for _, tun := range l.activeTunnels() {
					if tun == nil {
						continue
					}
					loc := tun.ConnInfo().LocalCandidate
					if idx := strings.Index(loc, " ("); idx > 0 {
						loc = loc[:idx]
					}
					host, _, err := net.SplitHostPort(loc)
					if err != nil {
						continue
					}
					ip := net.ParseIP(strings.Trim(host, "[]"))
					if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
						continue
					}
					if _, ok := activeIPs[ip.String()]; ok {
						hasLiveOnActiveIf = true
					} else {
						stale = append(stale, tun)
					}
				}
			}
			n.mu.RUnlock()
			for _, tun := range stale {
				go func(t *p2p.Tunnel) {
					_ = t.Close()
				}(tun)
			}
		}
	}
	if n.sigCh != nil {
		if ref, ok := n.sigCh.(signal.NetworkRefresher); ok {
			go ref.RefreshNetwork()
		}
	}
	seeds := n.collectSeedAddresses()
	if !hasLiveOnActiveIf && len(seeds) > 0 {
		n.dialSeedAddressesForce(seeds, true)
	} else if !hasLiveOnActiveIf {
		go n.probeRelayedPeersForDirectUpgrade()
	}
	go n.broadcastAnnounce()
}
