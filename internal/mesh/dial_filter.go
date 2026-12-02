package mesh

import (
	"context"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/transport"
)

const (
	reverseDialBaseRetry      = 10 * time.Second
	reverseDialTieRetry       = 14 * time.Second
	reverseDialMaxBackoff     = 120 * time.Second
	reverseDialMinLongBackoff = 60 * time.Second
)

type hostDirectCapabilities struct {
	hasGlobalV6    bool
	privateSubnets []*net.IPNet
	localIPs       map[string]struct{}
	hasQEMUGuest   bool
}

type reverseDialFailState struct {
	failCount  int
	lastFailAt time.Time
	addrSig    string
}

type webrtcSeedBackoffState struct {
	failCount   int
	nextAllowed time.Time
}

type dialFilterTracker struct {
	mu             sync.Mutex
	reverseFail    map[string]*reverseDialFailState
	seedBackoff    map[string]*webrtcSeedBackoffState
	capsOverride   *hostDirectCapabilities
	strictOverride bool
	createdAt      time.Time
}

var dialTrackers sync.Map // map[*Node]*dialFilterTracker

func getDialTracker(n *Node) *dialFilterTracker {
	if n == nil {
		return nil
	}
	if v, ok := dialTrackers.Load(n); ok {
		return v.(*dialFilterTracker)
	}
	dt := &dialFilterTracker{
		reverseFail: make(map[string]*reverseDialFailState),
		seedBackoff: make(map[string]*webrtcSeedBackoffState),
		createdAt:   time.Now(),
	}
	actual, loaded := dialTrackers.LoadOrStore(n, dt)
	if loaded {
		return actual.(*dialFilterTracker)
	}
	if n.ctx != nil {
		context.AfterFunc(n.ctx, func() {
			dialTrackers.Delete(n)
		})
	} else {
		pruneStaleDialTrackers()
	}
	return dt
}

func pruneStaleDialTrackers() {
	count := 0
	cutoff := time.Now().Add(-30 * time.Minute)
	dialTrackers.Range(func(k, v any) bool {
		count++
		node, okNode := k.(*Node)
		dt, okDT := v.(*dialFilterTracker)
		if !okNode || !okDT {
			dialTrackers.Delete(k)
			return true
		}
		if node.ctx != nil && node.ctx.Err() != nil {
			dialTrackers.Delete(k)
			return true
		}
		if dt.createdAt.Before(cutoff) && count > 128 {
			dialTrackers.Delete(k)
		}
		return true
	})
}

func (n *Node) setHostCapsOverrideForTest(caps hostDirectCapabilities, strict bool) {
	dt := getDialTracker(n)
	if dt == nil {
		return
	}
	copied := hostDirectCapabilities{
		hasGlobalV6:    caps.hasGlobalV6,
		privateSubnets: append([]*net.IPNet(nil), caps.privateSubnets...),
		hasQEMUGuest:   caps.hasQEMUGuest,
	}
	if len(caps.localIPs) > 0 {
		copied.localIPs = make(map[string]struct{}, len(caps.localIPs))
		for k := range caps.localIPs {
			copied.localIPs[k] = struct{}{}
		}
	}
	dt.mu.Lock()
	dt.capsOverride = &copied
	dt.strictOverride = strict
	dt.mu.Unlock()
}

func isDeprecatedSiteLocalIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil || len(ip) != net.IPv6len {
		return false
	}
	// RFC 3879 deprecated site-local prefix fec0::/10.
	if ip[0] == 0xfe && (ip[1]&0xc0) == 0xc0 {
		return true
	}
	// RFC 6666 discard-only prefix 100::/64.
	if ip[0] == 0x01 && ip[1] == 0x00 && ip[2] == 0x00 && ip[3] == 0x00 &&
		ip[4] == 0x00 && ip[5] == 0x00 && ip[6] == 0x00 && ip[7] == 0x00 {
		return true
	}
	// RFC 5180 benchmarking prefix 2001:2::/48.
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x00 && ip[3] == 0x02 &&
		ip[4] == 0x00 && ip[5] == 0x00 {
		return true
	}
	return false
}

func parseCandidateHostIP(raw string) (ip net.IP, host string, port string, ok bool) {
	a := strings.TrimSpace(raw)
	if a == "" {
		return nil, "", "", false
	}
	h, p, err := net.SplitHostPort(a)
	if err != nil || p == "" {
		return nil, "", "", false
	}
	trimmed := strings.Trim(h, "[]")
	if idx := strings.IndexByte(trimmed, '%'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	return net.ParseIP(trimmed), trimmed, p, true
}

func isBenchmarkOrCGNATOrOverlayV4(v4 net.IP) bool {
	if v4 == nil {
		return false
	}
	if v4[0] == 0 {
		return true
	}
	// Mesh overlay 10.24.0.0/16.
	if v4[0] == 10 && v4[1] == 24 {
		return true
	}
	// CGNAT 100.64.0.0/10.
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	// RFC 2544 benchmarking 198.18.0.0/15.
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return true
	}
	// Reserved 240.0.0.0/4.
	if v4[0] >= 240 {
		return true
	}
	return false
}

// sanitizeAdvertisedDirectAddrs filters deprecated site-local IPv6 (fec0::/10),
// link-local, unspecified, multicast, mesh overlay (10.24.0.0/16), and RFC 2544
// (198.18.0.0/15) addresses from advertised direct address lists.
func sanitizeAdvertisedDirectAddrs(addrs []string) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		ip, _, _, ok := parseCandidateHostIP(a)
		if !ok {
			continue
		}
		if ip != nil {
			if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			if isMeshOverlayIP(ip) || isDeprecatedSiteLocalIPv6(ip) {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
					continue
				}
			}
		}
		if _, dup := seen[a]; !dup {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func ipInAnySubnet(ip net.IP, subnets []*net.IPNet) bool {
	if ip == nil || len(subnets) == 0 {
		return false
	}
	v4 := ip.To4()
	for _, sn := range subnets {
		if sn == nil || sn.IP == nil || sn.Mask == nil {
			continue
		}
		if ones, bits := sn.Mask.Size(); bits > 0 && ones == 0 {
			continue
		}
		if v4 != nil {
			if sn4 := sn.IP.To4(); sn4 != nil {
				mask := sn.Mask
				if len(mask) == net.IPv6len {
					mask = mask[12:]
				}
				if len(mask) == net.IPv4len {
					n4 := &net.IPNet{IP: sn4.Mask(mask), Mask: mask}
					if n4.Contains(v4) {
						return true
					}
					continue
				}
			}
		}
		if sn.Contains(ip) {
			return true
		}
	}
	return false
}

// filterReachableDirectCandidates removes unreachable direct candidates for the local host:
// - all IPv6 candidates when hostHasGlobalV6 is false,
// - loopback (127.0.0.0/8, ::1), link-local, multicast, unspecified,
// - deprecated site-local IPv6 (fec0::/10),
// - CGNAT (100.64.0.0/10), RFC 2544 (198.18.0.0/15), and mesh overlay (10.24.0.0/16),
// - cross-subnet RFC1918 / IPv6 ULA addresses not matching hostPrivateSubnets,
// while preserving reachable public endpoints, hostnames, and same-LAN subnet peers.
func filterReachableDirectCandidates(addrs []string, hostHasGlobalV6 bool, hostPrivateSubnets []*net.IPNet) []string {
	if len(addrs) == 0 {
		return nil
	}
	out := make([]string, 0, len(addrs))
	seen := make(map[string]struct{}, len(addrs))
	for _, raw := range addrs {
		a := strings.TrimSpace(raw)
		if a == "" {
			continue
		}
		ip, _, _, ok := parseCandidateHostIP(a)
		if !ok {
			continue
		}
		if ip == nil {
			if _, dup := seen[a]; !dup {
				seen[a] = struct{}{}
				out = append(out, a)
			}
			continue
		}
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			if isBenchmarkOrCGNATOrOverlayV4(v4) {
				continue
			}
			if v4.IsPrivate() && !ipInAnySubnet(v4, hostPrivateSubnets) {
				continue
			}
			if _, dup := seen[a]; !dup {
				seen[a] = struct{}{}
				out = append(out, a)
			}
			continue
		}
		if !hostHasGlobalV6 {
			continue
		}
		if isDeprecatedSiteLocalIPv6(ip) {
			continue
		}
		if ip.IsPrivate() && !ipInAnySubnet(ip, hostPrivateSubnets) {
			continue
		}
		if _, dup := seen[a]; !dup {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func collectHostDirectCapabilities() hostDirectCapabilities {
	caps := hostDirectCapabilities{
		localIPs: make(map[string]struct{}),
	}
	ifAddrs, err := collectNonVirtualInterfaceAddrs()
	if err == nil {
		for _, ia := range ifAddrs {
			var (
				ip    net.IP
				ipNet *net.IPNet
			)
			switch v := ia.(type) {
			case *net.IPNet:
				ip = v.IP
				ipNet = v
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if isMeshOverlayIP(ip) || isDeprecatedSiteLocalIPv6(ip) {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if isBenchmarkOrCGNATOrOverlayV4(v4) {
					continue
				}
				caps.localIPs[v4.String()] = struct{}{}
				if v4[0] == 10 && v4[1] == 0 && v4[2] == 2 {
					caps.hasQEMUGuest = true
				}
				if v4.IsPrivate() && ipNet != nil && ipNet.Mask != nil {
					mask := ipNet.Mask
					if len(mask) == net.IPv6len {
						mask = mask[12:]
					}
					if len(mask) == net.IPv4len {
						if ones, _ := mask.Size(); ones > 0 {
							caps.privateSubnets = append(caps.privateSubnets, &net.IPNet{
								IP:   v4.Mask(mask),
								Mask: mask,
							})
						}
					}
				}
				continue
			}
			if len(ip) == net.IPv6len {
				caps.localIPs[ip.String()] = struct{}{}
				if ip.IsPrivate() {
					if ipNet != nil && ipNet.Mask != nil && len(ipNet.Mask) == net.IPv6len {
						if ones, _ := ipNet.Mask.Size(); ones > 0 {
							caps.privateSubnets = append(caps.privateSubnets, &net.IPNet{
								IP:   ip.Mask(ipNet.Mask),
								Mask: ipNet.Mask,
							})
						}
					}
				} else if ip.IsGlobalUnicast() {
					caps.hasGlobalV6 = true
				}
			}
		}
	}
	if !caps.hasQEMUGuest && localHasQEMUGuestSubnet() {
		caps.hasQEMUGuest = true
		_, qemuNet, _ := net.ParseCIDR("10.0.2.0/24")
		if qemuNet != nil {
			caps.privateSubnets = append(caps.privateSubnets, qemuNet)
		}
	}
	return caps
}

func hostHasGlobalIPv6() bool {
	return collectHostDirectCapabilities().hasGlobalV6
}

func (n *Node) getHostDirectCapabilities() (hostDirectCapabilities, bool) {
	if dt := getDialTracker(n); dt != nil {
		dt.mu.Lock()
		if dt.capsOverride != nil {
			caps := *dt.capsOverride
			strict := dt.strictOverride
			dt.mu.Unlock()
			return caps, strict
		}
		dt.mu.Unlock()
	}
	return collectHostDirectCapabilities(), false
}

func hasLoopbackDirectListenAddr(raw string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	trimmed := strings.Trim(host, "[]")
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHostPort(raw string) bool {
	ip, _, _, ok := parseCandidateHostIP(raw)
	return ok && ip != nil && ip.IsLoopback()
}

func sharesHostIP(addrs []string, localIPs map[string]struct{}) bool {
	if len(localIPs) == 0 {
		return false
	}
	for _, a := range addrs {
		ip, _, _, ok := parseCandidateHostIP(a)
		if !ok || ip == nil {
			continue
		}
		key := ip.String()
		if v4 := ip.To4(); v4 != nil {
			key = v4.String()
		}
		if _, match := localIPs[key]; match {
			return true
		}
	}
	return false
}

func extractUniqueCandidatePorts(addrs []string) []string {
	seen := make(map[string]struct{}, len(addrs))
	var ports []string
	for _, raw := range addrs {
		_, _, pStr, ok := parseCandidateHostIP(raw)
		if !ok {
			continue
		}
		if _, dup := seen[pStr]; !dup {
			seen[pStr] = struct{}{}
			ports = append(ports, pStr)
		}
	}
	return ports
}

func (n *Node) buildDirectDialCandidates(rawAddrs []string) []string {
	if n.transportMode == transport.ModeWebRTC {
		return nil
	}
	caps, strictTest := n.getHostDirectCapabilities()
	return n.filterDirectDialCandidatesWithCaps(rawAddrs, caps, strictTest)
}

func (n *Node) filterDirectDialCandidatesWithCaps(rawAddrs []string, caps hostDirectCapabilities, strictTest bool) []string {
	if len(rawAddrs) == 0 {
		return nil
	}
	reachable := filterReachableDirectCandidates(rawAddrs, caps.hasGlobalV6, caps.privateSubnets)
	uniquePorts := extractUniqueCandidatePorts(rawAddrs)

	seenCand := make(map[string]struct{}, len(reachable)+4)
	addrs := make([]string, 0, len(reachable)+4)
	pushCand := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" {
			return
		}
		if _, ok := seenCand[a]; !ok {
			seenCand[a] = struct{}{}
			addrs = append(addrs, a)
		}
	}

	if caps.hasQEMUGuest {
		for _, pStr := range uniquePorts {
			pushCand(net.JoinHostPort("10.0.2.2", pStr))
		}
	}
	for _, a := range reachable {
		pushCand(a)
	}

	explicitLoopbackAllowed := hasLoopbackDirectListenAddr(n.cfg.DirectListenAddr) || (testing.Testing() && !strictTest)
	if explicitLoopbackAllowed {
		for _, a := range rawAddrs {
			if isLoopbackHostPort(a) {
				pushCand(a)
			}
		}
	}

	coHosted := hasLoopbackDirectListenAddr(n.cfg.DirectListenAddr) || sharesHostIP(rawAddrs, caps.localIPs)
	if coHosted {
		ownTCPPort := 0
		if n.directSrv != nil {
			ownTCPPort = n.directSrv.TCPPort()
		}
		for _, pStr := range uniquePorts {
			if ownTCPPort > 0 && pStr == strconv.Itoa(ownTCPPort) {
				continue
			}
			pushCand(net.JoinHostPort("127.0.0.1", pStr))
		}
	}

	return addrs
}

func reverseUpgradeBackoffInterval(base time.Duration, failCount int) time.Duration {
	if base <= 0 {
		base = reverseDialBaseRetry
	}
	if failCount <= 0 {
		return base
	}
	interval := base
	for i := 0; i < failCount; i++ {
		interval *= 2
		if interval >= reverseDialMaxBackoff {
			return reverseDialMaxBackoff
		}
	}
	if failCount >= 3 && interval < reverseDialMinLongBackoff {
		return reverseDialMinLongBackoff
	}
	return interval
}

func (n *Node) reverseUpgradeRetryWait(routeID, addrSig string, base time.Duration) time.Duration {
	dt := getDialTracker(n)
	if dt == nil {
		return base
	}
	dt.mu.Lock()
	defer dt.mu.Unlock()
	st, ok := dt.reverseFail[routeID]
	if !ok {
		return base
	}
	if st.addrSig != addrSig {
		delete(dt.reverseFail, routeID)
		return base
	}
	return reverseUpgradeBackoffInterval(base, st.failCount)
}

func (n *Node) recordReverseDialFailure(routeID, addrSig string, base time.Duration) (int, time.Duration) {
	dt := getDialTracker(n)
	if dt == nil {
		return 1, reverseUpgradeBackoffInterval(base, 1)
	}
	now := time.Now()
	dt.mu.Lock()
	defer dt.mu.Unlock()
	st, ok := dt.reverseFail[routeID]
	if !ok || st.addrSig != addrSig {
		st = &reverseDialFailState{addrSig: addrSig}
		dt.reverseFail[routeID] = st
	}
	st.failCount++
	st.lastFailAt = now
	return st.failCount, reverseUpgradeBackoffInterval(base, st.failCount)
}

func (n *Node) recordReverseDialSuccess(routeID string) {
	dt := getDialTracker(n)
	if dt == nil {
		return
	}
	dt.mu.Lock()
	delete(dt.reverseFail, routeID)
	dt.mu.Unlock()
}

func (n *Node) resetDialFilterBackoff() {
	dt := getDialTracker(n)
	if dt == nil {
		return
	}
	dt.mu.Lock()
	cleared := make([]string, 0, len(dt.reverseFail))
	for id := range dt.reverseFail {
		cleared = append(cleared, id)
	}
	clear(dt.reverseFail)
	clear(dt.seedBackoff)
	dt.mu.Unlock()

	if len(cleared) > 0 {
		n.mu.Lock()
		for _, id := range cleared {
			delete(n.reverseDialAt, id)
		}
		n.mu.Unlock()
	}
}

type reverseProbeCandidate struct {
	routeID     string
	directAddrs []string
	lastSeen    time.Time
	lastDialAt  time.Time
}

type reverseProbeTarget struct {
	routeID  string
	addrSig  string
	base     time.Duration
	minRetry time.Duration
}

func (n *Node) runRelayedDirectUpgradeProbe() {
	if n.transportMode == transport.ModeWebRTC {
		return
	}
	caps, strictTest := n.getHostDirectCapabilities()
	now := time.Now()

	n.mu.RLock()
	snaps := make([]reverseProbeCandidate, 0, len(n.peers))
	var directPeers []string
	for routeID, rec := range n.peers {
		if routeID == "" || routeID == n.cfg.NodeID || rec == nil {
			continue
		}
		if _, direct := n.neighbors[routeID]; direct {
			directPeers = append(directPeers, routeID)
			continue
		}
		if !n.canDirectPeerLocked(routeID) || len(rec.directAddrs) == 0 {
			continue
		}
		hasPublic := len(filterPublicDirectAddrs(rec.directAddrs)) > 0
		if !hasPublic && !rec.lastSeen.IsZero() && now.Sub(rec.lastSeen) > 90*time.Second {
			continue
		}
		snaps = append(snaps, reverseProbeCandidate{
			routeID:     routeID,
			directAddrs: append([]string(nil), rec.directAddrs...),
			lastSeen:    rec.lastSeen,
			lastDialAt:  n.reverseDialAt[routeID],
		})
	}
	n.mu.RUnlock()

	for _, id := range directPeers {
		n.recordReverseDialSuccess(id)
	}
	if len(snaps) == 0 {
		return
	}

	var ready []reverseProbeTarget
	for _, snap := range snaps {
		cands := n.filterDirectDialCandidatesWithCaps(snap.directAddrs, caps, strictTest)
		if len(cands) == 0 {
			continue
		}
		base := reverseDialBaseRetry
		if n.cfg.NodeID < snap.routeID {
			base = reverseDialTieRetry
		}
		addrSig := strings.Join(cands, ",")
		minRetry := n.reverseUpgradeRetryWait(snap.routeID, addrSig, base)
		if now.Sub(snap.lastDialAt) >= minRetry {
			ready = append(ready, reverseProbeTarget{
				routeID:  snap.routeID,
				addrSig:  addrSig,
				base:     base,
				minRetry: minRetry,
			})
		}
	}
	if len(ready) == 0 {
		return
	}

	var targets []reverseProbeTarget
	now = time.Now()
	n.mu.Lock()
	for _, cand := range ready {
		if _, direct := n.neighbors[cand.routeID]; direct {
			continue
		}
		if now.Sub(n.reverseDialAt[cand.routeID]) >= cand.minRetry {
			n.reverseDialAt[cand.routeID] = now
			targets = append(targets, cand)
		}
	}
	n.mu.Unlock()

	baseCtx := n.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	for _, tgt := range targets {
		go func(t reverseProbeTarget) {
			ctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
			defer cancel()
			tun, err := n.dialDirectNeighbor(ctx, t.routeID)
			if err != nil {
				fails, nextRetry := n.recordReverseDialFailure(t.routeID, t.addrSig, t.base)
				log.Printf("[mesh:%s] relayed->direct reverse upgrade %s failed (failures=%d, backoff=%v): %v",
					n.cfg.NodeID, t.routeID, fails, nextRetry, err)
				return
			}
			n.recordReverseDialSuccess(t.routeID)
			n.registerNeighbor(t.routeID, tun)
			log.Printf("[mesh:%s] relayed->direct reverse upgrade UP: %s", n.cfg.NodeID, t.routeID)
		}(tgt)
	}
}
