package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
)

func mustParseCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("ParseCIDR(%q): %v", cidr, err)
	}
	return ipNet
}

func TestDialFilterPureIPv4VPSFiltersUnreachable(t *testing.T) {
	candidates := []string{
		"[2409:892c:648:cda3::100]:9528",
		"[fec0::1]:9528",
		"[fe80::1%eth0]:9528",
		"[::1]:9528",
		"[fd12:3456:789a::1]:9528",
		"10.136.43.80:9528",
		"10.0.2.15:9528",
		"127.0.0.1:9528",
		"100.64.12.34:9528",
		"198.18.0.10:9528",
		"198.19.1.5:9528",
		"10.24.0.5:9528",
		"203.0.113.10:9528",
		"seed.example.com:9528",
		"203.0.113.10:9528", // duplicate should be deduplicated
	}

	gotV4Only := filterReachableDirectCandidates(candidates, false, nil)
	wantV4Only := []string{
		"203.0.113.10:9528",
		"seed.example.com:9528",
	}
	if !reflect.DeepEqual(gotV4Only, wantV4Only) {
		t.Fatalf("pure IPv4 VPS filter = %v, want %v", gotV4Only, wantV4Only)
	}

	gotDualStack := filterReachableDirectCandidates(candidates, true, nil)
	wantDualStack := []string{
		"[2409:892c:648:cda3::100]:9528",
		"203.0.113.10:9528",
		"seed.example.com:9528",
	}
	if !reflect.DeepEqual(gotDualStack, wantDualStack) {
		t.Fatalf("dual-stack VPS filter = %v, want %v", gotDualStack, wantDualStack)
	}
}

func TestDialFilterKeepsSameLANAndQEMUGuestAndAdvertisedExcludesFEC0(t *testing.T) {
	lanNet := mustParseCIDR(t, "192.168.1.0/24")
	candidates := []string{
		"[2409:892c:648:cda3::100]:9528",
		"[fec0::1]:9528",
		"10.136.43.80:9528",
		"10.0.2.15:9528",
		"127.0.0.1:9528",
		"192.168.2.99:9528",
		"192.168.1.170:9528",
	}

	gotLAN := filterReachableDirectCandidates(candidates, false, []*net.IPNet{lanNet})
	wantLAN := []string{"192.168.1.170:9528"}
	if !reflect.DeepEqual(gotLAN, wantLAN) {
		t.Fatalf("same-LAN filter = %v, want %v", gotLAN, wantLAN)
	}

	qemuNet := mustParseCIDR(t, "10.0.2.0/24")
	gotQEMU := filterReachableDirectCandidates([]string{
		"10.136.43.80:9528",
		"192.168.1.170:9528",
		"10.0.2.2:9528",
	}, false, []*net.IPNet{qemuNet})
	if !reflect.DeepEqual(gotQEMU, []string{"10.0.2.2:9528"}) {
		t.Fatalf("QEMU subnet filter = %v, want [10.0.2.2:9528]", gotQEMU)
	}

	// Verify node-level candidate assembly keeps QEMU 10.0.2.2 and co-hosted loopback,
	// while never synthesizing 127.0.0.1 for remote cellular peers.
	vpsNode := NewNode(Config{
		NodeID:           "vps-us",
		TransportMode:    "tcp",
		DirectListenAddr: ":9528",
	}, p2p.ICEOptions{DisableSTUN: true})
	vpsCaps := hostDirectCapabilities{
		hasGlobalV6: false,
		localIPs:    map[string]struct{}{"198.23.244.163": {}},
	}
	if got := vpsNode.filterDirectDialCandidatesWithCaps([]string{
		"[2409:892c::1]:41234",
		"[fec0::1]:41234",
		"10.136.43.80:41234",
		"10.0.2.15:41234",
		"127.0.0.1:41234",
	}, vpsCaps, true); len(got) != 0 {
		t.Fatalf("expected 0 reachable direct candidates on vps-us, got %v", got)
	}

	coHostCaps := hostDirectCapabilities{
		hasGlobalV6:    false,
		privateSubnets: []*net.IPNet{lanNet},
		localIPs:       map[string]struct{}{"192.168.1.50": {}},
	}
	gotCoHost := vpsNode.filterDirectDialCandidatesWithCaps([]string{"192.168.1.50:9529"}, coHostCaps, true)
	wantCoHost := []string{"192.168.1.50:9529", "127.0.0.1:9529"}
	if !reflect.DeepEqual(gotCoHost, wantCoHost) {
		t.Fatalf("co-hosted candidates = %v, want %v", gotCoHost, wantCoHost)
	}

	qemuCaps := hostDirectCapabilities{
		hasGlobalV6:    false,
		privateSubnets: []*net.IPNet{qemuNet},
		hasQEMUGuest:   true,
	}
	gotQEMUNode := vpsNode.filterDirectDialCandidatesWithCaps([]string{"192.168.1.50:9528"}, qemuCaps, true)
	if !reflect.DeepEqual(gotQEMUNode, []string{"10.0.2.2:9528"}) {
		t.Fatalf("QEMU host gateway candidates = %v, want [10.0.2.2:9528]", gotQEMUNode)
	}

	// Verify fec0::/10 is excluded by filterAdvertisedInterfaceIPs, collectAdvertisedDirectAddrs, and filterPublicDirectAddrs.
	ifAddrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("fec0::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("2409:892c:648:cda3::100"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("192.168.1.170"), Mask: net.CIDRMask(24, 32)},
	}
	adv := filterAdvertisedInterfaceIPs(ifAddrs, 9528)
	wantAdv := []string{"[2409:892c:648:cda3::100]:9528", "192.168.1.170:9528"}
	if !reflect.DeepEqual(adv, wantAdv) {
		t.Fatalf("filterAdvertisedInterfaceIPs = %v, want %v", adv, wantAdv)
	}

	pubFiltered := filterPublicDirectAddrs([]string{"[fec0::1]:9528", "[2409:892c:648:cda3::100]:9528", "198.23.244.163:9528"})
	wantPub := []string{"[2409:892c:648:cda3::100]:9528", "198.23.244.163:9528"}
	if !reflect.DeepEqual(pubFiltered, wantPub) {
		t.Fatalf("filterPublicDirectAddrs = %v, want %v", pubFiltered, wantPub)
	}

	advNode := NewNode(Config{
		NodeID:      "adv-check",
		DirectAddrs: []string{"[fec0::dead:beef]:9528", "[fe80::1]:9528", "10.24.0.2:9528", "198.18.0.2:9528", "192.168.1.170:9528"},
	}, p2p.ICEOptions{DisableSTUN: true})
	gotNodeAdv, _ := advNode.collectAdvertisedDirectAddrs()
	if !reflect.DeepEqual(gotNodeAdv, []string{"192.168.1.170:9528"}) {
		t.Fatalf("collectAdvertisedDirectAddrs = %v, want [192.168.1.170:9528]", gotNodeAdv)
	}
}

func TestDialFilterReverseUpgradeBackoffAndNoiseSuppression(t *testing.T) {
	// Verify exponential backoff curve reaches 60s-120s.
	got10 := []time.Duration{
		reverseUpgradeBackoffInterval(10*time.Second, 0),
		reverseUpgradeBackoffInterval(10*time.Second, 1),
		reverseUpgradeBackoffInterval(10*time.Second, 2),
		reverseUpgradeBackoffInterval(10*time.Second, 3),
		reverseUpgradeBackoffInterval(10*time.Second, 4),
		reverseUpgradeBackoffInterval(10*time.Second, 5),
	}
	want10 := []time.Duration{
		10 * time.Second,
		20 * time.Second,
		40 * time.Second,
		80 * time.Second,
		120 * time.Second,
		120 * time.Second,
	}
	if !reflect.DeepEqual(got10, want10) {
		t.Fatalf("backoff curve(10s) = %v, want %v", got10, want10)
	}
	if b3 := reverseUpgradeBackoffInterval(14*time.Second, 3); b3 < 60*time.Second || b3 > 120*time.Second {
		t.Fatalf("expected 14s backoff after 3 failures in [60s,120s], got %v", b3)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	vpsNode := NewNode(Config{
		NodeID:           "vps-us",
		TransportMode:    "tcp",
		DirectListenAddr: ":9528",
	}, p2p.ICEOptions{DisableSTUN: true})
	vpsNode.ctx = ctx
	defer vpsNode.Close()

	vpsNode.setHostCapsOverrideForTest(hostDirectCapabilities{
		hasGlobalV6: false,
		localIPs:    map[string]struct{}{"198.23.244.163": {}},
	}, true)

	// Peer with only unroutable addresses must be skipped with zero dial attempts.
	vpsNode.mu.Lock()
	vpsNode.peers["xiaomi-5g"] = &peerRecord{
		nodeID:      "xiaomi-5g",
		lastSeen:    time.Now(),
		directAddrs: []string{"[2409:892c::1]:9528", "[fec0::1]:9528", "10.136.43.80:9528", "10.0.2.15:9528", "127.0.0.1:9528"},
	}
	vpsNode.mu.Unlock()

	vpsNode.probeRelayedPeersForDirectUpgrade()
	vpsNode.mu.RLock()
	_, dialedUnreachable := vpsNode.reverseDialAt["xiaomi-5g"]
	vpsNode.mu.RUnlock()
	if dialedUnreachable {
		t.Fatalf("expected zero dial attempts for unreachable cellular/private/IPv6 peer")
	}

	// Simulate consecutive failures on a reachable-subnet address and confirm backoff gating.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dummy port: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	retryNode := NewNode(Config{
		NodeID:           "vps-retry-check",
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	retryNode.ctx = ctx
	defer retryNode.Close()

	retryNode.setHostCapsOverrideForTest(hostDirectCapabilities{
		hasGlobalV6: false,
	}, false)

	retryNode.mu.Lock()
	retryNode.peers["peer-retry"] = &peerRecord{
		nodeID:      "peer-retry",
		lastSeen:    time.Now(),
		directAddrs: []string{closedAddr},
	}
	retryNode.mu.Unlock()

	base := reverseDialBaseRetry
	if retryNode.cfg.NodeID < "peer-retry" {
		base = reverseDialTieRetry
	}
	f1, w1 := retryNode.recordReverseDialFailure("peer-retry", closedAddr, base)
	f2, w2 := retryNode.recordReverseDialFailure("peer-retry", closedAddr, base)
	f3, w3 := retryNode.recordReverseDialFailure("peer-retry", closedAddr, base)
	if f1 != 1 || f2 != 2 || f3 != 3 || !(w1 < w2 && w2 < w3) || w3 < 60*time.Second || w3 > 120*time.Second {
		t.Fatalf("unexpected backoff progression: (%d,%v) (%d,%v) (%d,%v)", f1, w1, f2, w2, f3, w3)
	}

	// Even if 30s passed since last attempt, backoff of >= 60s must suppress immediate re-dial.
	retryNode.mu.Lock()
	retryNode.reverseDialAt["peer-retry"] = time.Now().Add(-30 * time.Second)
	beforeDial := retryNode.reverseDialAt["peer-retry"]
	retryNode.mu.Unlock()

	retryNode.probeRelayedPeersForDirectUpgrade()
	retryNode.mu.RLock()
	afterDial := retryNode.reverseDialAt["peer-retry"]
	retryNode.mu.RUnlock()
	if !afterDial.Equal(beforeDial) {
		t.Fatalf("expected probeRelayedPeersForDirectUpgrade to respect >=60s backoff, dial timestamp changed from %v to %v", beforeDial, afterDial)
	}

	// Changing peer's advertised address resets the penalty.
	waitNewAddr := retryNode.reverseUpgradeRetryWait("peer-retry", "192.168.1.99:9528", base)
	if waitNewAddr != base {
		t.Fatalf("expected changed address to reset backoff to %v, got %v", base, waitNewAddr)
	}
}

func TestWebRTCInBandBootstrapWithoutDHTSignaling(t *testing.T) {
	t.Run("via_bootstrap_addrs", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		sigVPS, closeVPS := signal.NewMemoryBus()
		defer closeVPS()
		sig5G, close5G := signal.NewMemoryBus()
		defer close5G()

		userKey := "aether-webrtc-5g-inband-key-0123456789"
		tmpDir := t.TempDir()

		vpsNode := NewNode(Config{
			NodeID:           "vps-us",
			UserKey:          userKey,
			PrivateOnly:      true,
			SignalURLs:       []string{sigVPS},
			TransportMode:    "auto",
			DirectListenAddr: "127.0.0.1:0",
			CanRelay:         true,
			PeerCachePath:    filepath.Join(tmpDir, "vps-cache.json"),
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := vpsNode.Start(ctx); err != nil {
			t.Fatalf("vpsNode.Start: %v", err)
		}
		defer vpsNode.Close()

		vpsAddr := fmt.Sprintf("127.0.0.1:%d", vpsNode.DirectTCPPort())
		mobileWebRTC := NewNode(Config{
			NodeID:         "xiaomi-webrtc-5g",
			UserKey:        userKey,
			PrivateOnly:    true,
			SignalURLs:     []string{sig5G}, // Completely isolated from sigVPS!
			TransportMode:  string(transport.ModeWebRTC),
			BootstrapAddrs: []string{vpsAddr},
			PeerCachePath:  filepath.Join(tmpDir, "mobile-cache.json"),
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := mobileWebRTC.Start(ctx); err != nil {
			t.Fatalf("mobileWebRTC.Start: %v", err)
		}
		defer mobileWebRTC.Close()

		waitWebRTCUp := func() {
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				var mobileHasWebRTC, vpsHasWebRTC bool
				for _, p := range mobileWebRTC.Peers() {
					if p.NodeID == "vps-us" && p.Direct && p.Transport == "webrtc" {
						mobileHasWebRTC = true
					}
				}
				for _, p := range vpsNode.Peers() {
					if p.NodeID == "xiaomi-webrtc-5g" && p.Direct && p.Transport == "webrtc" {
						vpsHasWebRTC = true
					}
				}
				if mobileHasWebRTC && vpsHasWebRTC {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			t.Fatalf("ModeWebRTC in-band bootstrap failed: mobilePeers=%+v vpsPeers=%+v", mobileWebRTC.Peers(), vpsNode.Peers())
		}
		waitWebRTCUp()

		// Confirm encrypted RPC over the negotiated WebRTC DataChannel succeeds.
		var pingResp map[string]any
		via, err := mobileWebRTC.Call(ctx, "vps-us", protocol.MethodPing, nil, &pingResp)
		if err != nil {
			t.Fatalf("WebRTC RPC Ping failed: %v", err)
		}
		if pong, _ := pingResp["pong"].(bool); !pong {
			t.Fatalf("unexpected ping response over WebRTC: %+v (via=%v)", pingResp, via)
		}
	})

	t.Run("via_known_peers_cache", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		sigVPS, closeVPS := signal.NewMemoryBus()
		defer closeVPS()
		sig5G, close5G := signal.NewMemoryBus()
		defer close5G()

		userKey := "aether-webrtc-5g-cache-key-0123456789"
		tmpDir := t.TempDir()

		vpsNode := NewNode(Config{
			NodeID:           "vps-cache-seed",
			UserKey:          userKey,
			PrivateOnly:      true,
			SignalURLs:       []string{sigVPS},
			TransportMode:    "tcp",
			DirectListenAddr: "127.0.0.1:0",
			CanRelay:         true,
			PeerCachePath:    filepath.Join(tmpDir, "vps-cache.json"),
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := vpsNode.Start(ctx); err != nil {
			t.Fatalf("vpsNode.Start: %v", err)
		}
		defer vpsNode.Close()

		vpsAddr := fmt.Sprintf("127.0.0.1:%d", vpsNode.DirectTCPPort())
		cachePath := filepath.Join(tmpDir, "known_peers.json")

		// Seed known_peers.json with valid sealed LeaseSet + vpsAddr while BootstrapAddrs is empty.
		encMeta := vpsNode.sealLeaseSet(leaseSetMeta{
			RealNodeID:  vpsNode.NodeID(),
			DirectAddrs: []string{vpsAddr},
		})
		rawCache, err := json.Marshal([]cachedPeerEndpoint{{
			RouteID:     vpsNode.RouteID(),
			RealNodeID:  vpsNode.NodeID(),
			DirectAddrs: []string{vpsAddr},
			EncMeta:     encMeta,
			UpdatedAt:   time.Now().Unix(),
		}})
		if err != nil {
			t.Fatalf("marshal cache: %v", err)
		}
		if err := os.WriteFile(cachePath, rawCache, 0o600); err != nil {
			t.Fatalf("write known_peers.json: %v", err)
		}

		mobileWebRTC := NewNode(Config{
			NodeID:        "mobile-cache-webrtc",
			UserKey:       userKey,
			PrivateOnly:   true,
			SignalURLs:    []string{sig5G}, // Isolated signaling bus
			TransportMode: string(transport.ModeWebRTC),
			PeerCachePath: cachePath,
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := mobileWebRTC.Start(ctx); err != nil {
			t.Fatalf("mobileWebRTC.Start: %v", err)
		}
		defer mobileWebRTC.Close()

		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range mobileWebRTC.Peers() {
				if p.NodeID == "vps-cache-seed" && p.Direct && p.Transport == "webrtc" {
					return
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("ModeWebRTC known_peers.json in-band bootstrap failed: peers=%+v", mobileWebRTC.Peers())
	})
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestWebRTCInBandICETimeoutDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Mock seed TCP server that completes transport handshake but drops signaling (simulating firewalled UDP/ICE).
	mockSrv, err := transport.Listen("127.0.0.1:0", "", "vps-firewalled", transport.ModeTCP, func(_ string, c transport.FrameConn) {
		go func() {
			defer c.Close()
			for {
				if _, rerr := c.ReadFrame(); rerr != nil {
					return
				}
			}
		}()
	})
	if err != nil {
		t.Fatalf("mockSrv listen: %v", err)
	}
	defer mockSrv.Close()

	seedAddr := fmt.Sprintf("127.0.0.1:%d", mockSrv.TCPPort())
	sig5G, close5G := signal.NewMemoryBus()
	defer close5G()

	mobileWebRTC := NewNode(Config{
		NodeID:        "mobile-ice-diag",
		UserKey:       "aether-ice-diag-key-0123456789abcdef",
		PrivateOnly:   true,
		SignalURLs:    []string{sig5G},
		TransportMode: string(transport.ModeWebRTC),
	}, p2p.ICEOptions{DisableSTUN: true})
	mockSrv.SetLinkKeys(mobileWebRTC.collectStealthLinkKeys())
	if err := mobileWebRTC.Start(ctx); err != nil {
		t.Fatalf("mobileWebRTC.Start: %v", err)
	}
	defer mobileWebRTC.Close()

	var logBuf syncLogBuffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	dialCtx, dialCancel := context.WithTimeout(ctx, 600*time.Millisecond)
	defer dialCancel()
	start := time.Now()
	_, derr := mobileWebRTC.DialDirectBootstrap(dialCtx, seedAddr)
	elapsed := time.Since(start)
	if derr == nil {
		t.Fatalf("expected WebRTC ICE timeout error when remote never answers")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected fast ICE timeout diagnostics, took %v", elapsed)
	}

	errText := derr.Error()
	logText := logBuf.String()
	for _, token := range []string{"ice_state=", "local_types=[", "remote_types=["} {
		if !strings.Contains(errText, token) || !strings.Contains(logText, token) {
			t.Fatalf("expected diagnostic token %q in both err=%q and log=%q", token, errText, logText)
		}
	}

	mobileWebRTC.mu.RLock()
	_, hasNeighbor := mobileWebRTC.neighbors["vps-firewalled"]
	mobileWebRTC.mu.RUnlock()
	if hasNeighbor {
		t.Fatalf("temporary TCP bootstrap link must not remain registered as a neighbor in ModeWebRTC")
	}

	if mobileWebRTC.shouldDialWebRTCSeed(seedAddr) {
		t.Fatalf("expected WebRTC seed backoff to engage after ICE timeout")
	}
	mobileWebRTC.OnNetworkChanged("")
	if !mobileWebRTC.shouldDialWebRTCSeed(seedAddr) {
		t.Fatalf("expected OnNetworkChanged to reset WebRTC seed backoff")
	}
}
