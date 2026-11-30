package mesh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
)

func startMeshTestSignalServer(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"
}

func TestHiddenRelayZeroIPLeakAndInvisibleInPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	sigURL := startMeshTestSignalServer(t)
	sharedKey := "hidden-relay-e2e-test-key"
	room := config.DefaultGlobalMeshRoom
	tok := config.DefaultGlobalMeshToken
	localICE := p2p.ICEOptions{DisableSTUN: true}

	routeA := DeriveRouteID(sharedKey, "peer-a")
	routeB := DeriveRouteID(sharedKey, "peer-b")

	relay := NewNode(Config{
		NodeID:           "relay-hidden",
		UserKey:          sharedKey,
		Room:             room,
		Token:            tok,
		SignalURLs:       []string{sigURL},
		HideRelay:        true,
		TransportMode:    "auto",
		DirectListenAddr: "127.0.0.1:0",
		DirectAddrs:      []string{"203.0.113.99:9528"},
		AllowDirectPeer: func(remote string) bool {
			return remote == routeA || remote == routeB
		},
	}, localICE)

	peerA := NewNode(Config{
		NodeID:     "peer-a",
		UserKey:    sharedKey,
		Room:       room,
		Token:      tok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return remote != routeB
		},
	}, localICE)

	peerB := NewNode(Config{
		NodeID:     "peer-b",
		UserKey:    sharedKey,
		Room:       room,
		Token:      tok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return remote != routeA
		},
	}, localICE)

	for _, nd := range []*Node{relay, peerA, peerB} {
		if err := nd.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", nd.NodeID(), err)
		}
		defer nd.Close()
		time.Sleep(50 * time.Millisecond)
	}

	// 1. Verify HideRelay opens zero inbound ports and advertises zero direct addresses.
	if relay.directSrv != nil {
		t.Fatalf("expected HideRelay directSrv to be nil (zero inbound ports), got %v", relay.directSrv)
	}
	if addrs, vport := relay.collectAdvertisedDirectAddrs(); len(addrs) != 0 || vport != 0 {
		t.Fatalf("expected HideRelay advertised addrs/port to be empty, got %v / %d", addrs, vport)
	}
	if !relay.markRelayPacketSeen("pkt-loop-check") {
		t.Fatal("expected first markRelayPacketSeen to return true")
	}
	if relay.markRelayPacketSeen("pkt-loop-check") {
		t.Fatal("expected duplicate markRelayPacketSeen within 60s to return false")
	}

	// 2. Wait for A <-> R <-> B multi-hop convergence and verify PeerInfo sanitization.
	var peerBInfo PeerInfo
	var peerAInfo PeerInfo
	deadline := time.Now().Add(25 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		var sawB, sawA bool
		for _, p := range peerA.Peers() {
			if p.NodeID == relay.NodeID() || p.NodeID == relay.RouteID() {
				t.Fatalf("hidden relay %s/%s leaked into peerA.Peers()", relay.NodeID(), relay.RouteID())
			}
			if p.NodeID == "peer-b" && p.Hops == 2 {
				peerBInfo = p
				sawB = true
			}
		}
		for _, p := range peerB.Peers() {
			if p.NodeID == relay.NodeID() || p.NodeID == relay.RouteID() {
				t.Fatalf("hidden relay %s/%s leaked into peerB.Peers()", relay.NodeID(), relay.RouteID())
			}
			if p.NodeID == "peer-a" && p.Hops == 2 {
				peerAInfo = p
				sawA = true
			}
		}
		if sawB && sawA {
			converged = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("A <-> hidden-relay <-> B did not converge within 25s (A peers=%+v, B peers=%+v)", peerA.Peers(), peerB.Peers())
	}

	if peerBInfo.NextHop != "hidden-relay" {
		t.Fatalf("expected peerB NextHop=\"hidden-relay\", got %q", peerBInfo.NextHop)
	}
	if len(peerBInfo.Route) != 3 || peerBInfo.Route[1] != "hidden-relay" {
		t.Fatalf("expected peerB Route=[peer-a, hidden-relay, peer-b], got %v", peerBInfo.Route)
	}
	if peerAInfo.NextHop != "hidden-relay" {
		t.Fatalf("expected peerA NextHop=\"hidden-relay\", got %q", peerAInfo.NextHop)
	}
	if len(peerAInfo.Route) != 3 || peerAInfo.Route[1] != "hidden-relay" {
		t.Fatalf("expected peerA Route=[peer-b, hidden-relay, peer-a], got %v", peerAInfo.Route)
	}

	// 3. Forward multi-hop Ping through R and verify R did not append itself to pkt.Via.
	var pong map[string]any
	via, err := peerA.Call(ctx, "peer-b", protocol.MethodPing, nil, &pong)
	if err != nil {
		t.Fatalf("multi-hop ping A -> R -> B failed: %v", err)
	}
	if ok, _ := pong["pong"].(bool); !ok {
		t.Fatalf("unexpected ping response: %+v", pong)
	}
	for _, hop := range via {
		if hop == relay.RouteID() || hop == relay.NodeID() {
			t.Fatalf("hidden relay leaked itself into packet Via path: %v", via)
		}
	}

	// 4. Verify HideRelay rejects local exec RPCs (RelayOnly enforced).
	_, err = peerA.Call(ctx, relay.RouteID(), protocol.MethodExec, protocol.ExecRequest{
		Command: "echo should-fail",
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "relay-only") {
		t.Fatalf("expected relay-only exec rejection from hidden relay, got: %v", err)
	}
}

func TestStealthLinkEndToEndMesh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sigURL := startMeshTestSignalServer(t)
	sharedKey := "stealth-link-shared-user-key"
	room := config.DefaultGlobalMeshRoom
	tok := config.DefaultGlobalMeshToken
	localICE := p2p.ICEOptions{DisableSTUN: true}

	peerA := NewNode(Config{
		NodeID:           "stealth-a",
		UserKey:          sharedKey,
		Room:             room,
		Token:            tok,
		SignalURLs:       []string{sigURL},
		StealthLink:      true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, localICE)

	peerB := NewNode(Config{
		NodeID:           "stealth-b",
		UserKey:          sharedKey,
		Room:             room,
		Token:            tok,
		SignalURLs:       []string{sigURL},
		StealthLink:      true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, localICE)

	if err := peerB.Start(ctx); err != nil {
		t.Fatalf("start stealth-b: %v", err)
	}
	defer peerB.Close()
	if peerB.directSrv == nil || peerB.directSrv.TCPPort() <= 0 {
		t.Fatalf("expected stealth-b directSrv TCP listener, got %v", peerB.directSrv)
	}

	if err := peerA.Start(ctx); err != nil {
		t.Fatalf("start stealth-a: %v", err)
	}
	defer peerA.Close()

	// Wait for direct encrypted stealth link between stealth-a and stealth-b.
	deadline := time.Now().Add(15 * time.Second)
	connected := false
	for time.Now().Before(deadline) {
		for _, p := range peerA.Peers() {
			if p.NodeID == "stealth-b" && p.Direct {
				connected = true
				break
			}
		}
		if connected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !connected {
		t.Fatalf("stealth-a and stealth-b did not establish direct stealth link (peers=%+v)", peerA.Peers())
	}

	// Verify active neighbor tunnel uses direct TCP transport rather than WebRTC.
	peerA.mu.RLock()
	link := peerA.neighbors[peerB.RouteID()]
	peerA.mu.RUnlock()
	if link == nil || link.tunnel == nil {
		t.Fatal("missing direct neighbor tunnel on stealth-a")
	}
	if tr := link.tunnel.ConnInfo().Transport; tr != "tcp" {
		t.Fatalf("expected direct transport \"tcp\", got %q", tr)
	}

	// Verify end-to-end encrypted RPC over the stealth link.
	var pong map[string]any
	if _, err := peerA.Call(ctx, "stealth-b", protocol.MethodPing, nil, &pong); err != nil {
		t.Fatalf("stealth link RPC ping failed: %v", err)
	}
	if ok, _ := pong["pong"].(bool); !ok {
		t.Fatalf("unexpected ping response: %+v", pong)
	}

	// Verify an unauthenticated/wrong-key direct probe to stealth-b is rejected.
	listenAddr := peerB.directSrv.TCPPort()
	probeCtx, probeCancel := context.WithTimeout(ctx, 2*time.Second)
	defer probeCancel()
	if _, _, err := transport.DialAuto(probeCtx, "127.0.0.1:"+itoa(listenAddr), "", transport.DialOptions{
		Mode:         transport.ModeTCP,
		LocalRouteID: "rogue-probe",
		LinkKey:      []byte("wrong-stealth-link-key-000000000"),
		Timeout:      1 * time.Second,
	}); err == nil {
		t.Fatal("expected wrong LinkKey direct probe to stealth-b to be rejected")
	}
}

func itoa(n int) string {
	return signalPortString(n)
}

func signalPortString(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestGuardPeersDirectPinning(t *testing.T) {
	nd := NewNode(Config{
		NodeID:     "client-1",
		UserKey:    "guard-test-key",
		GuardPeers: []string{"n-guard11111111", "  n-guard22222222  "},
	}, p2p.ICEOptions{DisableSTUN: true})

	if !nd.canDirectPeer("n-guard11111111") {
		t.Fatal("expected guard peer 1 to be allowed for direct link")
	}
	if !nd.canDirectPeer("n-guard22222222") {
		t.Fatal("expected trimmed guard peer 2 to be allowed for direct link")
	}
	if nd.canDirectPeer("n-exit999999999") {
		t.Fatal("expected non-guard peer to be blocked when GuardPeers is configured")
	}
}
