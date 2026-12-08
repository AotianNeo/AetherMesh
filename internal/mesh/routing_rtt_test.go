package mesh

import (
	"context"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
)

func TestRTTWeightedShortestPathPrefersLANRelayOverTransPacific(t *testing.T) {
	// NodeID "a-vps-us" sorts alphabetically BEFORE "z-router-lan",
	// so unweighted BFS would have picked the 466ms trans-Pacific relay!
	adj := map[string][]string{
		"mac":          {"a-vps-us", "z-router-lan"},
		"a-vps-us":     {"mac", "win-pc"},
		"z-router-lan": {"mac", "win-pc"},
		"win-pc":       {"a-vps-us", "z-router-lan"},
	}
	weights := map[string]map[string]int{
		"mac": {
			"a-vps-us":     233,
			"z-router-lan": 1,
		},
		"a-vps-us": {
			"mac":    233,
			"win-pc": 233,
		},
		"z-router-lan": {
			"mac":    1,
			"win-pc": 1,
		},
	}

	best := FindShortestRouteWeighted(adj, weights, "mac", "win-pc")
	if len(best.Path) != 3 || best.Path[1] != "z-router-lan" || best.Path[2] != "win-pc" {
		t.Fatalf("expected LAN relay z-router-lan, got %+v", best)
	}
	if best.EstRTTMS != 2 || !best.HasFullRTT {
		t.Fatalf("expected EstRTTMS=2 HasFullRTT=true, got %+v", best)
	}

	// Vertex-disjoint multipath must rank z-router-lan first and exclude a-vps-us from striping
	// (keeping a-vps-us strictly as a failover backup).
	routes := FindVertexDisjointPathsWeighted(adj, weights, []string{"a-vps-us", "z-router-lan"}, "mac", "win-pc", 4)
	if len(routes) != 2 {
		t.Fatalf("expected 2 vertex-disjoint routes (LAN primary + VPS failover), got %+v", routes)
	}
	if routes[0].Path[1] != "z-router-lan" || routes[1].Path[1] != "a-vps-us" {
		t.Fatalf("unexpected route order: %+v", routes)
	}
	if stripeN := selectStripingCount(routes); stripeN != 1 {
		t.Fatalf("expected stripeCount=1 to isolate 2ms LAN from 466ms VPS, got %d", stripeN)
	}
}

func TestRTTWeightedStripingAllowsSimilarLatencyRelays(t *testing.T) {
	adj := map[string][]string{
		"A":  {"R1", "R2", "R3", "R4"},
		"R1": {"A", "C"},
		"R2": {"A", "C"},
		"R3": {"A", "C"},
		"R4": {"A", "C"},
	}
	weights := map[string]map[string]int{
		"A":  {"R1": 10, "R2": 14, "R3": 18, "R4": 240},
		"R1": {"C": 10},
		"R2": {"C": 14},
		"R3": {"C": 18},
		"R4": {"C": 240},
	}
	routes := FindVertexDisjointPathsWeighted(adj, weights, []string{"R1", "R2", "R3", "R4"}, "A", "C", 4)
	if len(routes) != 4 {
		t.Fatalf("expected 4 disjoint routes, got %d", len(routes))
	}
	if stripeN := selectStripingCount(routes); stripeN != 3 {
		t.Fatalf("expected R1/R2/R3 (20/28/36ms) to stripe together while excluding 480ms R4, got stripeN=%d routes=%+v", stripeN, routes)
	}
}

func TestRTTWeightedDirectLinkYieldsOnlyToFullyMeasuredFasterRelay(t *testing.T) {
	adj := map[string][]string{
		"A":         {"B", "hk-fast", "legacy-un"},
		"hk-fast":   {"A", "B"},
		"legacy-un": {"A", "B"},
	}

	// Case 1: Mixed-version safety — direct A->B is measured 233ms, legacy-un has NO RTT measurements.
	// Legacy unmeasured relay must NOT falsely undercut the measured 233ms direct link!
	mixedWeights := map[string]map[string]int{
		"A": {"B": 233},
	}
	bestMixed := FindShortestRouteWeighted(adj, mixedWeights, "A", "B")
	if len(bestMixed.Path) != 2 || bestMixed.Path[1] != "B" {
		t.Fatalf("mixed-version unmeasured relay must not override measured direct link, got %+v", bestMixed)
	}
	routesMixed := FindVertexDisjointPathsWeighted(adj, mixedWeights, []string{"B", "legacy-un"}, "A", "B", 4)
	if len(routesMixed) < 1 || len(routesMixed[0].Path) != 2 {
		t.Fatalf("expected direct link at index 0 in mixed-version graph, got %+v", routesMixed)
	}

	// Case 2: Congested direct link (320ms) vs fully measured fast HK relay (25ms + 25ms = 50ms).
	// Relay cost = (25+5)+10+(25+5)=70 << direct cost = 325 -> HK relay must win cleanly!
	fullWeights := map[string]map[string]int{
		"A":       {"B": 320, "hk-fast": 25},
		"hk-fast": {"A": 25, "B": 25},
	}
	bestFast := FindShortestRouteWeighted(adj, fullWeights, "A", "B")
	if len(bestFast.Path) != 3 || bestFast.Path[1] != "hk-fast" || bestFast.Path[2] != "B" {
		t.Fatalf("expected measured 50ms HK relay to beat 320ms direct link, got %+v", bestFast)
	}
	routesFast := FindVertexDisjointPathsWeighted(adj, fullWeights, []string{"B", "hk-fast"}, "A", "B", 4)
	if len(routesFast) != 2 || routesFast[0].Path[1] != "hk-fast" || len(routesFast[1].Path) != 2 {
		t.Fatalf("expected [hk-fast primary, direct failover], got %+v", routesFast)
	}
	if stripeN := selectStripingCount(routesFast); stripeN != 1 {
		t.Fatalf("expected stripeCount=1 (do not stripe fast relay with 320ms direct), got %d", stripeN)
	}

	// Case 3: Direct link (40ms) vs slightly faster relay (18+18=36ms) within hysteresis margin.
	// Direct cost = 45 < relay cost = (18+5)+10+(18+5)=56 -> stays direct, no flapping!
	closeWeights := map[string]map[string]int{
		"A":       {"B": 40, "hk-fast": 18},
		"hk-fast": {"A": 18, "B": 18},
	}
	bestClose := FindShortestRouteWeighted(adj, closeWeights, "A", "B")
	if len(bestClose.Path) != 2 || bestClose.Path[1] != "B" {
		t.Fatalf("expected direct link to stay primary within hysteresis margin, got %+v", bestClose)
	}
}

func TestLiveMeshPingPongRTTAndTopologyPropagation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sigURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	nodeA := NewNode(Config{
		NodeID:           "rtt-node-a",
		Room:             "rtt-test-room",
		Token:            "rtt-test-token",
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeB := NewNode(Config{
		NodeID:           "rtt-node-b",
		Room:             "rtt-test-room",
		Token:            "rtt-test-token",
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var aRTT, bRTT int
		for _, p := range nodeA.Peers() {
			if p.NodeID == "rtt-node-b" && p.Direct {
				aRTT = p.RTTMS
			}
		}
		for _, p := range nodeB.Peers() {
			if p.NodeID == "rtt-node-a" && p.Direct {
				bRTT = p.RTTMS
			}
		}
		if aRTT > 0 && bRTT > 0 {
			t.Logf("Live EWMA mesh_ping/pong converged: A->B=%dms B->A=%dms", aRTT, bRTT)
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("expected live mesh_ping/pong RTTMS > 0 on both peers, got A=%+v B=%+v", nodeA.Peers(), nodeB.Peers())
}
