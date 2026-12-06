package mesh

import (
	"testing"

	"aethermesh/internal/p2p"
)

func TestBuildAdjacencyRespectsCanRelayAndDirection(t *testing.T) {
	n := NewNode(Config{
		NodeID:   "mac-neo",
		CanRelay: true,
	}, p2p.ICEOptions{})

	n.mu.Lock()
	n.neighbors["xiaomi"] = &neighborLink{}
	n.neighbors["vps-us"] = &neighborLink{}
	n.peers["xiaomi"] = &peerRecord{
		canRelay:  false,
		neighbors: []string{"mac-neo", "win-pc", "vps-us"},
	}
	n.peers["vps-us"] = &peerRecord{
		canRelay:  true,
		neighbors: []string{"mac-neo", "xiaomi", "win-pc"},
	}
	// win-pc has canRelay=true and lists xiaomi as neighbor, which previously
	// caused buildAdjacencyLocked to add a reverse xiaomi -> win-pc edge even
	// though xiaomi has canRelay=false.
	n.peers["win-pc"] = &peerRecord{
		canRelay:  true,
		neighbors: []string{"xiaomi", "vps-us"},
	}

	adj := n.buildAdjacencyLocked()
	n.mu.Unlock()

	route := bfsRoute(adj, "mac-neo", "win-pc")
	if len(route) != 3 || route[1] != "vps-us" || route[2] != "win-pc" {
		t.Fatalf("expected route via vps-us (skipping non-relaying xiaomi), got %v (adj=%v)", route, adj)
	}

	// Non-relaying peer must still be reachable directly as a destination.
	directRoute := bfsRoute(adj, "mac-neo", "xiaomi")
	if len(directRoute) != 2 || directRoute[1] != "xiaomi" {
		t.Fatalf("expected direct route to non-relaying xiaomi, got %v", directRoute)
	}

	// If xiaomi enables canRelay=true but does NOT list win-pc in its own live
	// neighbors (e.g. after restart), win-pc's stale neighbor list must NOT
	// create a fake xiaomi -> win-pc forwarding edge.
	n.mu.Lock()
	n.peers["xiaomi"].canRelay = true
	n.peers["xiaomi"].neighbors = []string{"mac-neo", "vps-us"}
	adj2 := n.buildAdjacencyLocked()
	n.mu.Unlock()

	route2 := bfsRoute(adj2, "mac-neo", "win-pc")
	if len(route2) != 3 || route2[1] != "vps-us" || route2[2] != "win-pc" {
		t.Fatalf("expected stale reverse edge from win-pc to be ignored, got %v (adj=%v)", route2, adj2)
	}
}
