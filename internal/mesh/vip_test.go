package mesh_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
)

func TestVirtualIPDerivationAndMeshIPTunnel(t *testing.T) {
	vip1 := mesh.DeriveVirtualIP("my-key", "mac-neo")
	vip2 := mesh.DeriveVirtualIP("my-key", "home-router")
	if vip1.String() != mesh.DeriveVirtualIP("my-key", "mac-neo").String() {
		t.Fatalf("expected deterministic virtual IP")
	}
	if !strings.HasPrefix(vip1.String(), "10.24.") || !strings.HasPrefix(vip2.String(), "10.24.") {
		t.Fatalf("expected 10.24.x.y virtual IPs, got %s, %s", vip1, vip2)
	}
	_, reservedNet, _ := net.ParseCIDR("198.18.0.0/15")
	if reservedNet.Contains(vip1) || reservedNet.Contains(vip2) {
		t.Fatalf("virtual IP must never overlap 198.18.0.0/15")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	aliceKey := "alice-l3-tun-key"
	friendKey := "friend-chat-only-key"

	aliceA := mesh.NewNode(mesh.Config{
		NodeID:      "alice-a",
		UserKey:     aliceKey,
		TrustedKeys: map[string]string{friendKey: "chat"},
		Room:        sharedRoom,
		Token:       sharedTok,
		SignalURLs:  []string{sigURL},
		CanRelay:    true,
		AllowDirectPeer: func(remote string) bool {
			return !strings.Contains(remote, deriveTestRouteID(aliceKey, "alice-c"))
		},
	}, p2p.ICEOptions{})
	bobRelay := mesh.NewNode(mesh.Config{
		NodeID:     "bob-relay",
		UserKey:    "bob-foreign-key",
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		RelayOnly:  true,
	}, p2p.ICEOptions{})
	aliceC := mesh.NewNode(mesh.Config{
		NodeID:     "alice-c",
		UserKey:    aliceKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return !strings.Contains(remote, deriveTestRouteID(aliceKey, "alice-a"))
		},
	}, p2p.ICEOptions{})
	friendNode := mesh.NewNode(mesh.Config{
		NodeID:      "friend-node",
		UserKey:     friendKey,
		TrustedKeys: map[string]string{aliceKey: "chat"},
		Room:        sharedRoom,
		Token:       sharedTok,
		SignalURLs:  []string{sigURL},
		CanRelay:    true,
	}, p2p.ICEOptions{})

	for _, nd := range []*mesh.Node{aliceA, bobRelay, aliceC, friendNode} {
		if err := nd.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", nd.NodeID(), err)
		}
		defer nd.Close()
	}

	gotCh := make(chan []byte, 4)
	aliceC.SetIPHandler(func(_ string, pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		gotCh <- cp
	})
	friendBlockedCh := make(chan []byte, 4)
	aliceA.SetIPHandler(func(src string, pkt []byte) {
		if src == friendNode.RouteID() {
			friendBlockedCh <- pkt
		}
	})

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var sawC bool
		for _, p := range aliceA.Peers() {
			if p.NodeID == "alice-c" && strings.HasPrefix(p.VirtualIP, "10.24.") && (p.Direct || len(p.Route) >= 2) {
				sawC = true
				break
			}
		}
		if sawC {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Build a minimal valid 28-byte IPv4 ICMP-shaped packet.
	sampleIP := make([]byte, 28)
	sampleIP[0] = 0x45
	copy(sampleIP[12:16], mesh.DeriveVirtualIP(aliceKey, "alice-a"))
	copy(sampleIP[16:20], mesh.DeriveVirtualIP(aliceKey, "alice-c"))
	copy(sampleIP[20:28], []byte("PINGMESH"))

	if err := aliceA.SendIPPacket(ctx, "alice-c", sampleIP); err != nil {
		t.Fatalf("SendIPPacket failed: %v", err)
	}

	select {
	case got := <-gotCh:
		if !bytes.Equal(got, sampleIP) {
			t.Fatalf("relayed IPv4 packet mismatch")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for blind-relayed IPv4 packet on alice-c")
	}

	// Chat-only friend must NOT be able to inject L3 IP packets.
	_ = friendNode.SendIPPacket(ctx, "alice-a", sampleIP)
	select {
	case <-friendBlockedCh:
		t.Fatalf("chat-only friend should not be allowed to inject L3 IP packets")
	case <-time.After(400 * time.Millisecond):
	}
	t.Logf("10.24.x.y deterministic VIP + blind-relayed L3 IPv4 tunnel + friend isolation verified!")
}

func TestAllocateVirtualIPsCollisionFreeAndOrderIndependent(t *testing.T) {
	const userKey = "collision-test-user-key"

	// Find a deterministic primary-hash collision pair and build a larger set to verify probing.
	seenPrimary := make(map[string]string)
	var collideA, collideB string
	nodeIDs := make([]string, 0, 800)
	for i := 0; i < 800; i++ {
		id := fmt.Sprintf("node-%04d", i)
		nodeIDs = append(nodeIDs, id)
		ip := mesh.DeriveVirtualIP(userKey, id).String()
		if prev, ok := seenPrimary[ip]; ok && collideA == "" {
			collideA = prev
			collideB = id
		} else if !ok {
			seenPrimary[ip] = id
		}
	}
	if collideA == "" || collideB == "" {
		t.Fatalf("expected at least one primary hash collision among 800 node IDs")
	}
	if collideA > collideB {
		collideA, collideB = collideB, collideA
	}

	// Verify colliding pair resolves deterministically with sorted node_id probing.
	pairAlloc := mesh.AllocateVirtualIPs(userKey, []string{collideB, collideA})
	if pairAlloc[collideA].Equal(pairAlloc[collideB]) {
		t.Fatalf("expected distinct VIPs for colliding nodes %s and %s, both got %s", collideA, collideB, pairAlloc[collideA])
	}
	if !pairAlloc[collideA].Equal(mesh.DeriveVirtualIP(userKey, collideA)) {
		t.Fatalf("expected lexicographically smaller node %s to keep primary VIP %s, got %s", collideA, mesh.DeriveVirtualIP(userKey, collideA), pairAlloc[collideA])
	}

	// Verify 800-node allocation has zero collisions and is order-independent.
	_, vipNet, _ := net.ParseCIDR("10.24.0.0/16")
	allocForward := mesh.AllocateVirtualIPStrings(userKey, nodeIDs)
	if len(allocForward) != len(nodeIDs) {
		t.Fatalf("expected %d allocated VIPs, got %d", len(nodeIDs), len(allocForward))
	}
	uniqueIPs := make(map[string]string, len(allocForward))
	for id, vipStr := range allocForward {
		ip := net.ParseIP(vipStr)
		if ip == nil || !vipNet.Contains(ip) {
			t.Fatalf("node %s got invalid VIP %q outside 10.24.0.0/16", id, vipStr)
		}
		if prevID, dup := uniqueIPs[vipStr]; dup {
			t.Fatalf("VIP collision %s between %s and %s", vipStr, prevID, id)
		}
		uniqueIPs[vipStr] = id
	}

	reversed := make([]string, len(nodeIDs))
	for i := range nodeIDs {
		reversed[i] = nodeIDs[len(nodeIDs)-1-i]
	}
	allocReversed := mesh.AllocateVirtualIPStrings(userKey, reversed)
	for _, id := range nodeIDs {
		if allocForward[id] != allocReversed[id] {
			t.Fatalf("allocation not order-independent for %s: forward=%s reversed=%s", id, allocForward[id], allocReversed[id])
		}
	}

	// Verify DeriveVirtualIPWithPeers agrees with AllocateVirtualIPs.
	resolved := mesh.DeriveVirtualIPWithPeers(userKey, collideB, []string{collideA})
	if !resolved.Equal(pairAlloc[collideB]) {
		t.Fatalf("DeriveVirtualIPWithPeers(%s) = %s, want %s", collideB, resolved, pairAlloc[collideB])
	}
}
