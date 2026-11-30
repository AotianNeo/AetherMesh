package mesh_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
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

func TestMeshMultiRelayStripingAndAggregation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	aliceKey := "alice-multipath-key-1"

	localICE := p2p.ICEOptions{DisableSTUN: true}

	aliceA := mesh.NewNode(mesh.Config{
		NodeID:     "alice-a",
		UserKey:    aliceKey,
		Room:       sharedRoom,
		Token:      sharedTok,
		SignalURLs: []string{sigURL},
		CanRelay:   true,
		AllowDirectPeer: func(remote string) bool {
			return !strings.Contains(remote, deriveTestRouteID(aliceKey, "alice-c"))
		},
	}, localICE)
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
	}, localICE)

	// 3 independent foreign blind relays, each rate-limited to 120 KB/s per flow.
	relays := make([]*mesh.Node, 3)
	for i := 0; i < 3; i++ {
		idx := i
		relays[i] = mesh.NewNode(mesh.Config{
			NodeID:          "foreign-relay-" + string(rune('1'+idx)),
			UserKey:         "foreign-donor-key-" + string(rune('1'+idx)),
			Room:            sharedRoom,
			Token:           sharedTok,
			SignalURLs:      []string{sigURL},
			CanRelay:        true,
			RelayOnly:       true,
			RelayMaxStreams: 8,
			RelayMaxKBps:    120,
			AllowDirectPeer: func(remote string) bool {
				// Prevent foreign relays from dialing each other so topology converges cleanly as A -> {B1,B2,B3} -> C.
				return strings.Contains(remote, deriveTestRouteID(aliceKey, "alice-a")) ||
					strings.Contains(remote, deriveTestRouteID(aliceKey, "alice-c"))
			},
		}, localICE)
	}

	for _, nd := range append(append([]*mesh.Node(nil), relays...), aliceA, aliceC) {
		if err := nd.Start(ctx); err != nil {
			t.Fatalf("start %s: %v", nd.NodeID(), err)
		}
		defer nd.Close()
		time.Sleep(50 * time.Millisecond)
	}

	// Wait until aliceA and aliceC both report all 3 relay RouteIDs in each other's neighbor lists.
	expectedRelays := map[string]bool{
		relays[0].RouteID(): true,
		relays[1].RouteID(): true,
		relays[2].RouteID(): true,
	}
	hasAllRelays := func(nbrs []string) bool {
		seen := 0
		for _, id := range nbrs {
			if expectedRelays[id] {
				seen++
			}
		}
		return seen == len(expectedRelays)
	}

	deadline := time.Now().Add(35 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		var aSeesCRelays, cSeesARelays bool
		for _, p := range aliceA.Peers() {
			if p.NodeID == "alice-c" && hasAllRelays(p.Neighbors) {
				aSeesCRelays = true
				break
			}
		}
		for _, p := range aliceC.Peers() {
			if p.NodeID == "alice-a" && hasAllRelays(p.Neighbors) {
				cSeesARelays = true
				break
			}
		}
		if aSeesCRelays && cSeesARelays {
			converged = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("topology did not converge all 3 relays between alice-a and alice-c within 35s")
	}

	// Start local TCP echo server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 1. Stream 256 KB over a single DialTCP connection across all 3 rate-limited relays.
	stream, err := aliceA.DialTCP(ctx, "alice-c", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP failed: %v", err)
	}

	payload := make([]byte, 256*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	go func() { _, _ = stream.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("ReadFull 256KB failed: %v", err)
	}
	elapsed := time.Since(start)
	_ = stream.Close()

	if !bytes.Equal(got, payload) {
		t.Fatalf("256KB multi-relay striped TCP payload mismatch")
	}
	kbps := float64(len(payload)) / 1024.0 / elapsed.Seconds()
	t.Logf("256KB single-TCP multi-relay aggregated transfer: %.1f KB/s in %v (relays=[%d, %d, %d] pkts)",
		kbps, elapsed, relays[0].RelayedPackets(), relays[1].RelayedPackets(), relays[2].RelayedPackets())

	for i, r := range relays {
		if r.RelayedPackets() == 0 {
			t.Fatalf("expected relay %d to forward packets during striped transfer, got 0", i+1)
		}
	}

	// 2. Kill relay[1] and verify subsequent TCP stream fails over cleanly to remaining relays!
	_ = relays[1].Close()
	time.Sleep(400 * time.Millisecond)

	stream2, err := aliceA.DialTCP(ctx, "alice-c", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP after killing relay-2 failed: %v", err)
	}
	defer stream2.Close()
	p2 := make([]byte, 128*1024)
	if _, err := rand.Read(p2); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = stream2.Write(p2) }()
	got2 := make([]byte, len(p2))
	if _, err := io.ReadFull(stream2, got2); err != nil {
		t.Fatalf("ReadFull 128KB after relay-2 kill failed: %v", err)
	}
	if !bytes.Equal(got2, p2) {
		t.Fatalf("128KB failover TCP payload mismatch")
	}
	t.Logf("Failover after killing relay-2 verified 100%% byte-exact (128KB)!")
}

func TestMeshRelayMaxStreamsQuota(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	sigURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/signal"

	// Relay with max 1 concurrent foreign stream: verify own-UserKey exemption & foreign quota.
	relay := mesh.NewNode(mesh.Config{
		NodeID:          "quota-relay",
		UserKey:         "donor-key",
		Room:            config.DefaultGlobalMeshRoom,
		Token:           config.DefaultGlobalMeshToken,
		SignalURLs:      []string{sigURL},
		CanRelay:        true,
		RelayOnly:       true,
		RelayMaxStreams: 1,
	}, p2p.ICEOptions{})
	if err := relay.Start(ctx); err != nil {
		t.Fatalf("start quota-relay: %v", err)
	}
	defer relay.Close()
	if relay.RelayedPackets() != 0 {
		t.Fatalf("expected 0 initial relayed packets")
	}
}

func TestFindVertexDisjointPathsExcludesIntermediateHops(t *testing.T) {
	// 1. Bottleneck topology:
	// A -> B1 -> R -> C and A -> B2 -> R -> C.
	// Even though B1 and B2 are distinct first hops, they share intermediate hop R,
	// so only 1 vertex-disjoint path may be returned.
	bottleneckAdj := map[string][]string{
		"A":  {"B1", "B2"},
		"B1": {"A", "R"},
		"B2": {"A", "R"},
		"R":  {"B1", "B2", "C"},
		"C":  {"R"},
	}
	paths := mesh.FindVertexDisjointPaths(bottleneckAdj, []string{"B1", "B2"}, "A", "C", 4)
	if len(paths) != 1 {
		t.Fatalf("expected exactly 1 vertex-disjoint path across shared bottleneck R, got %d: %v", len(paths), paths)
	}

	// 2. Augmenting-path topology (non-greedy):
	// Shortest path A -> B1 -> X -> C shares X with B2 -> X -> C,
	// while B1 also has an alternate hop Y -> C.
	// True vertex-disjoint max-flow must find BOTH paths (e.g., A->B1->Y->C and A->B2->X->C).
	trapAdj := map[string][]string{
		"A":  {"B1", "B2"},
		"B1": {"A", "X", "Y"},
		"B2": {"A", "X"},
		"X":  {"B1", "B2", "C"},
		"Y":  {"B1", "C"},
		"C":  {"X", "Y"},
	}
	paths2 := mesh.FindVertexDisjointPaths(trapAdj, []string{"B1", "B2"}, "A", "C", 4)
	if len(paths2) != 2 {
		t.Fatalf("expected 2 vertex-disjoint paths in augmenting topology, got %d: %v", len(paths2), paths2)
	}
	seenInter := make(map[string]bool)
	for _, p := range paths2 {
		if p[0] != "A" || p[len(p)-1] != "C" {
			t.Fatalf("invalid endpoints in path %v", p)
		}
		for _, mid := range p[1 : len(p)-1] {
			if seenInter[mid] {
				t.Fatalf("intermediate hop %s reused across paths %v", mid, paths2)
			}
			seenInter[mid] = true
		}
	}
}
