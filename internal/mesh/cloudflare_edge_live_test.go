//go:build !cloudflare

package mesh

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestCloudflareEdgeLiveRoundTrip(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("AETHER_CF_LIVE_URL"))
	if baseURL == "" {
		t.Skip("set AETHER_CF_LIVE_URL to run live Cloudflare Worker Go-WASM verification")
	}
	edgeIP := strings.TrimSpace(os.Getenv("AETHER_CF_EDGE_IP"))
	suffix := ""
	if edgeIP != "" {
		suffix = "?edge_ip=" + edgeIP
	}
	sigURL := strings.TrimRight(baseURL, "/") + "/signal" + suffix
	meshURL := strings.TrimRight(baseURL, "/") + "/mesh" + suffix

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	room := fmt.Sprintf("cf-live-%d", time.Now().UnixNano())
	tok := "live-verify-token-99999"

	c1, err := signal.Connect(ctx, signal.Options{URL: sigURL, Room: room, Token: tok})
	if err != nil {
		t.Fatalf("signal c1 connect: %v", err)
	}
	defer c1.Close()
	c2, err := signal.Connect(ctx, signal.Options{URL: sigURL, Room: room, Token: tok})
	if err != nil {
		t.Fatalf("signal c2 connect: %v", err)
	}
	defer c2.Close()

	if err := c1.Send(ctx, signal.Message{Role: "mesh", FromNode: "peer-a", Type: "announce", OS: "darwin"}); err != nil {
		t.Fatalf("signal send: %v", err)
	}
	select {
	case msg := <-c2.Receive():
		t.Logf("LIVE_SIGNAL_OK: from=%s type=%s os=%s", msg.FromNode, msg.Type, msg.OS)
	case <-time.After(6 * time.Second):
		t.Fatalf("signal receive timed out")
	}

	// 1. Multi-hop blind relay test: peer A & peer B use an isolated E2E room/token unknown to cf-edge,
	// proving cf-edge forwards encrypted end-to-end packets without decrypting them.
	nA := NewNode(Config{
		NodeID:          "live-peer-a",
		Room:            room,
		Token:           tok,
		SignalURLs:      []string{sigURL},
		EdgeRelayURLs:   []string{meshURL},
		CanRelay:        true,
		TransportMode:   "webrtc",
		AllowDirectPeer: func(string) bool { return false },
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nA.Start(ctx); err != nil {
		t.Fatalf("nA.Start: %v", err)
	}
	defer nA.Close()

	nB := NewNode(Config{
		NodeID:          "live-peer-b",
		Room:            room,
		Token:           tok,
		SignalURLs:      []string{sigURL},
		EdgeRelayURLs:   []string{meshURL},
		CanRelay:        true,
		TransportMode:   "webrtc",
		AllowDirectPeer: func(string) bool { return false },
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nB.Start(ctx); err != nil {
		t.Fatalf("nB.Start: %v", err)
	}
	defer nB.Close()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		peers := nA.Peers()
		var hasB bool
		for _, p := range peers {
			if p.NodeID == "live-peer-b" && p.Hops == 2 {
				hasB = true
			}
		}
		if hasB {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}

	for _, p := range nA.Peers() {
		t.Logf("NA_PEER: id=%s direct=%v hops=%d next=%s route=%v os=%s arch=%s",
			p.NodeID, p.Direct, p.Hops, p.NextHop, p.Route, p.OS, p.Arch)
	}

	var pong map[string]any
	routeRelay, err := nA.Call(ctx, "live-peer-b", protocol.MethodPing, map[string]any{"msg": "hello-cf"}, &pong)
	if err != nil {
		t.Fatalf("multi-hop relay ping via cf-edge failed: %v", err)
	}
	t.Logf("LIVE_CF_WASM_MULTI_HOP_RELAY_OK: route=%v pong=%v", routeRelay, pong)

	// 2. Direct RPC to Go-WASM cf-edge node using the edge's own room/token credentials.
	nEdgeClient := NewNode(Config{
		NodeID:        "live-edge-rpc-client",
		Room:          "cf-edge-mesh",
		Token:         "cf-edge-token",
		SignalURLs:    []string{sigURL},
		EdgeRelayURLs: []string{meshURL},
		TransportMode: "webrtc",
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nEdgeClient.Start(ctx); err != nil {
		t.Fatalf("nEdgeClient.Start: %v", err)
	}
	defer nEdgeClient.Close()

	edgeDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(edgeDeadline) {
		found := false
		for _, p := range nEdgeClient.Peers() {
			if p.NodeID == "cf-edge" && p.Direct {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	var sysInfo protocol.SysInfoResponse
	routeEdge, err := nEdgeClient.Call(ctx, "cf-edge", protocol.MethodSysInfo, nil, &sysInfo)
	if err != nil {
		t.Fatalf("cf-edge sysinfo failed: %v", err)
	}
	if sysInfo.OS != "cloudflare-workers" || sysInfo.Arch != "wasm" {
		t.Fatalf("unexpected cf-edge sysinfo: %+v", sysInfo)
	}
	t.Logf("LIVE_CF_WASM_SYSINFO_OK: route=%v hostname=%s os=%s arch=%s",
		routeEdge, sysInfo.Hostname, sysInfo.OS, sysInfo.Arch)
}
