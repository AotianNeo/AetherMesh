package mesh

import (
	"context"
	"fmt"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
)

func TestReverseFallbackDirectDial(t *testing.T) {
	origDelay := reverseDirectFallbackDelay
	reverseDirectFallbackDelay = 120 * time.Millisecond
	defer func() { reverseDirectFallbackDelay = origDelay }()

	nodeA := NewNode(Config{
		NodeID:        "a-router",
		TransportMode: string(transport.ModeTCP),
	}, p2p.ICEOptions{})
	nodeA.ctx, nodeA.cancel = context.WithCancel(context.Background())
	defer nodeA.Close()

	srvA, err := transport.Listen("127.0.0.1:0", "", nodeA.cfg.NodeID, transport.ModeTCP, nodeA.handleInboundTransportLink)
	if err != nil {
		t.Fatalf("Listen nodeA: %v", err)
	}
	defer srvA.Close()
	nodeA.directSrv = srvA

	nodeB := NewNode(Config{
		NodeID:        "z-mac",
		TransportMode: string(transport.ModeTCP),
	}, p2p.ICEOptions{})
	nodeB.ctx, nodeB.cancel = context.WithCancel(context.Background())
	defer nodeB.Close()

	nodeA.mu.Lock()
	nodeA.recordPeerMetaLocked(nodeB.cfg.NodeID, "darwin", "arm64", true, true, "", nil)
	nodeA.mu.Unlock()

	addrA := fmt.Sprintf("127.0.0.1:%d", srvA.TCPPort())
	nodeB.handleAnnounce(signal.Message{
		Type:        "announce",
		FromNode:    nodeA.cfg.NodeID,
		OS:          "linux",
		Arch:        "arm64",
		DirectAddrs: []string{addrA},
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		nodeA.mu.RLock()
		_, aHasB := nodeA.neighbors[nodeB.cfg.NodeID]
		nodeA.mu.RUnlock()

		nodeB.mu.RLock()
		_, bHasA := nodeB.neighbors[nodeA.cfg.NodeID]
		nodeB.mu.RUnlock()

		if aHasB && bHasA {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected reverse fallback direct dial between %s and %s to succeed", nodeB.cfg.NodeID, nodeA.cfg.NodeID)
}
