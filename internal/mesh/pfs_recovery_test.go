package mesh

import (
	"context"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestPFSMismatchAutoRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sigURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	sharedRoom := config.DefaultGlobalMeshRoom
	sharedTok := config.DefaultGlobalMeshToken
	userKey := "pfs-recovery-test-user-key"

	nodeA := NewNode(Config{
		NodeID:           "node-a",
		UserKey:          userKey,
		Room:             sharedRoom,
		Token:            sharedTok,
		SignalURLs:       []string{sigURL},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeB := NewNode(Config{
		NodeID:           "node-b",
		UserKey:          userKey,
		Room:             sharedRoom,
		Token:            sharedTok,
		SignalURLs:       []string{sigURL},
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

	// Wait until nodeA sees nodeB.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		found := false
		for _, p := range nodeA.Peers() {
			if p.NodeID == "node-b" {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	var pingResp map[string]any
	if _, err := nodeA.Call(ctx, "node-b", protocol.MethodPing, nil, &pingResp); err != nil {
		t.Fatalf("initial ping failed: %v", err)
	}
	oldKID := nodeA.PFSKeyID("node-b")
	if oldKID == "" {
		t.Fatalf("expected active PFS key_id on nodeA after initial ping")
	}

	// Simulate lost fin or desynchronized state: wipe nodeB's PFS slot for nodeA
	// while nodeA continues holding oldKID.
	nodeB.pfs.resetPeer(nodeA.RouteID())

	callCtx, callCancel := context.WithTimeout(ctx, 8*time.Second)
	defer callCancel()
	var sysResp protocol.SysInfoResponse
	if _, err := nodeA.Call(callCtx, "node-b", protocol.MethodSysInfo, nil, &sysResp); err != nil {
		t.Fatalf("Call(MethodSysInfo) after PFS desync failed: %v", err)
	}
	if sysResp.Hostname == "" && sysResp.OS == "" {
		t.Fatalf("unexpected empty SysInfoResponse after recovery: %+v", sysResp)
	}
	newKID := nodeA.PFSKeyID("node-b")
	if newKID == "" || newKID == oldKID {
		t.Fatalf("expected rotated PFS key_id after recovery (old=%q, new=%q)", oldKID, newKID)
	}
}
