package mesh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
)

func TestStalePreloadedCachePeersHiddenAndPruned(t *testing.T) {
	tmpDir := t.TempDir()
	cachePath := filepath.Join(tmpDir, "known_peers.json")
	userKey := "test-user-key-stale-prune-01"

	// Build valid encrypted LeaseSets for a cold zombie peer, an expired >7d peer, and a live peer.
	zombieNode := NewNode(Config{NodeID: "Xiaomi-bench-zombie", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})
	expiredNode := NewNode(Config{NodeID: "old-expired-node", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})
	liveNode := NewNode(Config{NodeID: "real-live-router", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})

	seal := func(nd *Node, addr string) string {
		meta := leaseSetMeta{
			RealNodeID:  nd.realNodeID,
			OS:          "linux",
			Arch:        "arm64",
			DirectAddrs: []string{addr},
		}
		enc := nd.sealLeaseSet(meta)
		if enc == "" {
			t.Fatalf("sealLeaseSet returned empty")
		}
		return enc
	}

	seedEntries := []cachedPeerEndpoint{
		{
			RouteID:     zombieNode.cfg.NodeID,
			RealNodeID:  zombieNode.realNodeID,
			DirectAddrs: []string{"203.0.113.10:9528"},
			EncMeta:     seal(zombieNode, "203.0.113.10:9528"),
			UpdatedAt:   time.Now().Add(-1 * time.Hour).Unix(),
		},
		{
			RouteID:     expiredNode.cfg.NodeID,
			RealNodeID:  expiredNode.realNodeID,
			DirectAddrs: []string{"203.0.113.11:9528"},
			EncMeta:     seal(expiredNode, "203.0.113.11:9528"),
			UpdatedAt:   time.Now().Add(-10 * 24 * time.Hour).Unix(),
		},
	}
	raw, _ := json.Marshal(seedEntries)
	if err := os.WriteFile(cachePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	viewer := NewNode(Config{
		NodeID:        "viewer-phone",
		UserKey:       userKey,
		PrivateOnly:   true,
		PeerCachePath: cachePath,
	}, p2p.ICEOptions{DisableSTUN: true})

	seeds := viewer.preloadPeerCache()
	// Expired >7d entry must not even be dialed; recent zombie stays as cold dial seed only.
	if len(seeds) != 1 || seeds[0] != "203.0.113.10:9528" {
		t.Fatalf("preloadPeerCache seeds = %v, want [203.0.113.10:9528]", seeds)
	}

	// Cold preloaded zombie must NOT appear in Peers() while unreachable.
	if got := viewer.Peers(); len(got) != 0 {
		t.Fatalf("expected 0 visible peers for cold offline cache seeds, got %+v", got)
	}

	// Record one genuinely live peer and save snapshot; zombie must NOT be re-persisted.
	viewer.mu.Lock()
	liveEnc := seal(liveNode, "198.51.100.20:15436")
	viewer.recordPeerMetaWithHiddenLocked(liveNode.cfg.NodeID, "linux", "arm64", true, true, false, liveEnc, nil)
	viewer.peers[liveNode.cfg.NodeID].directAddrs = []string{"198.51.100.20:15436"}
	viewer.peers[liveNode.cfg.NodeID].lastSeen = time.Now()
	viewer.mu.Unlock()

	if got := viewer.Peers(); len(got) != 1 || got[0].NodeID != "real-live-router" {
		t.Fatalf("expected only real-live-router in Peers(), got %+v", got)
	}

	viewer.savePeerCacheSnapshot()
	savedRaw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var saved []cachedPeerEndpoint
	if err := json.Unmarshal(savedRaw, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 1 || saved[0].RealNodeID != "real-live-router" {
		t.Fatalf("expected only live peer persisted in known_peers.json, got %+v", saved)
	}
}

func TestTopologyOrphanedKnownMetaZombieDropped(t *testing.T) {
	userKey := "test-user-key-topology-zombie-02"
	viewer := NewNode(Config{NodeID: "viewer-mac", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})
	router := NewNode(Config{NodeID: "router-edge", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})
	vps := NewNode(Config{NodeID: "vps-us", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})
	zombie := NewNode(Config{NodeID: "dead-zombie-phone", UserKey: userKey, PrivateOnly: true}, p2p.ICEOptions{DisableSTUN: true})

	seal := func(nd *Node, addr string) string {
		return nd.sealLeaseSet(leaseSetMeta{
			RealNodeID:  nd.realNodeID,
			OS:          "linux",
			Arch:        "arm64",
			DirectAddrs: []string{addr},
		})
	}

	// Simulate an un-upgraded router peer gossiping a reachable 2-hop vps-us
	// alongside an orphaned unreachable zombie inside upd.KnownMeta.
	upd := TopologyUpdate{
		FromNode:  router.cfg.NodeID,
		OS:        "linux",
		Arch:      "arm64",
		CanRelay:  true,
		EncMeta:   seal(router, "198.51.100.20:15436"),
		Neighbors: []string{viewer.cfg.NodeID, vps.cfg.NodeID},
		Known: map[string][]string{
			vps.cfg.NodeID: {router.cfg.NodeID},
		},
		KnownMeta: map[string]string{
			vps.cfg.NodeID:    seal(vps, "203.0.113.10:9528"),
			zombie.cfg.NodeID: seal(zombie, "127.0.0.1:54321"),
		},
	}
	payload, err := json.Marshal(upd)
	if err != nil {
		t.Fatal(err)
	}
	viewer.handleLinkEvent(router.cfg.NodeID, protocol.Envelope{
		Method: protocol.EventMeshTopology,
		Params: payload,
	})

	viewer.mu.RLock()
	_, hasVPS := viewer.peers[vps.cfg.NodeID]
	_, hasZombie := viewer.peers[zombie.cfg.NodeID]
	viewer.mu.RUnlock()

	if !hasVPS {
		t.Fatalf("expected reachable 2-hop peer vps-us to be retained")
	}
	if hasZombie {
		t.Fatalf("expected orphaned zombie %s in upd.KnownMeta to be dropped on sight", zombie.cfg.NodeID)
	}
}
