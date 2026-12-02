package mesh_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
)

func TestDirectBootstrapWithoutSignaling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Create TWO completely isolated memory signaling buses to simulate a 5G
	// cellular network where UDP DHT cannot reach the public VPS at all.
	sigVPS, closeVPS := signal.NewMemoryBus()
	defer closeVPS()
	sig5G, close5G := signal.NewMemoryBus()
	defer close5G()

	userKey := "aether-5g-bootstrap-key-0123456789abcdef"
	tmpDir := t.TempDir()

	vpsNode := mesh.NewNode(mesh.Config{
		NodeID:           "vps-us",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigVPS},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "vps-cache.json"),
	}, p2p.ICEOptions{})
	if err := vpsNode.Start(ctx); err != nil {
		t.Fatalf("vpsNode.Start: %v", err)
	}
	defer vpsNode.Close()

	vpsPort := vpsNode.DirectTCPPort()
	if vpsPort <= 0 {
		t.Fatalf("expected vpsNode TCP port > 0")
	}
	vpsAddr := fmt.Sprintf("127.0.0.1:%d", vpsPort)

	mobile5G := mesh.NewNode(mesh.Config{
		NodeID:           "xiaomi-5g",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sig5G},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{vpsAddr},
		PeerCachePath:    filepath.Join(tmpDir, "mobile-cache.json"),
	}, p2p.ICEOptions{})
	if err := mobile5G.Start(ctx); err != nil {
		t.Fatalf("mobile5G.Start: %v", err)
	}
	defer mobile5G.Close()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var mobileSeesVPS, vpsSeesMobile bool
		for _, p := range mobile5G.Peers() {
			if p.NodeID == "vps-us" && p.Direct {
				mobileSeesVPS = true
			}
		}
		for _, p := range vpsNode.Peers() {
			if p.NodeID == "xiaomi-5g" && p.Direct {
				vpsSeesMobile = true
			}
		}
		if mobileSeesVPS && vpsSeesMobile {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("5G direct bootstrap failed: mobilePeers=%+v vpsPeers=%+v", mobile5G.Peers(), vpsNode.Peers())
}
