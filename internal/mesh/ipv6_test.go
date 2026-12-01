package mesh

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/transport"
)

func TestFilterAdvertisedInterfaceIPsIncludesGlobalIPv6AndExcludesOverlay(t *testing.T) {
	rawAddrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
		&net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		&net.IPNet{IP: net.ParseIP("10.24.10.5"), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.ParseIP("fe80::1234"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("192.168.1.170"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2409:892c:648:cda3::100"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("fd12:3456:789a::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("1.2.3.4"), Mask: net.CIDRMask(32, 32)},
	}

	got := filterAdvertisedInterfaceIPs(rawAddrs, 9528)
	want := []string{
		"1.2.3.4:9528",
		"[2409:892c:648:cda3::100]:9528",
		"192.168.1.170:9528",
		"[fd12:3456:789a::1]:9528",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterAdvertisedInterfaceIPs = %v, want %v", got, want)
	}
}

func TestDialDirectNeighborIPv6HappyEyeballs(t *testing.T) {
	accepted := make(chan string, 1)
	srv, err := transport.Listen("[::1]:0", "", "peer-v6-target", transport.ModeAuto, func(remoteID string, c transport.FrameConn) {
		accepted <- remoteID
		_ = c.Close()
	})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in test environment: %v", err)
	}
	defer srv.Close()

	v6Target := fmt.Sprintf("[::1]:%d", srv.TCPPort())
	n := NewNode(Config{
		NodeID:        "peer-v6-caller",
		TransportMode: "auto",
	}, p2p.ICEOptions{DisableSTUN: true})

	n.mu.Lock()
	n.peers["peer-v6-target"] = &peerRecord{
		nodeID: "peer-v6-target",
		// Put an unreachable IPv4 ahead of IPv6 to verify concurrent Happy-Eyeballs racing.
		directAddrs:   []string{"192.0.2.1:1", v6Target},
		visionTCPPort: 44444,
	}
	n.mu.Unlock()

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	tun, err := n.dialDirectNeighbor(ctx, "peer-v6-target")
	if err != nil {
		t.Fatalf("dialDirectNeighbor over IPv6 failed: %v", err)
	}
	defer tun.Close()

	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("expected Happy-Eyeballs IPv6 dial <1.5s even with dead IPv4 first, took %v", elapsed)
	}
	if info := tun.ConnInfo(); !info.DirectP2P || info.Transport != "tcp" {
		t.Fatalf("unexpected tunnel ConnInfo: %+v", info)
	}
	select {
	case gotID := <-accepted:
		if gotID != "peer-v6-caller" {
			t.Fatalf("expected peer-v6-caller, got %q", gotID)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("timed out waiting for inbound IPv6 accept")
	}
}
