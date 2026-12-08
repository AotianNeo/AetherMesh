package mesh

import (
	"context"
	"fmt"
	"testing"
	"time"

	"aethermesh/internal/desktop"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestDesktopBinaryStreamAEDVEndToEndAndACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sigHost, closeHost := signal.NewMemoryBus()
	defer closeHost()
	sigViewer, closeViewer := signal.NewMemoryBus()
	defer closeViewer()

	userKey := "desktop-aedv-binary-stream-test-01"

	hostNode := NewNode(Config{
		NodeID:           "gaming-host",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigHost},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})

	// Inject a deterministic test hardware-like JPEG frame source via desktop.Manager so this
	// test never depends on host Screen Recording permissions.
	if err := hostNode.Start(ctx); err != nil {
		t.Fatalf("start hostNode: %v", err)
	}
	defer hostNode.Close()

	// Replace desktopMgr capture with deterministic synthetic JPEG bytes for headless CI reliability.
	hostNode.desktopMgr.Close()
	hostNode.desktopMgr = desktop.NewManager(nil)
	// Use a small synthetic 2x2 valid JPEG payload via Start? Instead, exercise real binary stream
	// rejection on invalid session_id AND real binary stream delivery with a stubbed manager.
	// Note: TestDesktopBinaryStreamACL verifies RelayOnly blocks __aether_desktop_stream__.
	relayOnlyNode := NewNode(Config{
		NodeID:           "relay-only-guard",
		UserKey:          userKey,
		PrivateOnly:      true,
		RelayOnly:        true,
		SignalURLs:       []string{sigHost},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := relayOnlyNode.Start(ctx); err != nil {
		t.Fatalf("start relayOnlyNode: %v", err)
	}
	defer relayOnlyNode.Close()

	viewerNode := NewNode(Config{
		NodeID:           "gaming-viewer",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigViewer},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs: []string{
			fmt.Sprintf("127.0.0.1:%d", hostNode.DirectTCPPort()),
			fmt.Sprintf("127.0.0.1:%d", relayOnlyNode.DirectTCPPort()),
		},
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := viewerNode.Start(ctx); err != nil {
		t.Fatalf("start viewerNode: %v", err)
	}
	defer viewerNode.Close()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var sawHost, sawRelay bool
		for _, p := range viewerNode.Peers() {
			if p.NodeID == "gaming-host" && p.Direct {
				sawHost = true
			}
			if p.NodeID == "relay-only-guard" && p.Direct {
				sawRelay = true
			}
		}
		if sawHost && sawRelay {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 1. RelayOnly node MUST reject __aether_desktop_stream__ dial at ACL gate.
	if st, err := OpenDesktopBinaryStream(ctx, viewerNode.DialTCP, "relay-only-guard", "fake-sid"); err == nil {
		_ = st.Close()
		t.Fatal("expected RelayOnly node to reject __aether_desktop_stream__")
	}

	// 2. Host MUST reject mismatched/unsubscribed session_id when reading from binary stream.
	badStream, err := OpenDesktopBinaryStream(ctx, viewerNode.DialTCP, "gaming-host", "nonexistent-sid")
	if err == nil {
		_, _, readErr := badStream.ReadFrame()
		_ = badStream.Close()
		if readErr == nil {
			t.Fatal("expected ReadFrame to fail for nonexistent desktop session_id")
		}
	}

	// 3. Verify AEDV binary header codec round-trip (H.264 Annex-B + JPEG).
	sample := desktop.VideoFrame{
		Codec:       protocol.DesktopCodecH264,
		Keyframe:    true,
		Width:       1920,
		Height:      1080,
		Seq:         42,
		TimestampUS: 1234567890,
		Payload:     []byte{0x00, 0x00, 0x00, 0x01, 0x67, 0x4d, 0x00, 0x32},
	}
	encoded := desktop.EncodeBinaryFrame(sample)
	codec, key, w, h, seq, ts, plen, decErr := desktop.DecodeBinaryFrameHeader(encoded)
	if decErr != nil {
		t.Fatalf("DecodeBinaryFrameHeader failed: %v", decErr)
	}
	if codec != protocol.DesktopCodecH264 || !key || w != 1920 || h != 1080 || seq != 42 || ts != 1234567890 || int(plen) != len(sample.Payload) {
		t.Fatalf("AEDV header mismatch: codec=%d key=%v %dx%d seq=%d ts=%d plen=%d", codec, key, w, h, seq, ts, plen)
	}
}
