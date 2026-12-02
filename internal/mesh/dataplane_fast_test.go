package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
)

type trackedConnStats struct {
	id         int
	clientConn net.Conn
	serverConn net.Conn
	txBytes    atomic.Int64 // client -> server bytes
	rxBytes    atomic.Int64 // server -> client bytes
}

// wireInspectBridge forwards TCP streams transparently between peer A and peer B
// while counting per-connection wire bytes and classifying 0xAE 0x01 binary frames
// vs JSON EventMeshPacket frames.
type wireInspectBridge struct {
	ln           net.Listener
	target       string
	binaryFrames atomic.Int64
	jsonFrames   atomic.Int64
	totalBytes   atomic.Int64

	mu    sync.Mutex
	conns []*trackedConnStats
}

func newWireInspectBridge(t *testing.T, target string) *wireInspectBridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bridge listen: %v", err)
	}
	b := &wireInspectBridge{
		ln:     ln,
		target: target,
	}
	go b.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		b.closeAll()
	})
	return b
}

func (b *wireInspectBridge) Addr() string { return b.ln.Addr().String() }

func (b *wireInspectBridge) ResetCounters() {
	b.binaryFrames.Store(0)
	b.jsonFrames.Store(0)
	b.totalBytes.Store(0)
	b.mu.Lock()
	for _, cs := range b.conns {
		cs.txBytes.Store(0)
		cs.rxBytes.Store(0)
	}
	b.mu.Unlock()
}

func (b *wireInspectBridge) ConnCount() int {
	b.mu.Lock()
	n := len(b.conns)
	b.mu.Unlock()
	return n
}

func (b *wireInspectBridge) CloseConnAt(idx int) error {
	b.mu.Lock()
	var c1, c2 net.Conn
	if idx >= 0 && idx < len(b.conns) {
		c1 = b.conns[idx].clientConn
		c2 = b.conns[idx].serverConn
	}
	b.mu.Unlock()
	if c1 != nil {
		_ = c1.Close()
	}
	if c2 != nil {
		_ = c2.Close()
	}
	return nil
}

func (b *wireInspectBridge) SnapshotConnBytes() []int64 {
	b.mu.Lock()
	out := make([]int64, len(b.conns))
	for i, cs := range b.conns {
		out[i] = cs.txBytes.Load() + cs.rxBytes.Load()
	}
	b.mu.Unlock()
	return out
}

func (b *wireInspectBridge) closeAll() {
	b.mu.Lock()
	list := b.conns
	b.conns = nil
	b.mu.Unlock()
	for _, cs := range list {
		_ = cs.clientConn.Close()
		_ = cs.serverConn.Close()
	}
}

func (b *wireInspectBridge) acceptLoop() {
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		up, err := net.DialTimeout("tcp", b.target, 3*time.Second)
		if err != nil {
			_ = c.Close()
			continue
		}
		b.mu.Lock()
		cs := &trackedConnStats{
			id:         len(b.conns),
			clientConn: c,
			serverConn: up,
		}
		b.conns = append(b.conns, cs)
		b.mu.Unlock()

		go b.pumpInspect(c, up, &cs.txBytes)
		go b.pumpInspect(up, c, &cs.rxBytes)
	}
}

func (b *wireInspectBridge) pumpInspect(src, dst net.Conn, connCounter *atomic.Int64) {
	defer func() {
		_ = src.Close()
		_ = dst.Close()
	}()
	// Each FrameConn message is [4B big-endian length][payload].
	// The first frame on each direction is the stealth handshake frame; subsequent frames
	// carry RPCChannel messages (either 0xAE 0x01 binary or 16B header + JSON).
	var hdr [4]byte
	frameIdx := 0
	for {
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n > transport.MaxFrameBytes {
			return
		}
		payload := make([]byte, n)
		if n > 0 {
			if _, err := io.ReadFull(src, payload); err != nil {
				return
			}
		}
		if _, err := dst.Write(hdr[:]); err != nil {
			return
		}
		if n > 0 {
			if _, err := dst.Write(payload); err != nil {
				return
			}
		}
		wireLen := int64(4 + n)
		b.totalBytes.Add(wireLen)
		connCounter.Add(wireLen)
		if frameIdx > 0 {
			if protocol.IsBinaryFrame(payload) {
				b.binaryFrames.Add(1)
			} else if len(payload) > 16 && payload[16] == '{' {
				b.jsonFrames.Add(1)
			} else if len(payload) > 0 && payload[0] == '{' {
				b.jsonFrames.Add(1)
			}
		}
		frameIdx++
	}
}

func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func waitPeerBinaryAndPFS(t *testing.T, a, b *Node, wantBinary bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		aDirect := false
		bDirect := false
		for _, p := range a.Peers() {
			if p.NodeID == b.NodeID() && p.Direct {
				aDirect = true
			}
		}
		for _, p := range b.Peers() {
			if p.NodeID == a.NodeID() && p.Direct {
				bDirect = true
			}
		}
		pfsOK := a.PFSKeyID(b.NodeID()) != "" && a.PFSKeyID(b.NodeID()) == b.PFSKeyID(a.NodeID())
		binOK := a.canSendBinaryPath(b.RouteID()) == wantBinary && b.canSendBinaryPath(a.RouteID()) == wantBinary
		if aDirect && bDirect && pfsOK && binOK {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("peers %s <-> %s failed to converge (wantBinary=%v pfsA=%q pfsB=%q binA=%v binB=%v)",
		a.NodeID(), b.NodeID(), wantBinary, a.PFSKeyID(b.NodeID()), b.PFSKeyID(a.NodeID()),
		a.canSendBinaryPath(b.RouteID()), b.canSendBinaryPath(a.RouteID()))
}

func TestBinaryFastPathInteroperability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	echoLn := startEchoServer(t)
	tmpDir := t.TempDir()
	userKey := "aether-binary-fastpath-interop-key-2026"

	const payloadSize = 256 * 1024 // 256 KiB
	payload := make([]byte, payloadSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)

	// 1. Upgraded <-> Upgraded pair: verify zero-Base64 0xAE 0x01 binary frames and measure wire bytes.
	sigA, closeA := signal.NewMemoryBus()
	defer closeA()
	sigB, closeB := signal.NewMemoryBus()
	defer closeB()

	nodeB := NewNode(Config{
		NodeID:           "bin-srv",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigB},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "b-cache.json"),
	}, p2p.ICEOptions{})
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("nodeB.Start: %v", err)
	}
	defer nodeB.Close()

	bridgeFast := newWireInspectBridge(t, fmt.Sprintf("127.0.0.1:%d", nodeB.DirectTCPPort()))

	nodeA := NewNode(Config{
		NodeID:           "bin-cli",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigA},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{bridgeFast.Addr()},
		PeerCachePath:    filepath.Join(tmpDir, "a-cache.json"),
	}, p2p.ICEOptions{})
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("nodeA.Start: %v", err)
	}
	defer nodeA.Close()

	waitPeerBinaryAndPFS(t, nodeA, nodeB, true)
	bridgeFast.ResetCounters()

	streamFast, err := nodeA.DialTCP(ctx, "bin-srv", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP(fast): %v", err)
	}
	go func() {
		_, _ = streamFast.Write(payload)
	}()
	gotFast := make([]byte, payloadSize)
	if _, err := io.ReadFull(streamFast, gotFast); err != nil {
		t.Fatalf("ReadFull(fast): %v", err)
	}
	_ = streamFast.Close()

	if gotSum := sha256.Sum256(gotFast); !bytes.Equal(gotSum[:], wantSum[:]) {
		t.Fatalf("fast path SHA256 mismatch: got=%s want=%s", hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
	}
	// Also exercise compact binary Layer-3 MeshIP path.
	ipCh := make(chan []byte, 1)
	nodeB.SetIPHandler(func(_ string, pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		ipCh <- cp
	})
	ipPkt := make([]byte, 1200)
	ipPkt[0] = 0x45
	copy(ipPkt[12:16], DeriveVirtualIP(userKey, "bin-cli"))
	copy(ipPkt[16:20], DeriveVirtualIP(userKey, "bin-srv"))
	copy(ipPkt[20:], bytes.Repeat([]byte{0x5A}, 1180))
	if err := nodeA.SendIPPacket(ctx, "bin-srv", ipPkt); err != nil {
		t.Fatalf("SendIPPacket(fast): %v", err)
	}
	select {
	case gotIP := <-ipCh:
		if !bytes.Equal(gotIP, ipPkt) {
			t.Fatalf("binary MeshIP payload mismatch")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for binary MeshIP packet")
	}

	fastWireBytes := bridgeFast.totalBytes.Load()
	fastBinFrames := bridgeFast.binaryFrames.Load()
	if fastBinFrames == 0 {
		t.Fatalf("expected 0xAE 0x01 binary frames on fast path, got 0")
	}

	// 2. Upgraded <-> Legacy pair (BinaryDataV1 disabled on legacy node):
	// Verify seamless JSON fallback in BOTH directions and >35% wire savings on binary path.
	sigC, closeC := signal.NewMemoryBus()
	defer closeC()
	sigD, closeD := signal.NewMemoryBus()
	defer closeD()

	nodeLegacy := NewNode(Config{
		NodeID:           "legacy-srv",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigC},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "c-cache.json"),
	}, p2p.ICEOptions{})
	nodeLegacy.disableBinaryData.Store(true)
	if err := nodeLegacy.Start(ctx); err != nil {
		t.Fatalf("nodeLegacy.Start: %v", err)
	}
	defer nodeLegacy.Close()

	bridgeLegacy := newWireInspectBridge(t, fmt.Sprintf("127.0.0.1:%d", nodeLegacy.DirectTCPPort()))

	nodeNew := NewNode(Config{
		NodeID:           "new-cli",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigD},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{bridgeLegacy.Addr()},
		PeerCachePath:    filepath.Join(tmpDir, "d-cache.json"),
	}, p2p.ICEOptions{})
	if err := nodeNew.Start(ctx); err != nil {
		t.Fatalf("nodeNew.Start: %v", err)
	}
	defer nodeNew.Close()

	waitPeerBinaryAndPFS(t, nodeNew, nodeLegacy, false)
	bridgeLegacy.ResetCounters()

	// New -> Legacy DialTCP 256 KiB echo.
	streamLegacy, err := nodeNew.DialTCP(ctx, "legacy-srv", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP(new->legacy): %v", err)
	}
	go func() {
		_, _ = streamLegacy.Write(payload)
	}()
	gotLegacy := make([]byte, payloadSize)
	if _, err := io.ReadFull(streamLegacy, gotLegacy); err != nil {
		t.Fatalf("ReadFull(new->legacy): %v", err)
	}
	_ = streamLegacy.Close()
	if gotSum := sha256.Sum256(gotLegacy); !bytes.Equal(gotSum[:], wantSum[:]) {
		t.Fatalf("new->legacy SHA256 mismatch")
	}

	// Legacy -> New MeshIP fallback check.
	ipLegacyCh := make(chan []byte, 1)
	nodeNew.SetIPHandler(func(_ string, pkt []byte) {
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		ipLegacyCh <- cp
	})
	ipLegacyPkt := make([]byte, 1200)
	ipLegacyPkt[0] = 0x45
	copy(ipLegacyPkt[12:16], DeriveVirtualIP(userKey, "legacy-srv"))
	copy(ipLegacyPkt[16:20], DeriveVirtualIP(userKey, "new-cli"))
	copy(ipLegacyPkt[20:], bytes.Repeat([]byte{0x3C}, 1180))
	if err := nodeLegacy.SendIPPacket(ctx, "new-cli", ipLegacyPkt); err != nil {
		t.Fatalf("SendIPPacket(legacy->new): %v", err)
	}
	select {
	case gotIP := <-ipLegacyCh:
		if !bytes.Equal(gotIP, ipLegacyPkt) {
			t.Fatalf("legacy->new MeshIP payload mismatch")
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for legacy->new MeshIP packet")
	}

	legacyWireBytes := bridgeLegacy.totalBytes.Load()
	legacyJSONFrames := bridgeLegacy.jsonFrames.Load()

	// Also Legacy -> New DialTCP echo.
	streamRev, err := nodeLegacy.DialTCP(ctx, "new-cli", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP(legacy->new): %v", err)
	}
	revPayload := bytes.Repeat([]byte("legacy-to-new-ok-"), 1024)
	go func() { _, _ = streamRev.Write(revPayload) }()
	gotRev := make([]byte, len(revPayload))
	if _, err := io.ReadFull(streamRev, gotRev); err != nil {
		t.Fatalf("ReadFull(legacy->new): %v", err)
	}
	_ = streamRev.Close()
	if !bytes.Equal(gotRev, revPayload) {
		t.Fatalf("legacy->new TCP payload mismatch")
	}

	if bridgeLegacy.binaryFrames.Load() != 0 {
		t.Fatalf("expected 0 binary frames on legacy fallback path, got %d", bridgeLegacy.binaryFrames.Load())
	}
	if legacyJSONFrames == 0 {
		t.Fatalf("expected JSON EventMeshPacket frames on legacy fallback path, got 0")
	}

	// Compare fast path wire size vs legacy JSON+Base64 wire size for the identical 256 KiB + 1200B transfer.
	reduction := float64(legacyWireBytes-fastWireBytes) / float64(legacyWireBytes)
	t.Logf("Wire efficiency: binary=%d bytes (%d binary frames), legacy=%d bytes (%d JSON frames), reduction=%.1f%%",
		fastWireBytes, fastBinFrames, legacyWireBytes, legacyJSONFrames, reduction*100)
	if reduction <= 0.35 {
		t.Fatalf("expected wire size reduction > 35%%, got %.1f%% (binary=%d legacy=%d)", reduction*100, fastWireBytes, legacyWireBytes)
	}

	// 3. Multi-hop relay fallback when intermediate relay is legacy (BinaryDataV1=false):
	// Upgraded endpoints A <-> legacyRelay <-> C must automatically fall back to JSON EventMeshPacket.
	sigRelay, closeRelay := signal.NewMemoryBus()
	defer closeRelay()
	relayLegacy := NewNode(Config{
		NodeID:           "legacy-relay",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigRelay},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "relay-cache.json"),
	}, p2p.ICEOptions{})
	relayLegacy.disableBinaryData.Store(true)
	if err := relayLegacy.Start(ctx); err != nil {
		t.Fatalf("relayLegacy.Start: %v", err)
	}
	defer relayLegacy.Close()

	relayBridge := newWireInspectBridge(t, fmt.Sprintf("127.0.0.1:%d", relayLegacy.DirectTCPPort()))
	sigR1, closeR1 := signal.NewMemoryBus()
	defer closeR1()
	sigR2, closeR2 := signal.NewMemoryBus()
	defer closeR2()

	var endA, endC *Node
	endA = NewNode(Config{
		NodeID:           "hop-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigR1},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{relayBridge.Addr()},
		AllowDirectPeer: func(remote string) bool {
			return remote == relayLegacy.RouteID()
		},
		PeerCachePath: filepath.Join(tmpDir, "hop-a-cache.json"),
	}, p2p.ICEOptions{})
	endC = NewNode(Config{
		NodeID:           "hop-c",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigR2},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{fmt.Sprintf("127.0.0.1:%d", relayLegacy.DirectTCPPort())},
		AllowDirectPeer: func(remote string) bool {
			return remote == relayLegacy.RouteID()
		},
		PeerCachePath: filepath.Join(tmpDir, "hop-c-cache.json"),
	}, p2p.ICEOptions{})
	if err := endA.Start(ctx); err != nil {
		t.Fatalf("endA.Start: %v", err)
	}
	defer endA.Close()
	if err := endC.Start(ctx); err != nil {
		t.Fatalf("endC.Start: %v", err)
	}
	defer endC.Close()

	hopDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(hopDeadline) {
		var sawC bool
		for _, p := range endA.Peers() {
			if p.NodeID == "hop-c" && len(p.Route) == 3 {
				sawC = true
				break
			}
		}
		if sawC && endA.PFSKeyID("hop-c") != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if endA.canSendBinaryPath(endC.RouteID()) {
		t.Fatalf("expected canSendBinaryPath to fall back to JSON through legacy intermediate relay")
	}
	relayBridge.ResetCounters()
	hopStream, err := endA.DialTCP(ctx, "hop-c", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP through legacy relay: %v", err)
	}
	hopPayload := bytes.Repeat([]byte("multi-hop-legacy-relay-ok-"), 1024)
	go func() { _, _ = hopStream.Write(hopPayload) }()
	gotHop := make([]byte, len(hopPayload))
	if _, err := io.ReadFull(hopStream, gotHop); err != nil {
		t.Fatalf("ReadFull through legacy relay: %v", err)
	}
	_ = hopStream.Close()
	if !bytes.Equal(gotHop, hopPayload) {
		t.Fatalf("multi-hop legacy relay payload mismatch")
	}
	if relayBridge.binaryFrames.Load() != 0 {
		t.Fatalf("expected 0 binary frames across legacy intermediate relay, got %d", relayBridge.binaryFrames.Load())
	}
}

type memPipeFrameConn struct {
	net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	writeMu    sync.Mutex
	readMu     sync.Mutex
}

func newMemPipeFrameConnPair(localA, remoteA, localB, remoteB net.Addr) (*memPipeFrameConn, *memPipeFrameConn) {
	c1, c2 := net.Pipe()
	return &memPipeFrameConn{Conn: c1, localAddr: localA, remoteAddr: remoteA},
		&memPipeFrameConn{Conn: c2, localAddr: localB, remoteAddr: remoteB}
}

func (m *memPipeFrameConn) ReadFrame() ([]byte, error) {
	m.readMu.Lock()
	defer m.readMu.Unlock()
	var hdr [4]byte
	if _, err := io.ReadFull(m.Conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(m.Conn, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (m *memPipeFrameConn) WriteFrame(data []byte) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := m.Conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := m.Conn.Write(data)
		return err
	}
	return nil
}

func (m *memPipeFrameConn) LocalAddr() net.Addr  { return m.localAddr }
func (m *memPipeFrameConn) RemoteAddr() net.Addr { return m.remoteAddr }
func (m *memPipeFrameConn) TransportName() string {
	return "tcp"
}

func TestTCPUnderlayPoolMultiStreamStriping(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	echoLn := startEchoServer(t)
	tmpDir := t.TempDir()
	userKey := "aether-tcp-pool-striping-key-2026"

	sigSrv, closeSrv := signal.NewMemoryBus()
	defer closeSrv()
	sigCli, closeCli := signal.NewMemoryBus()
	defer closeCli()

	srvNode := NewNode(Config{
		NodeID:           "pool-srv",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigSrv},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "srv-cache.json"),
	}, p2p.ICEOptions{})
	if err := srvNode.Start(ctx); err != nil {
		t.Fatalf("srvNode.Start: %v", err)
	}
	defer srvNode.Close()

	bridge := newWireInspectBridge(t, fmt.Sprintf("127.0.0.1:%d", srvNode.DirectTCPPort()))

	cliNode := NewNode(Config{
		NodeID:           "pool-cli",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigCli},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{bridge.Addr()},
		PeerCachePath:    filepath.Join(tmpDir, "cli-cache.json"),
	}, p2p.ICEOptions{})
	if err := cliNode.Start(ctx); err != nil {
		t.Fatalf("cliNode.Start: %v", err)
	}
	defer cliNode.Close()

	// 1. Wait for both client and server underlay pools to expand to 4 TCP connections.
	poolLen := func(nd *Node, peerRoute string) int {
		nd.mu.RLock()
		link := nd.neighbors[peerRoute]
		nd.mu.RUnlock()
		if link == nil {
			return 0
		}
		return len(link.activeTunnels())
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if poolLen(cliNode, srvNode.RouteID()) == maxTCPPoolSize &&
			poolLen(srvNode, cliNode.RouteID()) == maxTCPPoolSize &&
			bridge.ConnCount() == maxTCPPoolSize &&
			cliNode.PFSKeyID("pool-srv") != "" &&
			cliNode.canSendBinaryPath(srvNode.RouteID()) &&
			srvNode.canSendBinaryPath(cliNode.RouteID()) {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if cLen, sLen := poolLen(cliNode, srvNode.RouteID()), poolLen(srvNode, cliNode.RouteID()); cLen != maxTCPPoolSize || sLen != maxTCPPoolSize {
		t.Fatalf("expected 4-conn TCP pool on both peers, got client=%d server=%d bridge=%d", cLen, sLen, bridge.ConnCount())
	}

	// Open 4 streams mapped cleanly across all 4 underlay bucket indices (0, 1, 2, 3) via fnv32a(streamID)%4.
	streams := make([]io.ReadWriteCloser, maxTCPPoolSize)
	var extras []io.ReadWriteCloser
	for attempts := 0; attempts < 64; attempts++ {
		filled := true
		for _, s := range streams {
			if s == nil {
				filled = false
				break
			}
		}
		if filled {
			break
		}
		s, err := cliNode.DialTCP(ctx, "pool-srv", echoLn.Addr().String())
		if err != nil {
			t.Fatalf("DialTCP(bucket probe): %v", err)
		}
		mcs := s.(*meshTCPStream)
		bucket := int(fnv32a(mcs.streamID) % maxTCPPoolSize)
		if streams[bucket] == nil {
			streams[bucket] = s
		} else {
			extras = append(extras, s)
		}
	}
	for _, ex := range extras {
		_ = ex.Close()
	}
	for bIdx, s := range streams {
		if s == nil {
			t.Fatalf("failed to obtain stream for pool bucket %d", bIdx)
		}
	}
	time.Sleep(100 * time.Millisecond)
	bridge.ResetCounters()

	// 2. Blast 4 concurrent streams (512 KiB each) and verify uniform striping across all 4 TCP connections.
	const streamBytes = 512 * 1024
	streamPayloads := make([][]byte, maxTCPPoolSize)
	for i := 0; i < maxTCPPoolSize; i++ {
		p := make([]byte, streamBytes)
		if _, err := rand.Read(p); err != nil {
			t.Fatal(err)
		}
		streamPayloads[i] = p
	}

	var wg sync.WaitGroup
	errCh := make(chan error, maxTCPPoolSize*2)
	for i := 0; i < maxTCPPoolSize; i++ {
		idx := i
		s := streams[idx]
		p := streamPayloads[idx]
		want := sha256.Sum256(p)
		wg.Add(2)
		go func() {
			defer wg.Done()
			if n, err := s.Write(p); err != nil || n != len(p) {
				errCh <- fmt.Errorf("stream %d write failed (n=%d): %v", idx, n, err)
			}
		}()
		go func() {
			defer wg.Done()
			got := make([]byte, len(p))
			if _, err := io.ReadFull(s, got); err != nil {
				errCh <- fmt.Errorf("stream %d read failed: %v", idx, err)
				return
			}
			if gotSum := sha256.Sum256(got); !bytes.Equal(gotSum[:], want[:]) {
				errCh <- fmt.Errorf("stream %d sha256 mismatch", idx)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	connBytes := bridge.SnapshotConnBytes()
	var totalConnBytes int64
	for _, cb := range connBytes {
		totalConnBytes += cb
	}
	t.Logf("4-stream underlay TCP byte distribution: %v (total=%d)", connBytes, totalConnBytes)
	for i, cb := range connBytes {
		if cb < streamBytes {
			t.Fatalf("underlay TCP conn %d carried too few bytes (%d < %d), distribution=%v", i, cb, streamBytes, connBytes)
		}
	}

	// 3. Sever 1 underlay TCP connection mid-transfer and verify zero-drop failover + EventTCPAck replay.
	const failoverBytes = 768 * 1024
	failoverPayloads := make([][]byte, maxTCPPoolSize)
	for i := 0; i < maxTCPPoolSize; i++ {
		p := make([]byte, failoverBytes)
		if _, err := rand.Read(p); err != nil {
			t.Fatal(err)
		}
		failoverPayloads[i] = p
	}

	midGate := make(chan struct{})
	var midOnce sync.Once
	var failWg sync.WaitGroup
	failErrCh := make(chan error, maxTCPPoolSize*2)
	for i := 0; i < maxTCPPoolSize; i++ {
		idx := i
		s := streams[idx]
		p := failoverPayloads[idx]
		want := sha256.Sum256(p)
		failWg.Add(2)
		go func() {
			defer failWg.Done()
			if idx == 1 {
				defer func() { midOnce.Do(func() { close(midGate) }) }()
			}
			const step = 16 * 1024
			for off := 0; off < len(p); off += step {
				end := off + step
				if end > len(p) {
					end = len(p)
				}
				if idx == 1 && off >= 128*1024 {
					midOnce.Do(func() { close(midGate) })
				}
				if n, err := s.Write(p[off:end]); err != nil || n != end-off {
					failErrCh <- fmt.Errorf("failover stream %d write at %d failed: %v", idx, off, err)
					return
				}
				time.Sleep(500 * time.Microsecond)
			}
		}()
		go func() {
			defer failWg.Done()
			got := make([]byte, len(p))
			if _, err := io.ReadFull(s, got); err != nil {
				failErrCh <- fmt.Errorf("failover stream %d read failed: %v", idx, err)
				return
			}
			if gotSum := sha256.Sum256(got); !bytes.Equal(gotSum[:], want[:]) {
				failErrCh <- fmt.Errorf("failover stream %d sha256 mismatch", idx)
			}
		}()
	}

	<-midGate
	_ = bridge.CloseConnAt(1)

	failWg.Wait()
	close(failErrCh)
	for err := range failErrCh {
		t.Fatal(err)
	}
	for _, s := range streams {
		_ = s.Close()
	}

	if rem := poolLen(cliNode, srvNode.RouteID()); rem < maxTCPPoolSize-1 || rem > maxTCPPoolSize {
		t.Fatalf("expected pool size %d..%d after severing 1 underlay conn, got %d", maxTCPPoolSize-1, maxTCPPoolSize, rem)
	}
	if remSrv := poolLen(srvNode, cliNode.RouteID()); remSrv < maxTCPPoolSize-1 || remSrv > maxTCPPoolSize {
		t.Fatalf("expected server pool size %d..%d after severing 1 underlay conn, got %d", maxTCPPoolSize-1, maxTCPPoolSize, remSrv)
	}

	// 4. Verify handleInboundTransportLink:
	//    (a) same remote IP adds up to 4 pool tunnels without kicking,
	//    (b) changed remote IP immediately closes all 4 old-IP tunnels and takes over.
	isoSrv := NewNode(Config{
		NodeID:        "ip-switch-srv",
		TransportMode: "tcp",
	}, p2p.ICEOptions{})
	isoSrv.ctx, isoSrv.cancel = context.WithCancel(context.Background())
	defer isoSrv.Close()

	srvLocalAddr := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 9528}
	ipA := net.ParseIP("192.168.1.50")
	ipB := net.ParseIP("198.51.100.80")
	peerID := "mobile-roam-peer"

	var oldPeers []*memPipeFrameConn
	var oldTunnels []*p2p.Tunnel
	for i := 0; i < maxTCPPoolSize; i++ {
		remAddr := &net.TCPAddr{IP: ipA, Port: 41000 + i}
		srvSide, cliSide := newMemPipeFrameConnPair(srvLocalAddr, remAddr, remAddr, srvLocalAddr)
		oldPeers = append(oldPeers, cliSide)
		isoSrv.handleInboundTransportLink(peerID, srvSide)
	}

	isoSrv.mu.RLock()
	linkA := isoSrv.neighbors[peerID]
	isoSrv.mu.RUnlock()
	if linkA == nil || len(linkA.activeTunnels()) != maxTCPPoolSize {
		t.Fatalf("expected 4 same-IP pooled tunnels on server, got %d", len(linkA.activeTunnels()))
	}
	oldTunnels = append(oldTunnels, linkA.activeTunnels()...)
	for i, tun := range oldTunnels {
		select {
		case <-tun.Done():
			t.Fatalf("same-IP pool tunnel %d was unexpectedly closed", i)
		default:
		}
	}

	// Now simulate Wi-Fi -> 5G remote IP change (192.168.1.50 -> 198.51.100.80).
	newRemAddr := &net.TCPAddr{IP: ipB, Port: 51000}
	newSrvSide, newCliSide := newMemPipeFrameConnPair(srvLocalAddr, newRemAddr, newRemAddr, srvLocalAddr)
	defer newCliSide.Close()
	isoSrv.handleInboundTransportLink(peerID, newSrvSide)

	// Every single old-IP pool tunnel MUST close promptly.
	for i, tun := range oldTunnels {
		select {
		case <-tun.Done():
		case <-time.After(2 * time.Second):
			t.Fatalf("old-IP pool tunnel %d was not evicted on remote IP change", i)
		}
	}
	for _, oc := range oldPeers {
		_ = oc.Close()
	}

	isoSrv.mu.RLock()
	linkB := isoSrv.neighbors[peerID]
	isoSrv.mu.RUnlock()
	if linkB == nil || len(linkB.activeTunnels()) != 1 {
		t.Fatalf("expected new-IP link to replace pool with 1 active tunnel, got %v", linkB)
	}
	if hostOfAddrStr(linkB.tunnel.ConnInfo().RemoteCandidate) != ipB.String() {
		t.Fatalf("expected active remote IP %s, got %q", ipB.String(), linkB.tunnel.ConnInfo().RemoteCandidate)
	}

	// Additional tunnels from the new IP join the new pool up to 4.
	for i := 1; i < 3; i++ {
		rAddr := &net.TCPAddr{IP: ipB, Port: 51000 + i}
		sConn, cConn := newMemPipeFrameConnPair(srvLocalAddr, rAddr, rAddr, srvLocalAddr)
		defer cConn.Close()
		isoSrv.handleInboundTransportLink(peerID, sConn)
	}
	isoSrv.mu.RLock()
	linkB2 := isoSrv.neighbors[peerID]
	isoSrv.mu.RUnlock()
	if linkB2 == nil || len(linkB2.activeTunnels()) != 3 {
		t.Fatalf("expected 3 tunnels in new-IP pool, got %d", len(linkB2.activeTunnels()))
	}
}
