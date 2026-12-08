package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/signal"
)

// impairedTCPProxy forwards TCP connections from its listen addr to targetAddr
// while injecting configurable symmetric one-way delay and optional hard cuts.
// Used in L1 unit tests to reproduce WAN RTT, jitter, dynamic latency shifts,
// and mid-transfer network drops deterministically in milliseconds without Docker.
type impairedTCPProxy struct {
	ln         net.Listener
	targetAddr string
	delayNS    atomic.Int64 // one-way delay in nanoseconds (RTT ~= 2 * delay)
	rateBPS    atomic.Int64 // bytes/sec limit per direction (0 = unlimited)
	blackhole  atomic.Bool

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func newImpairedTCPProxy(t *testing.T, targetAddr string, oneWayDelay time.Duration) *impairedTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("impairedTCPProxy listen: %v", err)
	}
	p := &impairedTCPProxy{
		ln:         ln,
		targetAddr: targetAddr,
		conns:      make(map[net.Conn]struct{}),
	}
	p.delayNS.Store(oneWayDelay.Nanoseconds())
	p.wg.Add(1)
	go p.acceptLoop()
	t.Cleanup(func() { p.Close() })
	return p
}

func (p *impairedTCPProxy) Addr() string { return p.ln.Addr().String() }

func (p *impairedTCPProxy) SetOneWayDelay(d time.Duration) {
	p.delayNS.Store(d.Nanoseconds())
}

func (p *impairedTCPProxy) SetRateBytesPerSec(bps int64) {
	p.rateBPS.Store(bps)
}

func (p *impairedTCPProxy) SetBlackhole(on bool) {
	p.blackhole.Store(on)
	if on {
		p.DropAllConnections()
	}
}

func (p *impairedTCPProxy) DropAllConnections() {
	p.mu.Lock()
	list := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		list = append(list, c)
	}
	p.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func (p *impairedTCPProxy) Close() {
	_ = p.ln.Close()
	p.DropAllConnections()
	p.wg.Wait()
}

func (p *impairedTCPProxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *impairedTCPProxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *impairedTCPProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		client, err := p.ln.Accept()
		if err != nil {
			return
		}
		if p.blackhole.Load() {
			_ = client.Close()
			continue
		}
		upstream, err := net.DialTimeout("tcp", p.targetAddr, 3*time.Second)
		if err != nil {
			_ = client.Close()
			continue
		}
		p.trackConn(client)
		p.trackConn(upstream)
		p.wg.Add(2)
		go func() {
			defer p.wg.Done()
			p.pipeWithImpairment(upstream, client)
			_ = upstream.Close()
			_ = client.Close()
			p.untrackConn(client)
			p.untrackConn(upstream)
		}()
		go func() {
			defer p.wg.Done()
			p.pipeWithImpairment(client, upstream)
			_ = client.Close()
			_ = upstream.Close()
		}()
	}
}

type delayedFrame struct {
	deliverAt time.Time
	data      []byte
}

func (p *impairedTCPProxy) pipeWithImpairment(dst, src net.Conn) {
	// Keep strict FIFO ordering per TCP stream while delaying each read chunk by delayNS.
	ch := make(chan delayedFrame, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for f := range ch {
			if wait := time.Until(f.deliverAt); wait > 0 {
				time.Sleep(wait)
			}
			if p.blackhole.Load() {
				return
			}
			if bps := p.rateBPS.Load(); bps > 0 && len(f.data) > 0 {
				sleepDur := time.Duration(int64(len(f.data)) * int64(time.Second) / bps)
				if sleepDur > 0 && sleepDur < 2*time.Second {
					time.Sleep(sleepDur)
				}
			}
			if _, err := dst.Write(f.data); err != nil {
				return
			}
		}
	}()

	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			d := time.Duration(p.delayNS.Load())
			select {
			case ch <- delayedFrame{deliverAt: time.Now().Add(d), data: cp}:
			case <-done:
				return
			}
		}
		if err != nil {
			close(ch)
			<-done
			return
		}
	}
}

func TestL1ImpairedHighRTTStreamFileTransferAndRTTProbe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	sigA, closeA := signal.NewMemoryBus()
	defer closeA()
	sigB, closeB := signal.NewMemoryBus()
	defer closeB()

	userKey := "l1-wan-stream-test-key-0001"
	nodeB := NewNode(Config{
		NodeID:           "wan-peer-b",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigB},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	// Place a 70ms one-way (~140ms RTT) impaired proxy between nodeA and nodeB.
	proxy := newImpairedTCPProxy(t, fmt.Sprintf("127.0.0.1:%d", nodeB.DirectTCPPort()), 70*time.Millisecond)

	nodeA := NewNode(Config{
		NodeID:           "wan-peer-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigA},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{proxy.Addr()},
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()

	// Wait for EWMA RTT probe to measure the ~140ms simulated WAN RTT.
	var measuredRTT int
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "wan-peer-b" && p.Direct && p.RTTMS >= 100 {
				measuredRTT = p.RTTMS
				break
			}
		}
		if measuredRTT >= 100 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if measuredRTT < 100 {
		t.Fatalf("expected simulated WAN RTT >= 100ms, got %dms (peers=%+v)", measuredRTT, nodeA.Peers())
	}
	t.Logf("Simulated WAN link converged: RTT=%dms", measuredRTT)

	// 1. Transfer 2 MiB binary file over stream-v1 under 140ms WAN RTT + verify SHA-256.
	tmpDir := t.TempDir()
	remotePath := filepath.Join(tmpDir, "wan-2m.bin")
	payload := make([]byte, 2*1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if err := nodeA.StreamWriteFile(ctx, "wan-peer-b", remotePath, payload, nil); err != nil {
		t.Fatalf("StreamWriteFile over 140ms WAN failed: %v", err)
	}
	upDur := time.Since(t0)

	t1 := time.Now()
	got, fileSz, trunc, err := nodeA.StreamReadFile(ctx, "wan-peer-b", remotePath, 16<<20)
	if err != nil {
		t.Fatalf("StreamReadFile over 140ms WAN failed: %v", err)
	}
	dlDur := time.Since(t1)
	if trunc || fileSz != int64(len(payload)) || !bytes.Equal(got, payload) {
		t.Fatalf("2 MiB WAN stream round-trip mismatch: sz=%d trunc=%v eq=%v", fileSz, trunc, bytes.Equal(got, payload))
	}
	t.Logf("2 MiB stream-v1 over %dms RTT: UL=%v DL=%v (byte-exact)", measuredRTT, upDur.Round(time.Millisecond), dlDur.Round(time.Millisecond))

	// 2. Verify 0-byte empty file also works cleanly on stream-v1.
	emptyPath := filepath.Join(tmpDir, "empty.bin")
	if err := nodeA.StreamWriteFile(ctx, "wan-peer-b", emptyPath, nil, nil); err != nil {
		t.Fatalf("StreamWriteFile 0-byte failed: %v", err)
	}
	gotEmpty, emptySz, emptyTrunc, err := nodeA.StreamReadFile(ctx, "wan-peer-b", emptyPath, 1024)
	if err != nil || emptyTrunc || emptySz != 0 || len(gotEmpty) != 0 {
		t.Fatalf("StreamReadFile 0-byte mismatch: err=%v sz=%d trunc=%v len=%d", err, emptySz, emptyTrunc, len(gotEmpty))
	}
}

func TestL1StreamFileWriteRejectsCorruptedSHA256AndCleansPartial(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sigA, closeA := signal.NewMemoryBus()
	defer closeA()
	sigB, closeB := signal.NewMemoryBus()
	defer closeB()

	userKey := "l1-sha-corrupt-test-key-001"
	nodeB := NewNode(Config{
		NodeID:           "sha-peer-b",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigB},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	nodeA := NewNode(Config{
		NodeID:           "sha-peer-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigA},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{fmt.Sprintf("127.0.0.1:%d", nodeB.DirectTCPPort())},
	}, p2p.ICEOptions{DisableSTUN: true})
	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()

	// Wait for peer direct link AND LeaseSet display-name resolution.
	ready := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range nodeA.Peers() {
			if p.NodeID == "sha-peer-b" && p.Direct {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("timed out waiting for sha-peer-b direct peer resolution; peers=%+v", nodeA.Peers())
	}

	// Manually craft an AEFW frame with intentionally wrong SHA-256 and assert
	// server returns AEER and deletes the corrupted file from disk.
	targetFile := filepath.Join(t.TempDir(), "should-not-exist.bin")
	stream, err := nodeA.DialTCP(ctx, "sha-peer-b", streamFileWriteAddr)
	if err != nil {
		t.Fatalf("DialTCP __aether_filewrite__: %v", err)
	}
	defer stream.Close()

	payload := []byte("corrupted-payload-test-data-1234567890")
	badSum := sha256.Sum256([]byte("completely-different-content"))
	pathBytes := []byte(targetFile)
	hdr := make([]byte, 8+len(pathBytes)+8+32)
	copy(hdr[0:4], streamFileWriteMagic[:])
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(pathBytes)))
	copy(hdr[8:8+len(pathBytes)], pathBytes)
	binary.BigEndian.PutUint64(hdr[8+len(pathBytes):16+len(pathBytes)], uint64(len(payload)))
	copy(hdr[16+len(pathBytes):], badSum[:])

	if _, err := stream.Write(append(hdr, payload...)); err != nil {
		t.Fatalf("write corrupted stream: %v", err)
	}
	var magic [4]byte
	if _, err := io.ReadFull(stream, magic[:]); err != nil {
		t.Fatalf("read AEER magic: %v", err)
	}
	if !bytes.Equal(magic[:], streamFileErrMagic[:]) {
		t.Fatalf("expected AEER error magic on SHA-256 mismatch, got %q", string(magic[:]))
	}
	var msgLenBuf [4]byte
	_, _ = io.ReadFull(stream, msgLenBuf[:])
	msg := make([]byte, binary.BigEndian.Uint32(msgLenBuf[:]))
	_, _ = io.ReadFull(stream, msg)
	if !bytes.Contains(msg, []byte("sha256 mismatch")) {
		t.Fatalf("expected sha256 mismatch message, got %q", string(msg))
	}
	if _, statErr := os.Stat(targetFile); !os.IsNotExist(statErr) {
		t.Fatalf("expected corrupted partial file to be deleted, stat err=%v", statErr)
	}
}

func TestL1DynamicRTTFlipSwitchesMultiHopRouteLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 4-node diamond topology (A and C cannot connect directly):
	//   A --(proxyFast)--> RelayFast --(direct)--> C
	//   A --(proxySlow)--> RelaySlow --(direct)--> C
	// Note: RelaySlow's name sorts alphabetically BEFORE RelayFast so unweighted BFS
	// would pick RelaySlow; RTT routing must pick RelayFast first, then flip live to
	// RelaySlow once we degrade RelayFast and speed up RelaySlow!
	userKey := "l1-rtt-flip-diamond-key-01"
	newIsolatedNode := func(name string, bootstrap []string) (*Node, func()) {
		sigURL, closeBus := signal.NewMemoryBus()
		nd := NewNode(Config{
			NodeID:           name,
			UserKey:          userKey,
			PrivateOnly:      true,
			SignalURLs:       []string{sigURL},
			CanRelay:         true,
			TransportMode:    "tcp",
			DirectListenAddr: "127.0.0.1:0",
			BootstrapAddrs:   bootstrap,
			AllowDirectPeer: func(remote string) bool {
				// Prevent A <-> C direct upgrade so traffic always exercises relay selection.
				if name == "edge-a" && remote == DeriveRouteID(userKey, "edge-c") {
					return false
				}
				if name == "edge-c" && remote == DeriveRouteID(userKey, "edge-a") {
					return false
				}
				return true
			},
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := nd.Start(ctx); err != nil {
			closeBus()
			t.Fatalf("start %s: %v", name, err)
		}
		return nd, func() {
			_ = nd.Close()
			closeBus()
		}
	}

	relaySlow, closeSlow := newIsolatedNode("a-relay-slow", nil)
	defer closeSlow()
	relayFast, closeFast := newIsolatedNode("z-relay-fast", nil)
	defer closeFast()

	relaySlowAddr := fmt.Sprintf("127.0.0.1:%d", relaySlow.DirectTCPPort())
	relayFastAddr := fmt.Sprintf("127.0.0.1:%d", relayFast.DirectTCPPort())
	proxySlow := newImpairedTCPProxy(t, relaySlowAddr, 95*time.Millisecond) // ~190ms RTT
	proxyFast := newImpairedTCPProxy(t, relayFastAddr, 4*time.Millisecond)  // ~8ms RTT

	edgeA, closeA := newIsolatedNode("edge-a", []string{proxySlow.Addr(), proxyFast.Addr()})
	defer closeA()
	edgeC, closeC := newIsolatedNode("edge-c", []string{relaySlowAddr, relayFastAddr})
	defer closeC()

	waitRoute := func(wantNextHop string, timeout time.Duration) {
		t.Helper()
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			edgeA.probeAllNeighborRTTs()
			edgeC.probeAllNeighborRTTs()
			relayFast.probeAllNeighborRTTs()
			relaySlow.probeAllNeighborRTTs()
			time.Sleep(250 * time.Millisecond)
			for _, p := range edgeA.Peers() {
				if p.NodeID == "edge-c" && len(p.Route) == 3 && p.Route[1] == wantNextHop {
					t.Logf("Route converged as expected: %v (RTT=%dms)", p.Route, p.RTTMS)
					return
				}
			}
		}
		t.Fatalf("timed out waiting for route edge-a -> %s -> edge-c; peers=%+v", wantNextHop, edgeA.Peers())
	}

	// Phase 1: z-relay-fast (~8ms) MUST beat alphabetically-earlier a-relay-slow (~190ms).
	waitRoute("z-relay-fast", 12*time.Second)

	// Verify relayed adaptive window (1 MiB) and fast RTO (2s) on edge-a -> edge-c.
	if gotWin := edgeA.streamSendWindowBytes(edgeC.RouteID()); gotWin > (1 << 20) {
		t.Fatalf("expected relayed stream send window <= 1 MiB, got %d", gotWin)
	}
	if gotWin := edgeA.streamSendWindowBytes(relayFast.RouteID()); gotWin != tcpStreamWindowMaxBytes {
		t.Fatalf("expected direct stream send window = %d, got %d", tcpStreamWindowMaxBytes, gotWin)
	}

	// Phase 2: Dynamically invert link delays (z-relay-fast degrades to ~240ms, a-relay-slow improves to ~8ms).
	proxyFast.SetOneWayDelay(120 * time.Millisecond)
	proxySlow.SetOneWayDelay(4 * time.Millisecond)
	waitRoute("a-relay-slow", 12*time.Second)

	// Phase 3: Verify 512 KiB stream-v1 file transfer succeeds cleanly over the newly elected relay.
	data := make([]byte, 512*1024)
	_, _ = rand.Read(data)
	dstFile := filepath.Join(t.TempDir(), "flipped-relay.bin")
	if err := edgeA.StreamWriteFile(ctx, "edge-c", dstFile, data, nil); err != nil {
		t.Fatalf("StreamWriteFile after dynamic RTT reroute failed: %v", err)
	}
	got, _, _, err := edgeA.StreamReadFile(ctx, "edge-c", dstFile, 4<<20)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("StreamReadFile after dynamic RTT reroute mismatch: err=%v eq=%v", err, bytes.Equal(got, data))
	}
}

func TestL1RelayedHardCutFailoverAndStreamRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	userKey := "l1-relay-hardcut-failover-01"
	newNode := func(name string, bootstrap []string) (*Node, func()) {
		sigURL, closeBus := signal.NewMemoryBus()
		nd := NewNode(Config{
			NodeID:           name,
			UserKey:          userKey,
			PrivateOnly:      true,
			SignalURLs:       []string{sigURL},
			CanRelay:         true,
			TransportMode:    "tcp",
			DirectListenAddr: "127.0.0.1:0",
			BootstrapAddrs:   bootstrap,
			AllowDirectPeer: func(remote string) bool {
				if name == "client-a" && remote == DeriveRouteID(userKey, "client-b") {
					return false
				}
				if name == "client-b" && remote == DeriveRouteID(userKey, "client-a") {
					return false
				}
				return true
			},
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := nd.Start(ctx); err != nil {
			closeBus()
			t.Fatalf("start %s: %v", name, err)
		}
		return nd, func() {
			_ = nd.Close()
			closeBus()
		}
	}

	relayPrimary, closePrimary := newNode("relay-primary", nil)
	defer closePrimary()
	relayBackup, closeBackup := newNode("relay-backup", nil)
	defer closeBackup()

	primaryAddr := fmt.Sprintf("127.0.0.1:%d", relayPrimary.DirectTCPPort())
	backupAddr := fmt.Sprintf("127.0.0.1:%d", relayBackup.DirectTCPPort())

	proxyPrimary := newImpairedTCPProxy(t, primaryAddr, 5*time.Millisecond)
	proxyBackup := newImpairedTCPProxy(t, backupAddr, 55*time.Millisecond)

	clientA, closeA := newNode("client-a", []string{proxyPrimary.Addr(), proxyBackup.Addr()})
	defer closeA()
	clientB, closeB := newNode("client-b", []string{primaryAddr, backupAddr})
	defer closeB()

	waitNextHop := func(want string, timeout time.Duration) {
		t.Helper()
		dl := time.Now().Add(timeout)
		for time.Now().Before(dl) {
			clientA.probeAllNeighborRTTs()
			clientB.probeAllNeighborRTTs()
			time.Sleep(200 * time.Millisecond)
			for _, p := range clientA.Peers() {
				if p.NodeID == "client-b" && len(p.Route) == 3 && p.Route[1] == want {
					t.Logf("Route active: %v (RTT=%dms)", p.Route, p.RTTMS)
					return
				}
			}
		}
		t.Fatalf("timed out waiting for next hop %s; peers=%+v", want, clientA.Peers())
	}

	// 1. Converge on low-latency primary relay (~10ms vs ~110ms backup).
	waitNextHop("relay-primary", 10*time.Second)

	// 2. Hard-cut the primary relay link (blackhole + close all active sockets) to simulate router crash / cable unplug.
	proxyPrimary.SetBlackhole(true)
	_ = relayPrimary.Close()

	// 3. Mesh must detect link loss, reroute onto relay-backup, and complete a 512 KiB stream-v1 file round-trip byte-exact.
	waitNextHop("relay-backup", 12*time.Second)

	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "failover-512k.bin")
	if err := clientA.StreamWriteFile(ctx, "client-b", dst, payload, nil); err != nil {
		t.Fatalf("StreamWriteFile after relay hard-cut failed: %v", err)
	}
	got, _, _, err := clientA.StreamReadFile(ctx, "client-b", dst, 4<<20)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("StreamReadFile after relay hard-cut mismatch: err=%v eq=%v", err, bytes.Equal(got, payload))
	}
	t.Logf("Hard-cut failover verified: 512 KiB stream-v1 round-trip succeeded cleanly over relay-backup")
}

func TestL1RelayOnlyAutomaticallyEnablesCanRelay(t *testing.T) {
	nd := NewNode(Config{
		NodeID:    "router-relay-only",
		UserKey:   "l1-relay-only-auto-canrelay-key",
		RelayOnly: true,
		CanRelay:  false, // deliberately omitted as a caller bug
	}, p2p.ICEOptions{DisableSTUN: true})
	if !nd.cfg.CanRelay {
		t.Fatalf("expected NewNode with RelayOnly=true to force CanRelay=true, got false")
	}
}
