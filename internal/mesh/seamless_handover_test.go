package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"aethermesh/internal/signal"
)

// handoverFaultBridge sits between mobile and vps underlying TCP links so tests can
// deterministically inject: (1) half-open black-hole packet drops where Write returns nil,
// (2) link teardown, (3) an 800ms blackout window, and (4) restoration on a fresh TCP link.
type handoverFaultBridge struct {
	ln        net.Listener
	target    atomic.Value
	blackhole atomic.Bool
	rejectNew atomic.Bool
	accepted  atomic.Int64

	mu    sync.Mutex
	conns []net.Conn
}

func newHandoverFaultBridge(t *testing.T, target string) *handoverFaultBridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fault bridge listen: %v", err)
	}
	b := &handoverFaultBridge{ln: ln}
	b.target.Store(target)
	go b.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		b.SeverActiveLinks()
	})
	return b
}

func (b *handoverFaultBridge) SetTarget(target string) { b.target.Store(target) }
func (b *handoverFaultBridge) Addr() string            { return b.ln.Addr().String() }

func (b *handoverFaultBridge) acceptLoop() {
	for {
		c, err := b.ln.Accept()
		if err != nil {
			return
		}
		if b.rejectNew.Load() {
			_ = c.Close()
			continue
		}
		tgt, _ := b.target.Load().(string)
		if tgt == "" {
			_ = c.Close()
			continue
		}
		up, err := net.DialTimeout("tcp", tgt, 3*time.Second)
		if err != nil {
			_ = c.Close()
			continue
		}
		b.accepted.Add(1)
		b.mu.Lock()
		b.conns = append(b.conns, c, up)
		b.mu.Unlock()

		pump := func(dst, src net.Conn) {
			buf := make([]byte, 32*1024)
			for {
				n, rerr := src.Read(buf)
				if n > 0 {
					if !b.blackhole.Load() {
						if _, werr := dst.Write(buf[:n]); werr != nil {
							break
						}
					}
				}
				if rerr != nil {
					break
				}
			}
			_ = dst.Close()
			_ = src.Close()
		}
		go pump(up, c)
		go pump(c, up)
	}
}

func (b *handoverFaultBridge) SeverActiveLinks() {
	b.mu.Lock()
	list := b.conns
	b.conns = nil
	b.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func TestSeamlessHandoverPreservesTCPStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Real echo server behind vps-us for full bidirectional byte verification.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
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

	sigVPS, closeVPS := signal.NewMemoryBus()
	defer closeVPS()
	sigMobile, closeMobile := signal.NewMemoryBus()
	defer closeMobile()

	userKey := "aether-seamless-handover-key-0123456789abcdef"
	tmpDir := t.TempDir()

	bridge := newHandoverFaultBridge(t, "")

	vpsNode := NewNode(Config{
		NodeID:           "vps-us",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigVPS},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		DirectAddrs:      []string{bridge.Addr()},
		CanRelay:         true,
		PeerCachePath:    filepath.Join(tmpDir, "vps-cache.json"),
	}, p2p.ICEOptions{})
	if err := vpsNode.Start(ctx); err != nil {
		t.Fatalf("vpsNode.Start: %v", err)
	}
	defer vpsNode.Close()

	vpsRealAddr := fmt.Sprintf("127.0.0.1:%d", vpsNode.DirectTCPPort())
	bridge.SetTarget(vpsRealAddr)

	mobileNode := NewNode(Config{
		NodeID:           "xiaomi-handover",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigMobile},
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		BootstrapAddrs:   []string{bridge.Addr()},
		PeerCachePath:    filepath.Join(tmpDir, "mobile-cache.json"),
	}, p2p.ICEOptions{})
	if err := mobileNode.Start(ctx); err != nil {
		t.Fatalf("mobileNode.Start: %v", err)
	}
	defer mobileNode.Close()

	// Wait for initial link over underlying connection 1.
	waitConnected := func() {
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			for _, p := range mobileNode.Peers() {
				if p.NodeID == "vps-us" && p.Direct {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("mobileNode failed to connect to vps-us")
	}
	waitConnected()

	stream, err := mobileNode.DialTCP(ctx, "vps-us", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("DialTCP failed: %v", err)
	}

	const totalBytes = 2560 * 1024 // 2.5 MiB
	payload := make([]byte, totalBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum := sha256.Sum256(payload)

	// Reader goroutine continuously drains echoed bytes and verifies total + SHA256.
	readErrCh := make(chan error, 1)
	readHashCh := make(chan [32]byte, 1)
	go func() {
		h := sha256.New()
		got := 0
		buf := make([]byte, 32*1024)
		for got < totalBytes {
			n, rerr := stream.Read(buf)
			if n > 0 {
				_, _ = h.Write(buf[:n])
				got += n
			}
			if rerr != nil {
				readErrCh <- fmt.Errorf("read failed after %d/%d bytes: %w", got, totalBytes, rerr)
				return
			}
		}
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		readHashCh <- sum
		readErrCh <- nil
	}()

	// Writer goroutine streams 2.5 MiB continuously while handover fault is injected mid-transfer.
	writeErrCh := make(chan error, 1)
	midReached := make(chan struct{})
	go func() {
		const step = 16 * 1024
		signaled := false
		for off := 0; off < totalBytes; off += step {
			end := off + step
			if end > totalBytes {
				end = totalBytes
			}
			if !signaled && off >= 512*1024 {
				signaled = true
				close(midReached)
			}
			n, werr := stream.Write(payload[off:end])
			if werr != nil || n != end-off {
				writeErrCh <- fmt.Errorf("write failed at offset %d/%d (n=%d): %v", off, totalBytes, n, werr)
				return
			}
			// Pace slightly so bytes are actively in-flight across the black-hole and 800ms blackout.
			time.Sleep(2 * time.Millisecond)
		}
		writeErrCh <- nil
	}()

	// Wait until streaming is actively underway, then execute the full Wi-Fi -> 5G fault sequence:
	// 1) Half-open black-hole for 200ms (writes return nil but bytes vanish into dead NIC),
	// 2) Sever underlying connection 1 & reject new connections during an 800ms blackout window,
	// 3) Re-enable connectivity and trigger OnNetworkChanged to bring up underlying connection 2.
	<-midReached
	bridge.blackhole.Store(true)
	time.Sleep(200 * time.Millisecond)

	bridge.rejectNew.Store(true)
	bridge.SeverActiveLinks()
	time.Sleep(800 * time.Millisecond)

	bridge.blackhole.Store(false)
	bridge.rejectNew.Store(false)
	mobileNode.OnNetworkChanged("rmnet_data3")

	if werr := <-writeErrCh; werr != nil {
		t.Fatalf("bidirectional handover write error: %v", werr)
	}
	if rerr := <-readErrCh; rerr != nil {
		t.Fatalf("bidirectional handover read error: %v", rerr)
	}
	gotSum := <-readHashCh
	if !bytes.Equal(gotSum[:], wantSum[:]) {
		t.Fatalf("SHA256 mismatch across handover: got=%s want=%s", hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
	}
	if bridge.accepted.Load() < 2 {
		t.Fatalf("expected at least 2 underlying connections through fault bridge (conn 1 + conn 2), got %d", bridge.accepted.Load())
	}

	// Verify clean stream closure frees client stream tracking and unacked send window memory.
	mcs := stream.(*meshTCPStream)
	if err := stream.Close(); err != nil {
		t.Fatalf("stream.Close: %v", err)
	}
	if mcs.txWin.BufferedBytes() != 0 {
		t.Fatalf("expected 0 buffered bytes after close, got %d", mcs.txWin.BufferedBytes())
	}
	mobileNode.tcpMu.Lock()
	remStreams := len(mobileNode.clientStreams)
	mobileNode.tcpMu.Unlock()
	if remStreams != 0 {
		t.Fatalf("expected 0 remaining clientStreams after close, got %d", remStreams)
	}
}
