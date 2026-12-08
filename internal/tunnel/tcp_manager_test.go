package tunnel

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/protocol"
)

type shortChunkConn struct {
	net.Conn
	maxStep int
}

func (s *shortChunkConn) Write(p []byte) (int, error) {
	if len(p) > s.maxStep {
		p = p[:s.maxStep]
	}
	return s.Conn.Write(p)
}

func TestTCPManagerDialReorderShortWriteAndClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srvReceived := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 16)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		srvReceived <- append([]byte(nil), buf...)
		_, _ = c.Write([]byte("SERVER-REPLY-123"))
	}()

	var (
		dataMu   sync.Mutex
		gotData  []byte
		gotSeqs  []uint64
		closedCh = make(chan uint64, 2)
	)
	mgr := NewTCPManager(
		func(_ string, seq uint64, data []byte) {
			dataMu.Lock()
			gotSeqs = append(gotSeqs, seq)
			gotData = append(gotData, data...)
			dataMu.Unlock()
		},
		func(_ string, finalSeq uint64, _ string) {
			select {
			case closedCh <- finalSeq:
			default:
			}
		},
	)
	defer mgr.CloseAll()

	if _, err := mgr.Dial(protocol.TCPDialRequest{}); err == nil {
		t.Fatal("expected empty address to fail")
	}
	if _, err := mgr.Dial(protocol.TCPDialRequest{Address: "127.0.0.1:1", TimeoutSec: 1}); err == nil {
		t.Fatal("expected closed port dial to fail")
	}

	resp, err := mgr.Dial(protocol.TCPDialRequest{
		Address:    ln.Addr().String(),
		TimeoutSec: 2,
	})
	if err != nil || resp.StreamID == "" {
		t.Fatalf("Dial failed: resp=%+v err=%v", resp, err)
	}

	// Wrap underlying conn to exercise writeFull across partial 3-byte writes.
	mgr.mu.Lock()
	mc := mgr.conns[resp.StreamID]
	mc.conn = &shortChunkConn{Conn: mc.conn, maxStep: 3}
	mgr.mu.Unlock()

	if err := mgr.WriteSeq(resp.StreamID, 1, "%%%not-base64%%%"); err == nil {
		t.Fatal("expected invalid base64 to fail")
	}
	if err := mgr.WriteSeq("missing-stream", 1, base64.StdEncoding.EncodeToString([]byte("x"))); err == nil {
		t.Fatal("expected unknown stream to fail")
	}

	// Push out-of-order seq=3, seq=2, duplicate seq=2, then missing seq=1 (total 16 bytes), plus unsequenced Write().
	if err := mgr.Write(resp.StreamID, ""); err != nil {
		t.Fatalf("Write(empty): %v", err)
	}
	if err := mgr.WriteSeq(resp.StreamID, 3, base64.StdEncoding.EncodeToString([]byte("012345"))); err != nil {
		t.Fatalf("WriteSeq(3): %v", err)
	}
	if err := mgr.WriteSeq(resp.StreamID, 2, base64.StdEncoding.EncodeToString([]byte("ABCDEF"))); err != nil {
		t.Fatalf("WriteSeq(2): %v", err)
	}
	if err := mgr.WriteSeq(resp.StreamID, 1, base64.StdEncoding.EncodeToString([]byte("HEAD"))); err != nil {
		t.Fatalf("WriteSeq(1): %v", err)
	}

	select {
	case got := <-srvReceived:
		if string(got) != "HEADABCDEF012345" {
			t.Fatalf("reordered payload mismatch: got %q", string(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reassembled TCP stream at server")
	}

	select {
	case finalSeq := <-closedCh:
		if finalSeq == 0 {
			t.Fatalf("expected non-zero finalSeq after server reply")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for onClose callback")
	}

	dataMu.Lock()
	replyStr := string(gotData)
	dataMu.Unlock()
	if replyStr != "SERVER-REPLY-123" {
		t.Fatalf("got server reply %q, want SERVER-REPLY-123", replyStr)
	}
}

func TestTCPManagerIdleGapTimeoutEvictsStalledStream(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	mgr := NewTCPManager(nil, nil)
	defer mgr.CloseAll()

	now := time.Now()
	rb := newReorderBufferWithClock(60*time.Millisecond, func() time.Time { return time.Now() })
	_ = now

	mgr.mu.Lock()
	mgr.conns["stalled-1"] = &managedTCPConn{
		conn:    c1,
		reorder: rb,
	}
	mgr.mu.Unlock()

	// Send seq=2 without ever sending seq=1; background gap timer must evict and close stream automatically.
	payload := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("X"), 4096))
	if err := mgr.WriteSeq("stalled-1", 2, payload); err != nil {
		t.Fatalf("WriteSeq(2): %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		_, exists := mgr.conns["stalled-1"]
		mgr.mu.Unlock()
		if !exists {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	mgr.mu.Lock()
	_, stillThere := mgr.conns["stalled-1"]
	mgr.mu.Unlock()
	if stillThere {
		t.Fatal("expected stalled stream with unresolved sequence gap to be evicted by gapTimer")
	}
	if rb.HasPending() {
		t.Fatal("expected reorder pending chunks to be released on gap timeout")
	}
}

func TestReorderBufferFinalSeqAndUnsequencedCopy(t *testing.T) {
	rb := NewReorderBuffer()
	src := []byte("legacy")
	out, err := rb.Push(0, src)
	if err != nil || len(out) != 1 || string(out[0]) != "legacy" {
		t.Fatalf("Push(0): out=%v err=%v", out, err)
	}
	src[0] = 'Z'
	if string(out[0]) != "legacy" {
		t.Fatal("Push(0) aliased caller slice instead of returning defensive copy")
	}
	if empty, err := rb.Push(0, nil); err != nil || empty != nil {
		t.Fatalf("Push(0, nil): out=%v err=%v", empty, err)
	}

	if rb.IsComplete() {
		t.Fatal("should not be complete before SetFinalSeq")
	}
	rb.SetFinalSeq(2)
	if rb.IsComplete() {
		t.Fatal("should not be complete before seq 1..2 arrive")
	}
	if _, err := rb.Push(3, []byte("beyond-final")); err == nil || !strings.Contains(err.Error(), "exceeds final seq") {
		t.Fatalf("expected seq > finalSeq to fail, got %v", err)
	}
	_, _ = rb.Push(1, []byte("a"))
	_, _ = rb.Push(2, []byte("b"))
	if !rb.IsComplete() {
		t.Fatal("expected IsComplete() == true after draining 1..2")
	}
}
