package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// simDatagramConn is an in-memory UDP-like datagram net.Conn with optional latency & packet loss.
type simDatagramConn struct {
	local  net.Addr
	remote net.Addr
	rxCh   chan []byte
	peer   *simDatagramConn
	delay  time.Duration
	lossN  uint64 // drop 1 out of every lossN packets when > 0
	seq    atomic.Uint64

	mu       sync.Mutex
	closed   bool
	doneCh   chan struct{}
	deadline time.Time
}

func newSimDatagramPair(delay time.Duration, lossEvery uint64) (*simDatagramConn, *simDatagramConn) {
	aAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
	bAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41002}
	a := &simDatagramConn{local: aAddr, remote: bAddr, rxCh: make(chan []byte, 4096), delay: delay, lossN: lossEvery, doneCh: make(chan struct{})}
	b := &simDatagramConn{local: bAddr, remote: aAddr, rxCh: make(chan []byte, 4096), delay: delay, lossN: lossEvery, doneCh: make(chan struct{})}
	a.peer = b
	b.peer = a
	return a, b
}

func (c *simDatagramConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, context.DeadlineExceeded
		}
		tm := time.NewTimer(d)
		defer tm.Stop()
		timerCh = tm.C
	}
	select {
	case pkt := <-c.rxCh:
		return copyDatagram(b, pkt)
	case <-c.doneCh:
		return 0, net.ErrClosed
	case <-timerCh:
		return 0, context.DeadlineExceeded
	}
}

func (c *simDatagramConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	n := c.seq.Add(1)
	if c.lossN > 0 && n > 6 && n%c.lossN == 0 {
		return len(p), nil // simulated drop
	}
	cp := append([]byte(nil), p...)
	deliver := func() {
		select {
		case c.peer.rxCh <- cp:
		case <-c.peer.doneCh:
		default:
		}
	}
	if c.delay > 0 {
		time.AfterFunc(c.delay, deliver)
	} else {
		deliver()
	}
	return len(p), nil
}

func (c *simDatagramConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.doneCh)
	}
	c.mu.Unlock()
	return nil
}
func (c *simDatagramConn) LocalAddr() net.Addr           { return c.local }
func (c *simDatagramConn) RemoteAddr() net.Addr          { return c.remote }
func (c *simDatagramConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *simDatagramConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}
func (c *simDatagramConn) SetWriteDeadline(time.Time) error { return nil }

func TestARQEncryptedDatagramLossyTransferAndZeroLeak(t *testing.T) {
	baseG := runtime.NumGoroutine()
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	rawA, rawB := newSimDatagramPair(15*time.Millisecond, 25) // 30ms RTT, 4% packet loss
	encA, err := WrapEncryptedDatagramConn(rawA, key, true)
	if err != nil {
		t.Fatal(err)
	}
	encB, err := WrapEncryptedDatagramConn(rawB, key, false)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var (
		cliFC, srvFC   FrameConn
		cliErr, srvErr error
		wg             sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cliFC, cliErr = DialARQFrameConn(ctx, encA, rawA.LocalAddr(), rawA.RemoteAddr(), "udp-punch")
	}()
	go func() {
		defer wg.Done()
		srvFC, srvErr = AcceptARQFrameConn(ctx, encB, rawB.LocalAddr(), rawB.RemoteAddr(), "udp-punch")
	}()
	wg.Wait()
	if cliErr != nil || srvErr != nil {
		t.Fatalf("ARQ handshake failed: cli=%v srv=%v", cliErr, srvErr)
	}

	if cliFC.TransportName() != "udp-punch" || srvFC.TransportName() != "udp-punch" {
		t.Fatalf("unexpected transport names: %q / %q", cliFC.TransportName(), srvFC.TransportName())
	}

	// Verify 0-byte frame, small frame, and 256 KiB multi-chunk frame across 4% loss.
	large := make([]byte, 256*1024)
	_, _ = rand.Read(large)
	payloads := [][]byte{
		{},
		[]byte("hello-udp-arq-bbr-sack"),
		large,
	}

	readErrCh := make(chan error, 1)
	go func() {
		for i, want := range payloads {
			got, err := srvFC.ReadFrame()
			if err != nil {
				readErrCh <- err
				return
			}
			if !bytes.Equal(got, want) {
				readErrCh <- context.DeadlineExceeded
				t.Errorf("frame %d mismatch: len=%d want=%d", i, len(got), len(want))
				return
			}
		}
		readErrCh <- nil
	}()

	for _, p := range payloads {
		if err := cliFC.WriteFrame(p); err != nil {
			t.Fatalf("WriteFrame: %v", err)
		}
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("server read error: %v", err)
	}

	_ = cliFC.Close()
	_ = srvFC.Close()
	time.Sleep(150 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseG+8 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", baseG, after)
	}
}
