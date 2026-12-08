package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestFailoverDialerSwitchesToRelayOnDirectFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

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

	var directCalls atomic.Int32
	var relayCalls atomic.Int32

	fd := &FailoverDialer{
		DirectTimeout: 200 * time.Millisecond,
		Cooldown:      5 * time.Second,
		DirectDial: func(ctx context.Context, addr string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, errors.New("simulated ISP block / RST")
		},
		RelayDial: func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
			relayCalls.Add(1)
			return net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		},
	}

	// First call: tries direct once, fails, falls back to relay.
	c1, err := fd.Dial(context.Background(), "203.0.113.1:443")
	if err != nil {
		t.Fatalf("first Dial failed: %v", err)
	}
	msg := []byte("FAILOVER_RELAY_OK")
	_, _ = c1.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	_ = c1.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload mismatch: got %q", got)
	}

	// Second call within cooldown: skips direct dial completely and goes straight to relay.
	c2, err := fd.Dial(context.Background(), "203.0.113.1:443")
	if err != nil {
		t.Fatalf("second Dial failed: %v", err)
	}
	_ = c2.Close()

	if directCalls.Load() != 1 {
		t.Fatalf("expected 1 direct attempt before cooldown, got %d", directCalls.Load())
	}
	if relayCalls.Load() != 2 {
		t.Fatalf("expected 2 relay calls, got %d", relayCalls.Load())
	}
}

type plainRWC struct {
	io.Reader
	io.Writer
	io.Closer
	deadlineSet bool
}

func (p *plainRWC) SetDeadline(time.Time) error      { p.deadlineSet = true; return nil }
func (p *plainRWC) SetReadDeadline(time.Time) error  { p.deadlineSet = true; return nil }
func (p *plainRWC) SetWriteDeadline(time.Time) error { p.deadlineSet = true; return nil }

func TestFailoverDialerContextCancelAndEdgeCases(t *testing.T) {
	// 1. Nil receiver / nil RelayDial
	var nilFD *FailoverDialer
	if _, err := nilFD.DialConn(context.Background(), "127.0.0.1:80"); err == nil {
		t.Fatal("expected error for nil FailoverDialer")
	}
	if _, err := (&FailoverDialer{}).DialConn(context.Background(), "127.0.0.1:80"); err == nil {
		t.Fatal("expected error for nil RelayDial")
	}

	// 2. Caller context cancellation must NOT poison cooldown or invoke RelayDial
	var directCalls, relayCalls atomic.Int32
	fd := &FailoverDialer{
		DirectTimeout: 2 * time.Second,
		Cooldown:      10 * time.Second,
		DirectDial: func(ctx context.Context, addr string) (net.Conn, error) {
			directCalls.Add(1)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
		RelayDial: func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
			relayCalls.Add(1)
			return nil, errors.New("should not be called on caller cancel")
		},
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fd.Dial(canceledCtx, "203.0.113.5:443"); err == nil {
		t.Fatal("expected error on canceled context")
	}
	if relayCalls.Load() != 0 {
		t.Fatalf("RelayDial should not have been called on canceled ctx, got %d", relayCalls.Load())
	}

	// Subsequent call with live context must still use DirectDial (cooldown was NOT poisoned).
	conn, err := fd.DialConn(context.Background(), "203.0.113.5:443")
	if err != nil {
		t.Fatalf("expected DirectDial to succeed, got: %v", err)
	}
	_ = conn.Close()
	if directCalls.Load() != 1 {
		t.Fatalf("expected 1 direct dial on live context, got %d", directCalls.Load())
	}

	// 3. Wrap non-net.Conn io.ReadWriteCloser via rwcNetConn and verify Addr/Deadline methods.
	r1, r2 := io.Pipe()
	defer r1.Close()
	defer r2.Close()
	prwc := &plainRWC{Reader: r1, Writer: r2, Closer: r1}
	fdWrap := &FailoverDialer{
		DirectDial: func(ctx context.Context, addr string) (net.Conn, error) {
			return nil, errors.New("direct blocked")
		},
		RelayDial: func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
			return prwc, nil
		},
	}
	nc, err := fdWrap.DialConn(context.Background(), "203.0.113.9:443")
	if err != nil {
		t.Fatalf("DialConn rwc wrapper failed: %v", err)
	}
	if nc.LocalAddr().Network() != "tcp" || nc.RemoteAddr().String() == "" {
		t.Fatalf("unexpected dummy addrs: %v / %v", nc.LocalAddr(), nc.RemoteAddr())
	}
	_ = nc.SetDeadline(time.Now().Add(time.Second))
	_ = nc.SetReadDeadline(time.Now().Add(time.Second))
	_ = nc.SetWriteDeadline(time.Now().Add(time.Second))
	if !prwc.deadlineSet {
		t.Fatal("expected deadline forwarding on rwcNetConn")
	}
	_ = nc.Close()
}
