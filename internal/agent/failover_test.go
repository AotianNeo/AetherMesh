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
