package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

// FailoverDialer tries direct TCP first (with DirectTimeout). If the target server
// is blocked, reset, or unreachable on the current network, it enters a cooldown
// window and automatically routes traffic through RelayDial (e.g., an online
// home PC or router node over WebRTC/Mesh P2P).
type FailoverDialer struct {
	DirectTimeout time.Duration
	Cooldown      time.Duration
	RelayDial     DialFunc
	DirectDial    func(ctx context.Context, addr string) (net.Conn, error)

	mu          sync.Mutex
	relayUntil  time.Time
	lastLogTime time.Time
}

// Dial implements DialFunc with automatic direct -> relay failover.
func (f *FailoverDialer) Dial(ctx context.Context, targetAddr string) (io.ReadWriteCloser, error) {
	return f.DialConn(ctx, targetAddr)
}

// DialConn returns a net.Conn-compatible connection using direct TCP or RelayDial fallback.
func (f *FailoverDialer) DialConn(ctx context.Context, targetAddr string) (net.Conn, error) {
	if f.RelayDial == nil {
		return nil, errors.New("failover: RelayDial is nil")
	}

	directTimeout := f.DirectTimeout
	if directTimeout <= 0 {
		directTimeout = 3 * time.Second
	}
	cooldown := f.Cooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}

	f.mu.Lock()
	useRelayDirectly := time.Now().Before(f.relayUntil)
	f.mu.Unlock()

	if !useRelayDirectly {
		dctx, cancel := context.WithTimeout(ctx, directTimeout)
		var conn net.Conn
		var err error
		if f.DirectDial != nil {
			conn, err = f.DirectDial(dctx, targetAddr)
		} else {
			conn, err = (&net.Dialer{Timeout: directTimeout}).DialContext(dctx, "tcp", targetAddr)
		}
		cancel()
		if err == nil {
			return conn, nil
		}

		f.mu.Lock()
		f.relayUntil = time.Now().Add(cooldown)
		shouldLog := time.Since(f.lastLogTime) > 5*time.Second
		if shouldLog {
			f.lastLogTime = time.Now()
		}
		f.mu.Unlock()

		if shouldLog {
			log.Printf("[failover] direct dial %s failed (%v); switching to Mesh/P2P relay for %s",
				targetAddr, err, cooldown)
		}
	}

	rwc, err := f.RelayDial(ctx, targetAddr)
	if err != nil {
		return nil, fmt.Errorf("failover relay %s: %w", targetAddr, err)
	}
	if nc, ok := rwc.(net.Conn); ok {
		return nc, nil
	}
	return &rwcNetConn{ReadWriteCloser: rwc}, nil
}

type rwcNetConn struct {
	io.ReadWriteCloser
}

func (c *rwcNetConn) LocalAddr() net.Addr                { return dummyAddr("aethermesh-local") }
func (c *rwcNetConn) RemoteAddr() net.Addr               { return dummyAddr("aethermesh-relay") }
func (c *rwcNetConn) SetDeadline(t time.Time) error      { return nil }
func (c *rwcNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rwcNetConn) SetWriteDeadline(t time.Time) error { return nil }

type dummyAddr string

func (a dummyAddr) Network() string { return "tcp" }
func (a dummyAddr) String() string  { return string(a) }
