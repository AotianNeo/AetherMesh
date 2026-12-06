package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestDialAutoFallbackToRealTCP(t *testing.T) {
	accepted := make(chan FrameConn, 1)
	acceptedID := make(chan string, 1)
	srv, err := Listen("127.0.0.1:0", "", "server-route-id", ModeAuto, func(remoteID string, c FrameConn) {
		acceptedID <- remoteID
		accepted <- c
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tcpTarget := fmt.Sprintf("127.0.0.1:%d", srv.TCPPort())
	conn, remoteID, err := DialAuto(ctx, tcpTarget, "127.0.0.1:1", DialOptions{
		Mode:         ModeAuto,
		LocalRouteID: "client-route-id",
	})
	if err != nil {
		t.Fatalf("DialAuto: %v", err)
	}
	defer conn.Close()

	if remoteID != "server-route-id" {
		t.Fatalf("expected server-route-id, got %q", remoteID)
	}
	if got := <-acceptedID; got != "client-route-id" {
		t.Fatalf("expected client-route-id, got %q", got)
	}
	srvConn := <-accepted
	defer srvConn.Close()

	msg := []byte("real-tcp-direct-ok")
	if err := conn.WriteFrame(msg); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	gotMsg, err := srvConn.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(gotMsg, msg) {
		t.Fatalf("got %q, want %q", gotMsg, msg)
	}
}

func TestFrameSizeCapRejected(t *testing.T) {
	var hdr [4]byte
	hdr[0] = 0x7f // > 16 MiB
	if _, err := readLenFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatalf("expected oversized frame to be rejected")
	}
}

func TestStealthHandshakeAuthReplayAndActiveProbeRejection(t *testing.T) {
	linkKey := []byte("0123456789abcdef0123456789abcdef")
	accepted := make(chan string, 2)
	srv, err := Listen("127.0.0.1:0", "", "server-stealth-id", ModeTCP, func(remoteID string, c FrameConn) {
		accepted <- remoteID
		_ = c.Close()
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()
	srv.SetLinkKey(linkKey)

	addr := fmt.Sprintf("127.0.0.1:%d", srv.TCPPort())

	// 1. Valid LinkKey succeeds.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, remoteID, err := DialTCP(ctx, addr, DialOptions{
		Mode:         ModeTCP,
		LocalRouteID: "client-stealth-id",
		LinkKey:      linkKey,
	})
	if err != nil {
		t.Fatalf("DialTCP stealth failed: %v", err)
	}
	_ = conn.Close()
	if remoteID != "server-stealth-id" {
		t.Fatalf("expected server-stealth-id, got %q", remoteID)
	}
	if got := <-accepted; got != "client-stealth-id" {
		t.Fatalf("expected client-stealth-id, got %q", got)
	}

	// 2. Wrong LinkKey is silently rejected.
	if _, _, err := DialTCP(ctx, addr, DialOptions{
		Mode:         ModeTCP,
		LocalRouteID: "attacker-id",
		LinkKey:      []byte("wrong-key-wrong-key-wrong-key-00"),
	}); err == nil {
		t.Fatalf("expected wrong LinkKey to fail")
	}

	// 3. Active HTTP probe receives 0 bytes and connection closes.
	probeConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial probe: %v", err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	_ = probeConn.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	buf := make([]byte, 64)
	n, _ := probeConn.Read(buf)
	_ = probeConn.Close()
	if n != 0 {
		t.Fatalf("expected 0 bytes sent to active probe, got %d (%q)", n, buf[:n])
	}

	// 4. Replay of captured client stealth hello frame is rejected.
	capturedFrame, err := buildStealthHelloFrame("replayer-id", linkKey, time.Now().UTC())
	if err != nil {
		t.Fatalf("buildStealthHelloFrame: %v", err)
	}
	if bytes.Contains(capturedFrame, []byte("AEM1")) || bytes.Contains(capturedFrame, []byte("replayer-id")) {
		t.Fatalf("stealth frame leaked plaintext magic or route ID")
	}
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	fc1 := wrapTCPConn(c1)
	if err := fc1.WriteFrame(capturedFrame); err != nil {
		t.Fatalf("write c1: %v", err)
	}
	if _, err := fc1.ReadFrame(); err != nil {
		t.Fatalf("expected first submission to receive server response, got %v", err)
	}
	_ = fc1.Close()
	<-accepted

	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	fc2 := wrapTCPConn(c2)
	replayStart := time.Now()
	_ = fc2.WriteFrame(capturedFrame)
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	replayRaw, readErr := io.ReadAll(c2)
	replayElapsed := time.Since(replayStart)
	_ = fc2.Close()
	if len(replayRaw) != 0 {
		t.Fatalf("expected 0 bytes on replay rejection, got %d (%q)", len(replayRaw), replayRaw)
	}
	if readErr != nil {
		t.Fatalf("expected clean EOF (0 bytes) on replay rejection, got %v", readErr)
	}
	if replayElapsed < 15*time.Millisecond {
		t.Fatalf("expected >=15ms anti-timing jitter on replay rejection, got %v", replayElapsed)
	}
}

func TestServerAllowInboundIPRateLimit(t *testing.T) {
	s := &Server{
		ipHits: make(map[string][]time.Time),
	}

	for i := 0; i < maxInboundPerIPPerMin+25; i++ {
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + i}
		if !s.allowInboundIP(addr) {
			t.Fatalf("loopback IP unexpectedly rate-limited at iteration %d", i)
		}
	}

	remoteA := net.IPv4(203, 0, 113, 10)
	for i := 0; i < maxInboundPerIPPerMin; i++ {
		addr := &net.TCPAddr{IP: remoteA, Port: 30000 + i}
		if !s.allowInboundIP(addr) {
			t.Fatalf("non-loopback IP rejected before limit at %d", i)
		}
	}
	for extra := 0; extra < 5; extra++ {
		addr := &net.TCPAddr{IP: remoteA, Port: 50000 + extra}
		if s.allowInboundIP(addr) {
			t.Fatalf("non-loopback IP exceeded maxInboundPerIPPerMin (%d) at extra=%d", maxInboundPerIPPerMin, extra)
		}
	}

	remoteB := &net.TCPAddr{IP: net.IPv4(203, 0, 113, 11), Port: 443}
	if !s.allowInboundIP(remoteB) {
		t.Fatalf("distinct non-loopback IP should not be blocked by remoteA limit")
	}
}

func TestStealthHandshakeZeroByteActiveProbesAndTimingJitter(t *testing.T) {
	linkKey := []byte("abcdef0123456789abcdef0123456789")
	srv, err := Listen("127.0.0.1:0", "", "server-probe-test", ModeTCP, func(_ string, c FrameConn) {
		_ = c.Close()
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer srv.Close()
	srv.SetLinkKey(linkKey)

	addr := fmt.Sprintf("127.0.0.1:%d", srv.TCPPort())

	probes := []struct {
		name    string
		payload []byte
	}{
		{"http-get", []byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")},
		{"tls-client-hello-like", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00}},
		{"valid-len-garbage", func() []byte {
			b := make([]byte, 4+80)
			b[3] = 80
			_, _ = rand.Read(b[4:])
			return b
		}()},
	}

	for _, tc := range probes {
		t.Run(tc.name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			start := time.Now()
			if _, err := c.Write(tc.payload); err != nil {
				_ = c.Close()
				t.Fatalf("write probe: %v", err)
			}
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			got, readErr := io.ReadAll(c)
			elapsed := time.Since(start)
			_ = c.Close()

			if len(got) != 0 {
				t.Fatalf("probe %s received %d bytes (%q), expected 0", tc.name, len(got), got)
			}
			if readErr != nil && !errors.Is(readErr, syscall.ECONNRESET) {
				t.Fatalf("probe %s expected clean EOF or ECONNRESET (0 bytes), got %v", tc.name, readErr)
			}
			if elapsed < 15*time.Millisecond {
				t.Fatalf("probe %s closed too quickly (%v), expected >=15ms anti-timing jitter", tc.name, elapsed)
			}
		})
	}
}
