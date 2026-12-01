package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestTCPPacketEncodeDecodeAndChecksum(t *testing.T) {
	src := net.IPv4(192, 168, 1, 10)
	dst := net.IPv4(192, 168, 1, 20)
	raw := BuildTCPPacket(src, dst, TCPPacket{
		SrcPort: 40001,
		DstPort: 9528,
		Seq:     123456,
		Ack:     654321,
		Flags:   FlagSYN | FlagACK,
		Window:  65535,
		Options: synTCPOptions(),
		Payload: []byte("hello-visiontcp"),
	})
	if got := ComputeTCPChecksum(src, dst, raw); got != 0 {
		t.Fatalf("expected valid RFC 793 checksum sum to 0, got %#x", got)
	}
	parsed, err := ParseTCPPacket(raw)
	if err != nil {
		t.Fatalf("ParseTCPPacket: %v", err)
	}
	if parsed.SrcPort != 40001 || parsed.DstPort != 9528 || parsed.Seq != 123456 || parsed.Ack != 654321 {
		t.Fatalf("header mismatch: %+v", parsed)
	}
	if string(parsed.Payload) != "hello-visiontcp" {
		t.Fatalf("payload mismatch: %q", parsed.Payload)
	}
}

type memPacketIO struct {
	ip     net.IP
	port   uint16
	peer   *memPacketIO
	peerS  *VisionTCPConn
	dropN  atomic.Int64
	lossAt uint64
}

func (m *memPacketIO) LocalIP() net.IP     { return m.ip }
func (m *memPacketIO) LocalPort() uint16 { return m.port }
func (m *memPacketIO) Close() error      { return nil }
func (m *memPacketIO) SendPacket(_ net.IP, _ uint16, tcpSegment []byte) error {
	pkt, err := ParseTCPPacket(tcpSegment)
	if err != nil {
		return err
	}
	n := uint64(m.dropN.Add(1))
	// Deterministically drop 10% of data packets (never drop initial SYN/SYN-ACK/FIN)
	if m.lossAt > 0 && pkt.Flags&FlagSYN == 0 && pkt.Flags&FlagFIN == 0 && n%m.lossAt == 0 {
		return nil
	}
	go m.peerS.HandlePacket(pkt)
	return nil
}

func TestVisionTCPSessionHandshakeAndLossyTransfer(t *testing.T) {
	cIP := net.IPv4(10, 0, 0, 1)
	sIP := net.IPv4(10, 0, 0, 2)
	cIO := &memPacketIO{ip: cIP, port: 51001, lossAt: 10}
	sIO := &memPacketIO{ip: sIP, port: 9528, lossAt: 10}
	cIO.peer = sIO
	sIO.peer = cIO

	clientRaw := NewVisionTCPConn(cIO, sIP, 9528, true, nil)
	serverRaw := NewVisionTCPConn(sIO, cIP, 51001, false, nil)
	cIO.peerS = serverRaw
	sIO.peerS = clientRaw
	defer clientRaw.Close()
	defer serverRaw.Close()

	if err := serverRaw.AcceptSYN(TCPPacket{SrcPort: 51001, DstPort: 9528, Seq: clientRaw.tcpSeq, Flags: FlagSYN}); err != nil {
		t.Fatalf("AcceptSYN: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := clientRaw.DialHandshake(ctx); err != nil {
		t.Fatalf("DialHandshake: %v", err)
	}

	srvFCCh := make(chan *sctpFrameConn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		fc, err := acceptSCTPFrameConn(ctx, serverRaw, serverRaw.LocalAddr(), serverRaw.RemoteAddr())
		if err != nil {
			srvErrCh <- err
			return
		}
		srvFCCh <- fc
	}()

	client, err := dialSCTPFrameConn(ctx, clientRaw, clientRaw.LocalAddr(), clientRaw.RemoteAddr())
	if err != nil {
		t.Fatalf("dialSCTPFrameConn: %v", err)
	}
	defer client.Close()

	var server *sctpFrameConn
	select {
	case server = <-srvFCCh:
		defer server.Close()
	case serr := <-srvErrCh:
		t.Fatalf("acceptSCTPFrameConn: %v", serr)
	case <-ctx.Done():
		t.Fatalf("timeout waiting for server SCTP association")
	}

	// Send 64 KB across 10% packet loss in 4 KB frames plus one 150 KB multi-chunk frame.
	payload := make([]byte, 64*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	bigFrame := make([]byte, 150*1024)
	if _, err := rand.Read(bigFrame); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); off += 4096 {
			end := off + 4096
			if end > len(payload) {
				end = len(payload)
			}
			if err := client.WriteFrame(payload[off:end]); err != nil {
				errCh <- err
				return
			}
		}
		if err := client.WriteFrame(bigFrame); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	var got bytes.Buffer
	for got.Len() < len(payload) {
		fr, err := server.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		got.Write(fr)
	}
	gotBig, err := server.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame big: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("lossy VisionTCP transfer corrupted bytes")
	}
	if !bytes.Equal(gotBig, bigFrame) {
		t.Fatalf("lossy multi-chunk VisionTCP transfer corrupted bytes")
	}
}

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

	msg := []byte("visiontcp-fallback-real-tcp-ok")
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

func TestVisionTCPPrivilegeHintNonEmptyWhenUnsupported(t *testing.T) {
	if !VisionTCPSupported() && VisionTCPPrivilegeHint() == "" {
		t.Fatalf("expected non-empty privilege hint when VisionTCP is unsupported")
	}
}

type reentrantCloseIO struct {
	sess *VisionTCPConn
}

func (r *reentrantCloseIO) SendPacket(net.IP, uint16, []byte) error { return nil }
func (r *reentrantCloseIO) LocalIP() net.IP                         { return net.IPv4(127, 0, 0, 1) }
func (r *reentrantCloseIO) LocalPort() uint16                       { return 40001 }
func (r *reentrantCloseIO) Close() error {
	if r.sess != nil {
		return r.sess.Close()
	}
	return nil
}

func TestVisionTCPClientCloseNoDeadlock(t *testing.T) {
	ioObj := &reentrantCloseIO{}
	sess := NewVisionTCPConn(ioObj, net.IPv4(127, 0, 0, 1), 40002, true, nil)
	ioObj.sess = sess

	done := make(chan struct{})
	go func() {
		_ = sess.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("VisionTCPConn.Close deadlocked on reentrant io.Close")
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
	// First submission succeeds.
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

	// Second submission (replay) is rejected with 0 bytes and anti-timing jitter.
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

	// Loopback addresses are never throttled past maxInboundPerIPPerMin.
	for i := 0; i < maxInboundPerIPPerMin+25; i++ {
		addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000 + i}
		if !s.allowInboundIP(addr) {
			t.Fatalf("loopback IP unexpectedly rate-limited at iteration %d", i)
		}
	}

	// Non-loopback IP is allowed up to maxInboundPerIPPerMin across arbitrary ports, then rejected.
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

	// Distinct non-loopback IP retains an independent quota.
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

func TestTCPPacketIPv6EncodeDecodeAndChecksum(t *testing.T) {
	src := net.ParseIP("2408:8340:228:c660::1")
	dst := net.ParseIP("2408:8340:228:c660::2")
	raw := BuildTCPPacket(src, dst, TCPPacket{
		SrcPort: 40001,
		DstPort: 9528,
		Seq:     987654,
		Ack:     456789,
		Flags:   FlagSYN | FlagACK,
		Window:  65535,
		Options: synTCPOptions(),
		Payload: []byte("hello-visiontcp-ipv6"),
	})
	if got := ComputeTCPChecksum(src, dst, raw); got != 0 {
		t.Fatalf("expected valid RFC 8200 IPv6 checksum sum to 0, got %#x", got)
	}
	// Corrupt one payload bit and confirm checksum detects it.
	corrupted := append([]byte(nil), raw...)
	corrupted[len(corrupted)-1] ^= 0x01
	if got := ComputeTCPChecksum(src, dst, corrupted); got == 0 {
		t.Fatalf("expected corrupted IPv6 TCP packet to have non-zero checksum")
	}

	parsed, err := ParseTCPPacket(raw)
	if err != nil {
		t.Fatalf("ParseTCPPacket: %v", err)
	}
	if parsed.SrcPort != 40001 || parsed.DstPort != 9528 || parsed.Seq != 987654 || parsed.Ack != 456789 {
		t.Fatalf("header mismatch: %+v", parsed)
	}
	if string(parsed.Payload) != "hello-visiontcp-ipv6" {
		t.Fatalf("payload mismatch: %q", parsed.Payload)
	}
}

func TestVisionTCPSessionIPv6HandshakeAndLossyTransfer(t *testing.T) {
	cIP := net.ParseIP("2408:8340:228:c660::1")
	sIP := net.ParseIP("2408:8340:228:c660::2")
	cIO := &memPacketIO{ip: cIP, port: 51002, lossAt: 10}
	sIO := &memPacketIO{ip: sIP, port: 9529, lossAt: 10}
	cIO.peer = sIO
	sIO.peer = cIO

	clientRaw := NewVisionTCPConn(cIO, sIP, 9529, true, nil)
	serverRaw := NewVisionTCPConn(sIO, cIP, 51002, false, nil)
	cIO.peerS = serverRaw
	sIO.peerS = clientRaw
	defer clientRaw.Close()
	defer serverRaw.Close()

	if err := serverRaw.AcceptSYN(TCPPacket{SrcPort: 51002, DstPort: 9529, Seq: clientRaw.tcpSeq, Flags: FlagSYN}); err != nil {
		t.Fatalf("AcceptSYN: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := clientRaw.DialHandshake(ctx); err != nil {
		t.Fatalf("DialHandshake: %v", err)
	}

	linkKey := []byte("ipv6-stealth-datagram-link-key-32")
	cliStealth, err := newClientStealthDatagramConn(clientRaw, linkKey)
	if err != nil {
		t.Fatalf("newClientStealthDatagramConn: %v", err)
	}
	srvStealth, err := newServerStealthDatagramConn(serverRaw, [][]byte{linkKey}, newNonceReplayCache())
	if err != nil {
		t.Fatalf("newServerStealthDatagramConn: %v", err)
	}

	srvFCCh := make(chan *sctpFrameConn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		fc, err := acceptSCTPFrameConn(ctx, srvStealth, serverRaw.LocalAddr(), serverRaw.RemoteAddr())
		if err != nil {
			srvErrCh <- err
			return
		}
		srvFCCh <- fc
	}()

	client, err := dialSCTPFrameConn(ctx, cliStealth, clientRaw.LocalAddr(), clientRaw.RemoteAddr())
	if err != nil {
		t.Fatalf("dialSCTPFrameConn: %v", err)
	}
	defer client.Close()

	var server *sctpFrameConn
	select {
	case server = <-srvFCCh:
		defer server.Close()
	case serr := <-srvErrCh:
		t.Fatalf("acceptSCTPFrameConn: %v", serr)
	case <-ctx.Done():
		t.Fatalf("timeout waiting for IPv6 server SCTP association")
	}

	payload := make([]byte, 64*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); off += 4096 {
			end := off + 4096
			if end > len(payload) {
				end = len(payload)
			}
			if err := client.WriteFrame(payload[off:end]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	var got bytes.Buffer
	for got.Len() < len(payload) {
		fr, err := server.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		got.Write(fr)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("lossy IPv6 VisionTCP transfer corrupted bytes")
	}
}

func TestVisionTCPLoopbackIPv6(t *testing.T) {
	if !VisionTCPv6Supported() {
		t.Skip("VisionTCPv6Supported() is false (requires root privileges)")
	}
	ln, err := ListenVisionTCP("[::1]:0")
	if err != nil {
		t.Fatalf("ListenVisionTCP([::1]:0): %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvConnCh := make(chan FrameConn, 1)
	srvIDCh := make(chan string, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			srvErrCh <- aerr
			return
		}
		rid, herr := exchangeRouteID(ctx, c, "srv-v6-raw")
		if herr != nil {
			_ = c.Close()
			srvErrCh <- herr
			return
		}
		srvIDCh <- rid
		srvConnCh <- c
	}()

	target := net.JoinHostPort("::1", fmt.Sprintf("%d", ln.Port()))
	cliConn, cliRemoteID, err := DialVisionTCP(ctx, target, "cli-v6-raw")
	if err != nil {
		t.Fatalf("DialVisionTCP(%s): %v", target, err)
	}
	defer cliConn.Close()
	if cliRemoteID != "srv-v6-raw" {
		t.Fatalf("client saw remote route id %q, want srv-v6-raw", cliRemoteID)
	}

	var srvConn FrameConn
	select {
	case srvConn = <-srvConnCh:
		defer srvConn.Close()
	case aerr := <-srvErrCh:
		t.Fatalf("server accept/handshake failed: %v", aerr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for server on IPv6 raw socket")
	}
	if srvID := <-srvIDCh; srvID != "cli-v6-raw" {
		t.Fatalf("unexpected server-seen route id: %q", srvID)
	}

	msg := []byte("kernel-af-inet6-visiontcp-loopback-ok")
	if err := cliConn.WriteFrame(msg); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := srvConn.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func TestVisionTCPLoopbackIPv4(t *testing.T) {
	if !VisionTCPSupported() {
		t.Skip("VisionTCPSupported() is false (requires root privileges)")
	}
	ln, err := ListenVisionTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenVisionTCP(127.0.0.1:0): %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvConnCh := make(chan FrameConn, 1)
	srvIDCh := make(chan string, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			srvErrCh <- aerr
			return
		}
		rid, herr := exchangeRouteID(ctx, c, "srv-v4-raw")
		if herr != nil {
			_ = c.Close()
			srvErrCh <- herr
			return
		}
		srvIDCh <- rid
		srvConnCh <- c
	}()

	target := fmt.Sprintf("127.0.0.1:%d", ln.Port())
	cliConn, cliRemoteID, err := DialVisionTCP(ctx, target, "cli-v4-raw")
	if err != nil {
		t.Fatalf("DialVisionTCP(%s): %v", target, err)
	}
	defer cliConn.Close()
	if cliRemoteID != "srv-v4-raw" {
		t.Fatalf("client saw remote route id %q, want srv-v4-raw", cliRemoteID)
	}

	var srvConn FrameConn
	select {
	case srvConn = <-srvConnCh:
		defer srvConn.Close()
	case aerr := <-srvErrCh:
		t.Fatalf("server accept/handshake failed: %v", aerr)
	case <-time.After(3 * time.Second):
		t.Fatalf("timeout waiting for server on IPv4 raw socket")
	}
	if srvID := <-srvIDCh; srvID != "cli-v4-raw" {
		t.Fatalf("unexpected server-seen route id: %q", srvID)
	}

	msg := []byte("kernel-af-inet-visiontcp-loopback-ok")
	if err := cliConn.WriteFrame(msg); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := srvConn.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

type failingSendRawIO struct {
	closeOnce sync.Once
	mu        sync.Mutex
	sessions  []*VisionTCPConn
	sendErr   error
}

func (f *failingSendRawIO) LocalIP() net.IP     { return net.IPv6loopback }
func (f *failingSendRawIO) LocalPort() uint16 { return 40010 }
func (f *failingSendRawIO) SendPacket(net.IP, uint16, []byte) error {
	return f.sendErr
}
func (f *failingSendRawIO) Close() error {
	var list []*VisionTCPConn
	f.closeOnce.Do(func() {
		f.mu.Lock()
		list = f.sessions
		f.sessions = nil
		f.mu.Unlock()
	})
	for _, s := range list {
		_ = s.Close()
	}
	return nil
}

func TestVisionTCPRawIOCloseOrderNoDeadlock(t *testing.T) {
	ioObj := &failingSendRawIO{sendErr: syscall.EHOSTUNREACH}
	sess := NewVisionTCPConn(ioObj, net.ParseIP("2408:8340::1"), 41894, true, nil)
	ioObj.mu.Lock()
	ioObj.sessions = append(ioObj.sessions, sess)
	ioObj.mu.Unlock()

	done := make(chan struct{})
	go func() {
		_ = sess.DialHandshake(context.Background())
		_ = ioObj.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("DialHandshake + raw.Close deadlocked under sync.Once")
	}
}

type noopPacketIO struct {
	ip   net.IP
	port uint16
	mu   sync.Mutex
	pkts [][]byte
}

func (n *noopPacketIO) LocalIP() net.IP     { return n.ip }
func (n *noopPacketIO) LocalPort() uint16 { return n.port }
func (n *noopPacketIO) Close() error      { return nil }
func (n *noopPacketIO) SendPacket(_ net.IP, _ uint16, seg []byte) error {
	cp := make([]byte, len(seg))
	copy(cp, seg)
	n.mu.Lock()
	n.pkts = append(n.pkts, cp)
	n.mu.Unlock()
	return nil
}

func TestVisionTCPConnStatelessDatagramZeroOverhead(t *testing.T) {
	cliIO := &noopPacketIO{ip: net.IPv4(127, 0, 0, 1).To4(), port: 41001}
	srvIO := &noopPacketIO{ip: net.IPv4(127, 0, 0, 1).To4(), port: 41002}

	cli := NewVisionTCPConn(cliIO, srvIO.ip, srvIO.port, true, nil)
	srv := NewVisionTCPConn(srvIO, cliIO.ip, cliIO.port, false, nil)
	defer cli.Close()
	defer srv.Close()

	dgram := []byte("pure-stateless-datagram-zero-header-overhead")
	n, err := cli.Write(dgram)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(dgram) {
		t.Fatalf("wrote %d bytes, want %d", n, len(dgram))
	}

	cliIO.mu.Lock()
	if len(cliIO.pkts) != 1 {
		cliIO.mu.Unlock()
		t.Fatalf("expected exactly 1 raw TCP segment, got %d", len(cliIO.pkts))
	}
	rawSeg := cliIO.pkts[0]
	cliIO.mu.Unlock()

	pkt, err := ParseTCPPacket(rawSeg)
	if err != nil {
		t.Fatalf("ParseTCPPacket: %v", err)
	}
	if !bytes.Equal(pkt.Payload, dgram) {
		t.Fatalf("TCP payload modified: got %x, want %x", pkt.Payload, dgram)
	}

	srv.HandlePacket(pkt)

	buf := make([]byte, 256)
	gotN, err := srv.Read(buf)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(buf[:gotN], dgram) {
		t.Fatalf("received datagram %q, want %q", buf[:gotN], dgram)
	}

	srvIO.mu.Lock()
	ackCount := len(srvIO.pkts)
	srvIO.mu.Unlock()
	if ackCount != 0 {
		t.Fatalf("stateless VisionTCPConn must emit 0 standalone ACK packets on datagram receive, got %d", ackCount)
	}
}

func TestVisionTCPPacketConnInterface(t *testing.T) {
	var _ net.PacketConn = (*VisionTCPPacketConn)(nil)

	cIP := net.IPv4(10, 1, 0, 1).To4()
	sIP := net.IPv4(10, 1, 0, 2).To4()
	cIO := &memPacketIO{ip: cIP, port: 42001}
	sIO := &memPacketIO{ip: sIP, port: 42002}
	cIO.peer = sIO
	sIO.peer = cIO

	srvAcceptCh := make(chan *VisionTCPConn, 2)
	srvPC := NewVisionTCPPacketConn(
		&net.TCPAddr{IP: sIP, Port: 42002},
		func() (*VisionTCPConn, error) {
			c, ok := <-srvAcceptCh
			if !ok {
				return nil, net.ErrClosed
			}
			return c, nil
		},
		nil,
		func() error {
			close(srvAcceptCh)
			return nil
		},
	)
	defer srvPC.Close()

	cliPC := NewVisionTCPPacketConn(
		&net.TCPAddr{IP: cIP, Port: 42001},
		nil,
		func(ctx context.Context, _ string) (*VisionTCPConn, error) {
			cli := NewVisionTCPConn(cIO, sIP, 42002, true, nil)
			srv := NewVisionTCPConn(sIO, cIP, 42001, false, nil)
			cIO.peerS = srv
			sIO.peerS = cli
			if err := srv.AcceptSYN(TCPPacket{SrcPort: 42001, DstPort: 42002, Seq: cli.tcpSeq, Flags: FlagSYN}); err != nil {
				return nil, err
			}
			srvAcceptCh <- srv
			if err := cli.DialHandshake(ctx); err != nil {
				return nil, err
			}
			return cli, nil
		},
		nil,
	)
	defer cliPC.Close()

	dstAddr := &net.TCPAddr{IP: sIP, Port: 42002}
	msg := []byte("packetconn-hello")
	if _, err := cliPC.WriteTo(msg, dstAddr); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}

	buf := make([]byte, 256)
	_ = srvPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srvPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], msg) {
		t.Fatalf("got %q, want %q", buf[:n], msg)
	}

	reply := []byte("packetconn-reply")
	if _, err := srvPC.WriteTo(reply, from); err != nil {
		t.Fatalf("reply WriteTo: %v", err)
	}
	_ = cliPC.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = cliPC.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("got %q, want %q", buf[:n], reply)
	}

	_ = cliPC.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	if _, _, err := cliPC.ReadFrom(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
}

func TestVisionTCPStealthZeroByteActiveProbes(t *testing.T) {
	srvIO := &noopPacketIO{ip: net.IPv4(127, 0, 0, 1).To4(), port: 43001}
	cliIP := net.IPv4(127, 0, 0, 1).To4()
	srvRaw := NewVisionTCPConn(srvIO, cliIP, 43002, false, nil)
	defer srvRaw.Close()

	srvRaw.mu.Lock()
	srvRaw.established = true
	srvRaw.mu.Unlock()

	linkKey := []byte("0123456789abcdef0123456789abcdef")
	sc, err := newServerStealthDatagramConn(srvRaw, [][]byte{linkKey}, newNonceReplayCache())
	if err != nil {
		t.Fatalf("newServerStealthDatagramConn: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, aerr := acceptSCTPFrameConn(ctx, sc, srvRaw.LocalAddr(), srvRaw.RemoteAddr())
		done <- aerr
	}()

	// Send unauthenticated HTTP, TLS, and raw SCTP-INIT-shaped active probes.
	probes := [][]byte{
		[]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x00},
		// Minimal SCTP common header + INIT chunk type (0x01)
		{0x13, 0x88, 0x13, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x14, 0x11, 0x22, 0x33, 0x44, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x01},
	}
	var seq uint32 = 100
	for _, p := range probes {
		srvRaw.HandlePacket(TCPPacket{
			SrcPort: 43002,
			DstPort: 43001,
			Seq:     seq,
			Flags:   FlagPSH | FlagACK,
			Payload: p,
		})
		seq += uint32(len(p))
	}

	if err := <-done; err == nil {
		t.Fatalf("expected unauthenticated active probes to fail SCTP handshake")
	}
	if !sc.sawInvalid.Load() {
		t.Fatalf("expected serverStealthDatagramConn to mark sawInvalid on unauthenticated probes")
	}

	srvIO.mu.Lock()
	defer srvIO.mu.Unlock()
	for idx, rawSeg := range srvIO.pkts {
		pkt, perr := ParseTCPPacket(rawSeg)
		if perr != nil {
			t.Fatalf("ParseTCPPacket %d: %v", idx, perr)
		}
		if len(pkt.Payload) > 0 {
			t.Fatalf("server emitted %d payload bytes to unauthenticated active probe", len(pkt.Payload))
		}
	}
}

func TestVisionTCPKeepaliveProbeZeroByteReplyNoLoop(t *testing.T) {
	cliIO := &noopPacketIO{ip: net.IPv4(127, 0, 0, 1).To4(), port: 44001}
	srvIO := &noopPacketIO{ip: net.IPv4(127, 0, 0, 1).To4(), port: 44002}

	cli := NewVisionTCPConn(cliIO, srvIO.ip, srvIO.port, true, nil)
	srv := NewVisionTCPConn(srvIO, cliIO.ip, cliIO.port, false, nil)
	defer cli.Close()
	defer srv.Close()

	cli.mu.Lock()
	cli.established = true
	cli.tcpSeq = 1000
	cli.tcpAck = 2000
	cli.mu.Unlock()

	srv.mu.Lock()
	srv.established = true
	srv.tcpSeq = 2000
	srv.tcpAck = 1000
	srv.mu.Unlock()

	// Client sends standard RFC 1122 0-byte keepalive probe (Seq == tcpSeq - 1).
	srv.HandlePacket(TCPPacket{
		SrcPort: cliIO.port,
		DstPort: srvIO.port,
		Seq:     999,
		Ack:     2000,
		Flags:   FlagACK,
	})

	srvIO.mu.Lock()
	if len(srvIO.pkts) != 1 {
		srvIO.mu.Unlock()
		t.Fatalf("expected exactly 1 keepalive ACK reply, got %d", len(srvIO.pkts))
	}
	replyPkt, err := ParseTCPPacket(srvIO.pkts[0])
	srvIO.mu.Unlock()
	if err != nil {
		t.Fatalf("ParseTCPPacket: %v", err)
	}
	if len(replyPkt.Payload) != 0 || replyPkt.Flags != FlagACK || replyPkt.Seq != 2000 || replyPkt.Ack != 1000 {
		t.Fatalf("unexpected keepalive ACK reply: %+v", replyPkt)
	}

	// Feeding server's reply back to client must NOT trigger another ACK (zero echo loop).
	cli.HandlePacket(replyPkt)
	cliIO.mu.Lock()
	echoCount := len(cliIO.pkts)
	cliIO.mu.Unlock()
	if echoCount != 0 {
		t.Fatalf("keepalive reply triggered echo loop (%d packets)", echoCount)
	}
}
