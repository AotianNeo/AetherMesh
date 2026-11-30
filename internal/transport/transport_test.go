package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync/atomic"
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
	peerS  *VisionTCPSession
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
	// Deterministically drop 10% of data/ack packets (never drop initial SYN/SYN-ACK)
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

	client := NewVisionTCPSession(cIO, sIP, 9528, true)
	server := NewVisionTCPSession(sIO, cIP, 51001, false)
	cIO.peerS = server
	sIO.peerS = client
	defer client.Close()
	defer server.Close()

	// Wrap server HandlePacket so first SYN triggers AcceptSYN
	orig := cIO.peerS
	_ = orig
	if err := server.AcceptSYN(TCPPacket{SrcPort: 51001, DstPort: 9528, Seq: client.tcpSeq, Flags: FlagSYN}); err != nil {
		t.Fatalf("AcceptSYN: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.DialHandshake(ctx); err != nil {
		t.Fatalf("DialHandshake: %v", err)
	}

	// Send 64 KB across 10% packet loss in multiple frames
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
		t.Fatalf("lossy VisionTCP transfer corrupted bytes")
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
