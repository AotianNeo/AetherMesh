package mobileengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/mesh"
)

type stubPeerResolver struct {
	nodeID string
	vip    string
	peers  []mesh.PeerInfo
}

func (s *stubPeerResolver) NodeID() string                                          { return s.nodeID }
func (s *stubPeerResolver) VirtualIP() string                                       { return s.vip }
func (s *stubPeerResolver) Peers() []mesh.PeerInfo                                  { return s.peers }
func (s *stubPeerResolver) SendIPPacket(context.Context, string, []byte) error      { return nil }
func (s *stubPeerResolver) SetIPHandler(func(string, []byte))                       {}
func (s *stubPeerResolver) DialTCP(context.Context, string, string) (io.ReadWriteCloser, error) {
	return nil, io.EOF
}

func buildTestDNSQuery(txID uint16, domain string, qtype uint16) []byte {
	var buf bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	hdr[2] = 0x01 // RD
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr)
	for _, part := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		buf.WriteByte(byte(len(part)))
		buf.WriteString(part)
	}
	buf.WriteByte(0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf.Write(tail[:])
	return buf.Bytes()
}

func buildTestTCPPacket(srcIP, dstIP []byte, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	pkt := make([]byte, 20+tcpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], srcIP[:4])
	copy(pkt[16:20], dstIP[:4])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], transportChecksum(pkt[12:16], pkt[16:20], 6, tcp))
	return pkt
}

func TestUserspaceTUNRouterICMPAndMeshDNS(t *testing.T) {
	stub := &stubPeerResolver{
		nodeID: "iphone-neo",
		vip:    "10.24.5.10",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp"},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "auto", "10.24.5.10")
	defer router.Close()

	// 1. ICMP Echo Request to virtual gateway 10.24.0.1
	req := make([]byte, 20+12)
	req[0] = 0x45
	binary.BigEndian.PutUint16(req[2:4], uint16(len(req)))
	req[8] = 64
	req[9] = 1
	copy(req[12:16], net.IPv4(10, 24, 5, 10).To4())
	copy(req[16:20], net.IPv4(10, 24, 0, 1).To4())
	binary.BigEndian.PutUint16(req[10:12], ipv4Checksum(req[:20]))
	req[20] = 8 // Echo Request
	binary.BigEndian.PutUint16(req[24:26], 0x1234)
	binary.BigEndian.PutUint16(req[26:28], 1)
	copy(req[28:], []byte("ping"))
	binary.BigEndian.PutUint16(req[22:24], ipv4Checksum(req[20:]))

	router.PushPacket(req)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket ICMP failed: %v", err)
	}
	if reply[9] != 1 || reply[20] != 0 {
		t.Fatalf("expected ICMP Echo Reply, got proto=%d type=%d", reply[9], reply[20])
	}
	if ipv4Checksum(reply[:20]) != 0 || ipv4Checksum(reply[20:]) != 0 {
		t.Fatalf("invalid IPv4 or ICMP checksum in reply")
	}

	// 2. Virtual DNS *.mesh A record
	q := buildTestDNSQuery(0xABCD, "vps-us.mesh", 1)
	udpPkt := buildIPv4UDP(net.IPv4(10, 24, 5, 10).To4(), net.IPv4(10, 24, 0, 1).To4(), 54321, 53, q, 2)
	router.PushPacket(udpPkt)

	dnsReplyPkt, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket DNS failed: %v", err)
	}
	if dnsReplyPkt[9] != 17 {
		t.Fatalf("expected UDP packet, got proto=%d", dnsReplyPkt[9])
	}
	dnsBody := dnsReplyPkt[28:]
	if binary.BigEndian.Uint16(dnsBody[0:2]) != 0xABCD {
		t.Fatalf("DNS txID mismatch")
	}
	if binary.BigEndian.Uint16(dnsBody[6:8]) != 1 {
		t.Fatalf("expected 1 DNS answer, got %d", binary.BigEndian.Uint16(dnsBody[6:8]))
	}
	ansIP := net.IP(dnsBody[len(dnsBody)-4:]).String()
	if ansIP != "10.24.9.42" {
		t.Fatalf("expected vps-us.mesh -> 10.24.9.42, got %s", ansIP)
	}

	// 3. External DNS query tunneled via dialMeshTCP in global mode
	var gotPeer, gotTarget string
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		gotPeer = dstPeer
		gotTarget = targetAddr
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(c2, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			in := make([]byte, n)
			if _, err := io.ReadFull(c2, in); err != nil {
				return
			}
			_, _, qend, ok := parseDNSQuestion(in)
			if !ok {
				return
			}
			resp := buildDNSAResponse(in, qend, net.IPv4(93, 184, 216, 34), 60)
			frame := make([]byte, 2+len(resp))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
			copy(frame[2:], resp)
			_, _ = c2.Write(frame)
		}()
		return c1, nil
	})
	extQ := buildTestDNSQuery(0xBEEF, "example.com", 1)
	extUDP := buildIPv4UDP(net.IPv4(10, 24, 5, 10).To4(), net.IPv4(10, 24, 0, 1).To4(), 54322, 53, extQ, 3)
	router.PushPacket(extUDP)

	extRespPkt, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket external DNS failed: %v", err)
	}
	if gotPeer != "vps-us" || gotTarget != "1.1.1.1:53" {
		t.Fatalf("expected external DNS tunneled via vps-us -> 1.1.1.1:53, got peer=%q target=%q", gotPeer, gotTarget)
	}
	extBody := extRespPkt[28:]
	if net.IP(extBody[len(extBody)-4:]).String() != "93.184.216.34" {
		t.Fatalf("unexpected tunneled DNS answer IP: %s", net.IP(extBody[len(extBody)-4:]).String())
	}
}

func TestUserspaceTUNRouterTCPStreamBridge(t *testing.T) {
	stub := &stubPeerResolver{
		nodeID: "android-neo",
		vip:    "10.24.5.11",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp"},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "vps-us", "10.24.5.11")
	defer router.Close()

	var dialedPeer, dialedTarget string
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		dialedPeer = dstPeer
		dialedTarget = targetAddr
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 256)
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			if strings.Contains(string(buf[:n]), "GET / HTTP/1.1") {
				_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
			}
		}()
		return c1, nil
	})

	clientIP := net.IPv4(10, 24, 5, 11).To4()
	dstIP := net.IPv4(1, 1, 1, 1).To4()
	const clientPort, dstPort uint16 = 49152, 80
	const clientISN uint32 = 1000

	// 1. Client SYN
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN, 0, tcpFlagSYN, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	synAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket SYN|ACK failed: %v", err)
	}
	if synAck[9] != 6 || synAck[33] != (tcpFlagSYN|tcpFlagACK) {
		t.Fatalf("expected SYN|ACK, got proto=%d flags=0x%x", synAck[9], synAck[33])
	}
	if dialedPeer != "vps-us" || dialedTarget != "1.1.1.1:80" {
		t.Fatalf("unexpected dial target: peer=%q target=%q", dialedPeer, dialedTarget)
	}
	srvISN := binary.BigEndian.Uint32(synAck[24:28])
	ackForSyn := binary.BigEndian.Uint32(synAck[28:32])
	if ackForSyn != clientISN+1 {
		t.Fatalf("expected ack=%d, got %d", clientISN+1, ackForSyn)
	}

	// 2. Client ACK + HTTP request payload
	httpReq := []byte("GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n")
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1, srvISN+1, tcpFlagPSH|tcpFlagACK, httpReq))

	// 3. Collect downlink packets until we see HTTP/1.1 200 OK + FIN
	var received bytes.Buffer
	gotFin := false
	for !gotFin {
		pkt, err := router.PopPacket(ctx)
		if err != nil {
			t.Fatalf("PopPacket downlink failed (got %q): %v", received.String(), err)
		}
		tcp := pkt[20:]
		dataOff := int(tcp[12]>>4) * 4
		flags := tcp[13]
		seq := binary.BigEndian.Uint32(tcp[4:8])
		payload := tcp[dataOff:]
		if len(payload) > 0 {
			received.Write(payload)
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1+uint32(len(httpReq)), seq+uint32(len(payload)), tcpFlagACK, nil))
		}
		if (flags & tcpFlagFIN) != 0 {
			gotFin = true
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1+uint32(len(httpReq)), seq+uint32(len(payload))+1, tcpFlagFIN|tcpFlagACK, nil))
		}
	}
	if !strings.Contains(received.String(), "HTTP/1.1 200 OK") {
		t.Fatalf("expected HTTP 200 response over userspace TCP, got %q", received.String())
	}
}
