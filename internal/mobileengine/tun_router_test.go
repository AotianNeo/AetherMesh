package mobileengine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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

type uploadTestRemote struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	total        int64
	rateDelay    time.Duration // per-write simulated 5G pacing delay
	stallEvery   int64         // inject temporary stall every N bytes
	stallDur     time.Duration
	nextStallAt  int64
	blocked      bool
	unblockCh    chan struct{}
	writeStarted chan struct{}
	startOnce    sync.Once
	closed       bool
	closedCh     chan struct{}
	closeOnce    sync.Once
	downlinkCh   chan []byte
}

func newUploadTestRemote(rateDelay time.Duration, stallEvery int64, stallDur time.Duration, startBlocked bool) *uploadTestRemote {
	r := &uploadTestRemote{
		rateDelay:    rateDelay,
		stallEvery:   stallEvery,
		stallDur:     stallDur,
		nextStallAt:  stallEvery,
		blocked:      startBlocked,
		unblockCh:    make(chan struct{}),
		writeStarted: make(chan struct{}),
		closedCh:     make(chan struct{}),
		downlinkCh:   make(chan []byte, 64),
	}
	if !startBlocked {
		close(r.unblockCh)
	}
	return r
}

func (u *uploadTestRemote) AllowDrain() {
	u.mu.Lock()
	if u.blocked {
		u.blocked = false
		close(u.unblockCh)
	}
	u.mu.Unlock()
}

func (u *uploadTestRemote) Read(p []byte) (int, error) {
	select {
	case chunk := <-u.downlinkCh:
		n := copy(p, chunk)
		return n, nil
	case <-u.closedCh:
		return 0, io.EOF
	}
}

func (u *uploadTestRemote) Write(p []byte) (int, error) {
	u.startOnce.Do(func() { close(u.writeStarted) })

	u.mu.Lock()
	unblock := u.unblockCh
	closed := u.closed
	u.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	select {
	case <-unblock:
	case <-u.closedCh:
		return 0, io.ErrClosedPipe
	}

	var extraPause time.Duration
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	u.buf.Write(p)
	u.total += int64(len(p))
	if u.stallEvery > 0 && u.total >= u.nextStallAt {
		extraPause = u.stallDur
		u.nextStallAt += u.stallEvery
	}
	u.mu.Unlock()

	if u.rateDelay > 0 {
		time.Sleep(u.rateDelay)
	}
	if extraPause > 0 {
		time.Sleep(extraPause)
	}
	return len(p), nil
}

func (u *uploadTestRemote) Close() error {
	u.closeOnce.Do(func() {
		u.mu.Lock()
		u.closed = true
		u.mu.Unlock()
		close(u.closedCh)
	})
	return nil
}

func (u *uploadTestRemote) Snapshot() (int64, []byte, [32]byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	data := append([]byte(nil), u.buf.Bytes()...)
	sum := sha256.Sum256(data)
	return u.total, data, sum
}

func waitFlowSettled(t *testing.T, router *UserspaceTUNRouter, baseGoroutines int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if router.Stats().ActiveFlows == 0 && runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if router.Stats().ActiveFlows != 0 {
		t.Fatalf("expected ActiveFlows=0 after close, got %d", router.Stats().ActiveFlows)
	}
}

func TestUserspaceTUNRouterLargeUploadBackpressure(t *testing.T) {
	// Let any prior test goroutines settle before capturing baseline.
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	const totalBytes = 8 * 1024 * 1024 // 8 MiB
	payload := make([]byte, totalBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	wantSHA := sha256.Sum256(payload)

	stub := &stubPeerResolver{
		nodeID: "android-5g",
		vip:    "10.24.5.12",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp"},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "vps-us", "10.24.5.12")
	defer router.Close()

	// Simulate 5G uplink pacing (~8-12 MB/s per 8KB batch) plus 40ms transient stalls every 2 MiB
	// so the 64 KiB uplink queue repeatedly hits zero-window backpressure and triggers Window Update ACKs.
	remote := newUploadTestRemote(600*time.Microsecond, 2*1024*1024, 45*time.Millisecond, false)
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		return remote, nil
	})

	clientIP := net.IPv4(10, 24, 5, 12).To4()
	dstIP := net.IPv4(93, 184, 216, 34).To4()
	const clientPort, dstPort uint16 = 50001, 443
	const clientISN uint32 = 10000

	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN, 0, tcpFlagSYN, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	synAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket SYN|ACK failed: %v", err)
	}
	if synAck[9] != 6 || synAck[33] != (tcpFlagSYN|tcpFlagACK) {
		t.Fatalf("expected SYN|ACK, got proto=%d flags=0x%x", synAck[9], synAck[33])
	}
	srvISN := binary.BigEndian.Uint32(synAck[24:28])
	initWin := binary.BigEndian.Uint16(synAck[34:36])
	if initWin != 65535 {
		t.Fatalf("expected initial SYN|ACK window=65535, got %d", initWin)
	}

	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1, srvISN+1, tcpFlagACK, nil))

	type clientState struct {
		mu             sync.Mutex
		sndUna         uint32
		sndNxt         uint32
		peerWnd        uint16
		srvNxt         uint32
		gotFIN         bool
		zeroWinSeen    atomic.Int64
		winUpdatesSeen atomic.Int64
		notifyCh       chan struct{}
		errCh          chan error
	}
	st := &clientState{
		sndUna:   clientISN + 1,
		sndNxt:   clientISN + 1,
		peerWnd:  initWin,
		srvNxt:   srvISN + 1,
		notifyCh: make(chan struct{}, 1),
		errCh:    make(chan error, 1),
	}

	// Downlink receiver: processes ACKs, window updates, and FIN|ACK from router.
	doneRecv := make(chan struct{})
	go func() {
		defer close(doneRecv)
		lastLowWin := false
		for {
			pkt, perr := router.PopPacket(ctx)
			if perr != nil {
				return
			}
			if len(pkt) < 40 || pkt[9] != 6 {
				continue
			}
			tcp := pkt[20:]
			flags := tcp[13]
			seq := binary.BigEndian.Uint32(tcp[4:8])
			ack := binary.BigEndian.Uint32(tcp[8:12])
			win := binary.BigEndian.Uint16(tcp[14:16])
			if (flags & tcpFlagRST) != 0 {
				select {
				case st.errCh <- io.ErrUnexpectedEOF:
				default:
				}
				return
			}
			if win == 0 {
				st.zeroWinSeen.Add(1)
			}
			if lastLowWin && win >= tcpWindowUpdateReady && flags == tcpFlagACK {
				st.winUpdatesSeen.Add(1)
			}
			lastLowWin = int(win) < tcpLowWindowThresh

			st.mu.Lock()
			if seqBeforeOrEqual(st.sndUna, ack) && seqBeforeOrEqual(ack, st.sndNxt) {
				st.sndUna = ack
				st.peerWnd = win
			}
			if (flags & tcpFlagFIN) != 0 {
				st.srvNxt = seq + 1
				st.gotFIN = true
				st.mu.Unlock()
				select {
				case st.notifyCh <- struct{}{}:
				default:
				}
				return
			}
			st.mu.Unlock()

			select {
			case st.notifyCh <- struct{}{}:
			default:
			}
		}
	}()

	// Uplink TCP sender: streams 8 MiB strictly obeying dynamic peerWnd and waking on Window Update ACK.
	startSeq := clientISN + 1
	endSeq := startSeq + totalBytes
	const mss = 1240
	for {
		select {
		case rerr := <-st.errCh:
			t.Fatalf("unexpected TCP RST during 8 MiB upload: %v", rerr)
		case <-ctx.Done():
			st.mu.Lock()
			una, nxt, w := st.sndUna-startSeq, st.sndNxt-startSeq, st.peerWnd
			st.mu.Unlock()
			t.Fatalf("timeout during 8 MiB upload (acked=%d sent=%d win=%d)", una, nxt, w)
		default:
		}

		st.mu.Lock()
		una := st.sndUna
		nxt := st.sndNxt
		wnd := st.peerWnd
		srvNxt := st.srvNxt
		st.mu.Unlock()

		if una == endSeq {
			break
		}

		windowRight := una + uint32(wnd)
		sentAny := false
		for seqBefore(nxt, windowRight) && seqBefore(nxt, endSeq) {
			off := int(nxt - startSeq)
			remData := totalBytes - off
			remWin := int(windowRight - nxt)
			segLen := mss
			if remData < segLen {
				segLen = remData
			}
			if remWin < segLen {
				segLen = remWin
			}
			if segLen <= 0 {
				break
			}
			chunk := payload[off : off+segLen]
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, nxt, srvNxt, tcpFlagPSH|tcpFlagACK, chunk))
			nxt += uint32(segLen)
			sentAny = true

			st.mu.Lock()
			if seqBefore(st.sndNxt, nxt) {
				st.sndNxt = nxt
			}
			una = st.sndUna
			wnd = st.peerWnd
			srvNxt = st.srvNxt
			st.mu.Unlock()
			windowRight = una + uint32(wnd)
		}

		if !sentAny {
			select {
			case <-st.notifyCh:
			case rerr := <-st.errCh:
				t.Fatalf("unexpected TCP RST while waiting on window: %v", rerr)
			case <-ctx.Done():
				t.Fatalf("deadlock waiting for window update (acked=%d/%d win=%d)", una-startSeq, totalBytes, wnd)
			}
		}
	}

	// Send client FIN after all 8 MiB are ACKed.
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, endSeq, srvISN+1, tcpFlagFIN|tcpFlagACK, nil))

	for {
		st.mu.Lock()
		gotFIN := st.gotFIN
		srvNxt := st.srvNxt
		st.mu.Unlock()
		if gotFIN {
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, endSeq+1, srvNxt, tcpFlagACK, nil))
			break
		}
		select {
		case <-st.notifyCh:
		case <-ctx.Done():
			t.Fatalf("timeout waiting for server FIN|ACK after 8 MiB upload")
		}
	}

	// Wait for uplinkLoop to finish draining the tail to remote and closeFlow to close remote.
	select {
	case <-remote.closedCh:
	case <-ctx.Done():
		t.Fatalf("timeout waiting for remote.Close() after FIN")
	}

	gotBytes, _, gotSHA := remote.Snapshot()
	if gotBytes != totalBytes {
		t.Fatalf("uploaded byte count mismatch: got=%d want=%d", gotBytes, totalBytes)
	}
	if gotSHA != wantSHA {
		t.Fatalf("uploaded SHA-256 mismatch: got=%x want=%x", gotSHA, wantSHA)
	}
	if st.zeroWinSeen.Load() == 0 {
		t.Fatalf("expected backpressure to trigger at least one Window=0 advertisement during 8 MiB throttled upload")
	}
	if st.winUpdatesSeen.Load() == 0 {
		t.Fatalf("expected at least one proactive Window Update ACK after zero/low window")
	}

	t.Logf("8 MiB upload complete: bytes=%d sha256=%x zero_win=%d win_updates=%d",
		gotBytes, gotSHA, st.zeroWinSeen.Load(), st.winUpdatesSeen.Load())

	cancel()
	<-doneRecv
	waitFlowSettled(t, router, baseGoroutines)
}

func TestUserspaceTUNRouterZeroWindowWakeup(t *testing.T) {
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	stub := &stubPeerResolver{
		nodeID: "ios-5g",
		vip:    "10.24.5.13",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp"},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "vps-us", "10.24.5.13")
	defer router.Close()

	// Start remote blocked so uplinkLoop stalls on the very first write.
	remote := newUploadTestRemote(0, 0, 0, true)
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		return remote, nil
	})

	clientIP := net.IPv4(10, 24, 5, 13).To4()
	dstIP := net.IPv4(1, 1, 1, 1).To4()
	const clientPort, dstPort uint16 = 51001, 8443
	const clientISN uint32 = 2000

	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN, 0, tcpFlagSYN, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	synAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket SYN|ACK failed: %v", err)
	}
	srvISN := binary.BigEndian.Uint32(synAck[24:28])
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1, srvISN+1, tcpFlagACK, nil))

	popTCP := func() (seq, ack uint32, flags byte, win uint16, payloadLen int) {
		t.Helper()
		pkt, perr := router.PopPacket(ctx)
		if perr != nil {
			t.Fatalf("PopPacket failed: %v", perr)
		}
		tcp := pkt[20:]
		doff := int(tcp[12]>>4) * 4
		return binary.BigEndian.Uint32(tcp[4:8]),
			binary.BigEndian.Uint32(tcp[8:12]),
			tcp[13],
			binary.BigEndian.Uint16(tcp[14:16]),
			len(tcp) - doff
	}

	// Build deterministic payload exceeding 1024 + 65536 bytes.
	var expected bytes.Buffer
	seq := clientISN + 1

	// 1. Send initial 1024-byte chunk so uplinkLoop pops it and parks inside blocked remote.Write.
	primer := bytes.Repeat([]byte{'P'}, 1024)
	expected.Write(primer)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq, srvISN+1, tcpFlagPSH|tcpFlagACK, primer))
	seq += uint32(len(primer))
	_, ack, _, win, _ := popTCP()
	if ack != seq {
		t.Fatalf("expected primer ack=%d, got %d", seq, ack)
	}
	if win == 0 {
		t.Fatalf("unexpected zero initial window after primer")
	}
	select {
	case <-remote.writeStarted:
	case <-ctx.Done():
		t.Fatalf("timeout waiting for uplinkLoop to enter blocked remote.Write")
	}

	// 2. Fill the 64 KiB bounded uplink ring buffer with 52 x 1280B segments (51*1280 + 256 fit, 1024 over-window).
	const segSize = 1280
	lastWin := win
	var sawDynamicDecrease bool
	var fullAckSeq uint32
	for i := 0; i < 52; i++ {
		segData := bytes.Repeat([]byte{byte('A' + (i % 26))}, segSize)
		router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq, srvISN+1, tcpFlagPSH|tcpFlagACK, segData))
		_, ack, _, win, _ = popTCP()
		if win < lastWin {
			sawDynamicDecrease = true
		}
		lastWin = win
		if i < 51 {
			expected.Write(segData)
			seq += uint32(segSize)
			if ack != seq {
				t.Fatalf("seg %d: expected ack=%d, got %d (win=%d)", i, seq, ack, win)
			}
		} else {
			// 52nd segment: only 256 bytes fit in the remaining 64 KiB window; 1024 bytes MUST NOT be ACKed.
			expected.Write(segData[:256])
			seq += 256
			fullAckSeq = seq
			if ack != fullAckSeq {
				t.Fatalf("partial window boundary: expected ack=%d (+256), got %d", fullAckSeq, ack)
			}
			if win != 0 {
				t.Fatalf("expected Window=0 when uplink queue is completely full, got %d", win)
			}
		}
	}
	if !sawDynamicDecrease {
		t.Fatalf("expected advertised TCP window to decrease dynamically as queue filled")
	}

	// 3. Push another over-window segment and an out-of-window FIN while Window=0:
	// neither rcvNxt nor remoteFin may advance.
	overSeg := bytes.Repeat([]byte{'Z'}, segSize)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, fullAckSeq, srvISN+1, tcpFlagPSH|tcpFlagACK, overSeg))
	_, ack, flags, win, _ := popTCP()
	if ack != fullAckSeq {
		t.Fatalf("over-window segment must NOT advance rcvNxt: got ack=%d want=%d", ack, fullAckSeq)
	}
	if win != 0 {
		t.Fatalf("expected Window=0 on over-window rejection, got %d", win)
	}
	if (flags & tcpFlagFIN) != 0 {
		t.Fatalf("unexpected FIN flag on over-window rejection")
	}

	// Over-window FIN carrying unaccepted tail must also not close the stream prematurely.
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, fullAckSeq, srvISN+1, tcpFlagFIN|tcpFlagACK, overSeg))
	_, ack, flags, win, _ = popTCP()
	if ack != fullAckSeq || win != 0 || (flags&tcpFlagFIN) != 0 {
		t.Fatalf("over-window FIN must be rejected until missing bytes arrive: ack=%d win=%d flags=0x%x", ack, win, flags)
	}

	// Verify downlink remains completely non-blocking even while remote.Write is stalled at Window=0.
	downMsg := []byte("downlink-alive-under-zero-window")
	remote.downlinkCh <- downMsg
	pkt, perr := router.PopPacket(ctx)
	if perr != nil {
		t.Fatalf("PopPacket downlink while uplink stalled failed: %v", perr)
	}
	dTCP := pkt[20:]
	dOff := int(dTCP[12]>>4) * 4
	dPayload := dTCP[dOff:]
	if !bytes.Equal(dPayload, downMsg) {
		t.Fatalf("expected downlink payload %q, got %q", downMsg, dPayload)
	}
	dSeq := binary.BigEndian.Uint32(dTCP[4:8])
	dAckNext := dSeq + uint32(len(dPayload))
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, fullAckSeq, dAckNext, tcpFlagACK, nil))

	// 4. Unblock remote.Write: uplinkLoop drains >= 32 KiB and MUST proactively emit a Window Update ACK.
	remote.AllowDrain()
	_, wuAck, wuFlags, wuWin, wuLen := popTCP()
	if wuFlags != tcpFlagACK || wuLen != 0 {
		t.Fatalf("expected pure TCP ACK window update, got flags=0x%x len=%d", wuFlags, wuLen)
	}
	if wuAck != fullAckSeq {
		t.Fatalf("window update ACK mismatch: got=%d want=%d", wuAck, fullAckSeq)
	}
	if wuWin < tcpWindowUpdateReady {
		t.Fatalf("expected Window Update ACK window >= %d, got %d", tcpWindowUpdateReady, wuWin)
	}

	// 5. Retransmit the un-ACKed tail (1024B from seg 51 + 1280B overSeg) + FIN to complete cleanly.
	tail51 := bytes.Repeat([]byte{byte('A' + (51 % 26))}, segSize)[256:]
	tailAll := append(append([]byte(nil), tail51...), overSeg...)
	expected.Write(tailAll)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, fullAckSeq, dAckNext, tcpFlagPSH|tcpFlagACK|tcpFlagFIN, tailAll))

	var finalAck uint32
	for {
		_, a, f, _, _ := popTCP()
		finalAck = a
		if (f & tcpFlagFIN) != 0 {
			if a != fullAckSeq+uint32(len(tailAll))+1 {
				t.Fatalf("expected FIN ack=%d, got %d", fullAckSeq+uint32(len(tailAll))+1, a)
			}
			break
		}
	}
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, finalAck, dAckNext+1, tcpFlagACK, nil))

	select {
	case <-remote.closedCh:
	case <-ctx.Done():
		t.Fatalf("timeout waiting for remote.Close() after zero-window recovery")
	}

	gotTotal, gotData, _ := remote.Snapshot()
	if gotTotal != int64(expected.Len()) || !bytes.Equal(gotData, expected.Bytes()) {
		t.Fatalf("recovered payload mismatch: got=%d bytes want=%d bytes", gotTotal, expected.Len())
	}

	waitFlowSettled(t, router, baseGoroutines)
}

func TestUserspaceTUNRouterOOOBoundaryAndDownlinkThroughput(t *testing.T) {
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	stub := &stubPeerResolver{
		nodeID: "iphone-ooo",
		vip:    "10.24.5.14",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp"},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "vps-us", "10.24.5.14")
	defer router.Close()

	// 1. OOO window boundary test with blocked remote.Write.
	remote := newUploadTestRemote(0, 0, 0, true)
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		return remote, nil
	})

	clientIP := net.IPv4(10, 24, 5, 14).To4()
	dstIP := net.IPv4(8, 8, 8, 8).To4()
	const clientPort, dstPort uint16 = 52001, 443
	const clientISN uint32 = 3000

	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN, 0, tcpFlagSYN, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	synAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket SYN|ACK failed: %v", err)
	}
	srvISN := binary.BigEndian.Uint32(synAck[24:28])
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, clientISN+1, srvISN+1, tcpFlagACK, nil))

	popTCP := func() (seq, ack uint32, flags byte, win uint16, payload []byte) {
		t.Helper()
		pkt, perr := router.PopPacket(ctx)
		if perr != nil {
			t.Fatalf("PopPacket failed: %v", perr)
		}
		tcp := pkt[20:]
		doff := int(tcp[12]>>4) * 4
		return binary.BigEndian.Uint32(tcp[4:8]),
			binary.BigEndian.Uint32(tcp[8:12]),
			tcp[13],
			binary.BigEndian.Uint16(tcp[14:16]),
			append([]byte(nil), tcp[doff:]...)
	}

	seq := clientISN + 1
	primer := bytes.Repeat([]byte{'1'}, 1024)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq, srvISN+1, tcpFlagPSH|tcpFlagACK, primer))
	seq += uint32(len(primer))
	_, _, _, _, _ = popTCP()
	select {
	case <-remote.writeStarted:
	case <-ctx.Done():
		t.Fatalf("timeout waiting for write start")
	}

	// Fill 63 KiB in-order, leaving exactly 1024 bytes of window remaining.
	fill63K := make([]byte, 63*1024)
	if _, err := rand.Read(fill63K); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	for off := 0; off < len(fill63K); off += 1280 {
		end := min(off+1280, len(fill63K))
		chunk := fill63K[off:end]
		router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq, srvISN+1, tcpFlagPSH|tcpFlagACK, chunk))
		seq += uint32(len(chunk))
		_, ack, _, win, _ := popTCP()
		if ack != seq {
			t.Fatalf("expected ack=%d, got %d", seq, ack)
		}
		if off+1280 >= len(fill63K) && win != 1024 {
			t.Fatalf("expected remaining window 1024, got %d", win)
		}
	}

	// Send OOO segment [seq+512, seq+1792) (1280 bytes): only [seq+512, seq+1024) fits in the 1024-byte window!
	oooPart := bytes.Repeat([]byte{'O'}, 1280)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq+512, srvISN+1, tcpFlagPSH|tcpFlagACK, oooPart))
	_, ack, _, win, _ := popTCP()
	if ack != seq || win != 1024 {
		t.Fatalf("OOO should leave ack=%d win=1024, got ack=%d win=%d", seq, ack, win)
	}

	// Fill the missing 512-byte hole [seq, seq+512): OOO merges [seq+512, seq+1024) -> Window becomes 0, ack=seq+1024!
	holePart := bytes.Repeat([]byte{'H'}, 512)
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq, srvISN+1, tcpFlagPSH|tcpFlagACK, holePart))
	_, ack, _, win, _ = popTCP()
	if ack != seq+1024 || win != 0 {
		t.Fatalf("expected merged ack=%d win=0, got ack=%d win=%d", seq+1024, ack, win)
	}

	// Unblock remote and wait for Window Update ACK, then finish remaining 768 bytes of OOO + FIN.
	remote.AllowDrain()
	_, wuAck, _, wuWin, _ := popTCP()
	if wuAck != seq+1024 || wuWin < tcpWindowUpdateReady {
		t.Fatalf("expected window update ack=%d win>=%d, got ack=%d win=%d", seq+1024, tcpWindowUpdateReady, wuAck, wuWin)
	}
	remOOO := oooPart[512:]
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, seq+1024, srvISN+1, tcpFlagPSH|tcpFlagACK|tcpFlagFIN, remOOO))
	for {
		_, a, f, _, _ := popTCP()
		if (f & tcpFlagFIN) != 0 {
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, clientPort, dstPort, a, srvISN+2, tcpFlagACK, nil))
			break
		}
	}
	select {
	case <-remote.closedCh:
	case <-ctx.Done():
		t.Fatalf("timeout waiting for remote.Close()")
	}

	var want bytes.Buffer
	want.Write(primer)
	want.Write(fill63K)
	want.Write(holePart)
	want.Write(oooPart)
	gotTotal, gotData, _ := remote.Snapshot()
	if gotTotal != int64(want.Len()) || !bytes.Equal(gotData, want.Bytes()) {
		t.Fatalf("OOO boundary recovery mismatch: got=%d want=%d", gotTotal, want.Len())
	}

	// 2. Verify high-throughput downlink (2 MiB) has zero regression.
	const dlBytes = 2 * 1024 * 1024
	dlData := make([]byte, dlBytes)
	if _, err := rand.Read(dlData); err != nil {
		t.Fatalf("rand.Read dlData failed: %v", err)
	}
	wantDLSHA := sha256.Sum256(dlData)

	c1, c2 := net.Pipe()
	router.SetDialFunc(func(_ context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		return c1, nil
	})
	const dlPort uint16 = 52002
	const dlISN uint32 = 9000
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, dlPort, dstPort, dlISN, 0, tcpFlagSYN, nil))
	dlSynAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("downlink SYN|ACK failed: %v", err)
	}
	dlSrvISN := binary.BigEndian.Uint32(dlSynAck[24:28])
	router.PushPacket(buildTestTCPPacket(clientIP, dstIP, dlPort, dstPort, dlISN+1, dlSrvISN+1, tcpFlagACK, nil))

	go func() {
		defer c2.Close()
		for off := 0; off < len(dlData); {
			n, werr := c2.Write(dlData[off:])
			if werr != nil {
				return
			}
			off += n
		}
	}()

	var dlRecv bytes.Buffer
	dlRecv.Grow(dlBytes)
	dlStart := time.Now()
	dlNextSeq := dlSrvISN + 1
	for {
		_, _, f, _, pl := popTCP()
		if len(pl) > 0 {
			dlRecv.Write(pl)
			dlNextSeq += uint32(len(pl))
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, dlPort, dstPort, dlISN+1, dlNextSeq, tcpFlagACK, nil))
		}
		if (f & tcpFlagFIN) != 0 {
			router.PushPacket(buildTestTCPPacket(clientIP, dstIP, dlPort, dstPort, dlISN+1, dlNextSeq+1, tcpFlagFIN|tcpFlagACK, nil))
			break
		}
	}
	dlElapsed := time.Since(dlStart)
	if dlRecv.Len() != dlBytes || sha256.Sum256(dlRecv.Bytes()) != wantDLSHA {
		t.Fatalf("downlink 2 MiB mismatch: got=%d want=%d", dlRecv.Len(), dlBytes)
	}
	dlMbps := (float64(dlBytes) * 8) / dlElapsed.Seconds() / 1e6
	t.Logf("downlink 2 MiB under -race: %.1f Mbps (%v)", dlMbps, dlElapsed)

	waitFlowSettled(t, router, baseGoroutines)
}
