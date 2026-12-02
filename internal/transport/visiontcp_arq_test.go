package transport

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	mrand "math/rand"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVisionTCPLinuxGROZeroTotalLenNoPanic(t *testing.T) {
	// Construct a valid raw IPv4+TCP segment, then test GRO/LRO edge cases.
	srcIP := net.IPv4(198, 23, 244, 163).To4()
	dstIP := net.IPv4(10, 136, 43, 80).To4()
	tcpSeg := BuildTCPPacket(srcIP, dstIP, TCPPacket{
		SrcPort: 9529,
		DstPort: 45123,
		Seq:     1000,
		Ack:     2000,
		Flags:   FlagPSH | FlagACK,
		Payload: []byte("gro-offload-payload"),
	})

	makeRawIPv4 := func(ihlBytes int, totalLen uint16, payload []byte) []byte {
		pkt := make([]byte, ihlBytes+len(payload))
		pkt[0] = (4 << 4) | uint8(ihlBytes/4)
		binary.BigEndian.PutUint16(pkt[2:4], totalLen)
		pkt[9] = 6 // IPPROTO_TCP
		copy(pkt[12:16], srcIP)
		copy(pkt[16:20], dstIP)
		copy(pkt[ihlBytes:], payload)
		return pkt
	}

	// 1. Exact production crash vector: ihl=32 (with IP options), totalLen=0 (Qualcomm rmnet_ipa0 GRO offload).
	groZero := makeRawIPv4(32, 0, tcpSeg)
	gotSrc, gotDst, gotTCP, ok := parseLinuxRawIPv4TCPPacket(groZero)
	if !ok {
		t.Fatalf("expected GRO totalLen=0 with ihl=32 to decode cleanly without panic")
	}
	if !gotSrc.Equal(srcIP) || !gotDst.Equal(dstIP) {
		t.Fatalf("IP mismatch: got %v->%v, want %v->%v", gotSrc, gotDst, srcIP, dstIP)
	}
	if gotTCP.SrcPort != 9529 || gotTCP.DstPort != 45123 || string(gotTCP.Payload) != "gro-offload-payload" {
		t.Fatalf("TCP mismatch: %+v", gotTCP)
	}

	// 2. Standard ihl=20 with totalLen=0.
	groZero20 := makeRawIPv4(20, 0, tcpSeg)
	if _, _, _, ok := parseLinuxRawIPv4TCPPacket(groZero20); !ok {
		t.Fatalf("expected GRO totalLen=0 with ihl=20 to decode cleanly")
	}

	// 3. totalLen < ihl (must never panic on slice bounds [ihl:totalLen]).
	for _, badTot := range []uint16{1, 10, 19, 20, 31, 35, 39} {
		badPkt := makeRawIPv4(32, badTot, tcpSeg)
		if _, _, _, ok := parseLinuxRawIPv4TCPPacket(badPkt); ok {
			t.Fatalf("expected totalLen=%d < ihl+20 to be rejected safely", badTot)
		}
	}

	// 4. Malformed IHL (< 20 or exceeding buffer).
	for _, badIHLByte := range []byte{0x40, 0x41, 0x42, 0x44, 0x4f, 0x05, 0x65} {
		buf := append([]byte(nil), groZero20...)
		buf[0] = badIHLByte
		if _, _, _, ok := parseLinuxRawIPv4TCPPacket(buf); ok {
			t.Fatalf("expected malformed first byte %#x to be rejected safely", badIHLByte)
		}
	}

	// 5. Truncated packets < 40 bytes and totalLen > n.
	for sz := 0; sz < 40; sz++ {
		if _, _, _, ok := parseLinuxRawIPv4TCPPacket(groZero20[:sz]); ok {
			t.Fatalf("expected short buffer len=%d to be rejected safely", sz)
		}
	}
	overLen := makeRawIPv4(20, 65000, tcpSeg)
	if _, _, p, ok := parseLinuxRawIPv4TCPPacket(overLen); !ok || string(p.Payload) != "gro-offload-payload" {
		t.Fatalf("expected totalLen > n to clamp safely to n, ok=%v", ok)
	}
}

type wanScheduledPacket struct {
	deliverAt time.Time
	order     uint64
	pkt       TCPPacket
}

type wanPacketHeap []wanScheduledPacket

func (h wanPacketHeap) Len() int { return len(h) }
func (h wanPacketHeap) Less(i, j int) bool {
	if !h[i].deliverAt.Equal(h[j].deliverAt) {
		return h[i].deliverAt.Before(h[j].deliverAt)
	}
	return h[i].order < h[j].order
}
func (h wanPacketHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *wanPacketHeap) Push(x any)   { *h = append(*h, x.(wanScheduledPacket)) }
func (h *wanPacketHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// wanSimPacketIO simulates a cross-ocean 5G network path with configurable
// one-way delay, random packet loss, and random out-of-order jitter.
type wanSimPacketIO struct {
	ip          net.IP
	port        uint16
	peerS       *VisionTCPConn
	oneWayDelay time.Duration
	lossRate    float64
	reorderRate float64

	mu      sync.Mutex
	rng     *mrand.Rand
	seqGen  uint64
	heap    wanPacketHeap
	closed  bool
	wakeCh  chan struct{}
	doneCh  chan struct{}
	dropped atomic.Int64
	reord   atomic.Int64
	sent    atomic.Int64
}

func newWANSimPacketIO(ip net.IP, port uint16, oneWayDelay time.Duration, lossRate, reorderRate float64, seed int64) *wanSimPacketIO {
	w := &wanSimPacketIO{
		ip:          ip,
		port:        port,
		oneWayDelay: oneWayDelay,
		lossRate:    lossRate,
		reorderRate: reorderRate,
		rng:         mrand.New(mrand.NewSource(seed)),
		wakeCh:      make(chan struct{}, 1),
		doneCh:      make(chan struct{}),
	}
	heap.Init(&w.heap)
	go w.deliverLoop()
	return w
}

func (w *wanSimPacketIO) LocalIP() net.IP   { return w.ip }
func (w *wanSimPacketIO) LocalPort() uint16 { return w.port }
func (w *wanSimPacketIO) SetPeer(p *VisionTCPConn) {
	w.mu.Lock()
	w.peerS = p
	w.mu.Unlock()
}

func (w *wanSimPacketIO) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.doneCh)
	}
	w.mu.Unlock()
	return nil
}

func (w *wanSimPacketIO) SendPacket(_ net.IP, _ uint16, tcpSegment []byte) error {
	pkt, err := ParseTCPPacket(tcpSegment)
	if err != nil {
		return err
	}
	w.sent.Add(1)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	// Never drop initial TCP 3-way SYN/FIN control frames; apply random loss/reorder to data/ACKs.
	isControl := pkt.Flags&(FlagSYN|FlagFIN) != 0
	if !isControl && w.lossRate > 0 && w.rng.Float64() < w.lossRate {
		w.dropped.Add(1)
		w.mu.Unlock()
		return nil
	}
	delay := w.oneWayDelay
	if !isControl && w.reorderRate > 0 && w.rng.Float64() < w.reorderRate {
		delay += time.Duration(5+w.rng.Intn(30)) * time.Millisecond
		w.reord.Add(1)
	}
	w.seqGen++
	item := wanScheduledPacket{
		deliverAt: time.Now().Add(delay),
		order:     w.seqGen,
		pkt:       pkt,
	}
	heap.Push(&w.heap, item)
	isHead := w.heap[0].order == item.order
	w.mu.Unlock()

	if isHead {
		select {
		case w.wakeCh <- struct{}{}:
		default:
		}
	}
	return nil
}

func (w *wanSimPacketIO) deliverLoop() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()

	for {
		var ready []TCPPacket
		var wait time.Duration

		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return
		}
		now := time.Now()
		for len(w.heap) > 0 && !w.heap[0].deliverAt.After(now) {
			item := heap.Pop(&w.heap).(wanScheduledPacket)
			ready = append(ready, item.pkt)
		}
		if len(w.heap) > 0 {
			wait = w.heap[0].deliverAt.Sub(now)
		} else {
			wait = time.Hour
		}
		peer := w.peerS
		w.mu.Unlock()

		for _, pkt := range ready {
			if peer != nil {
				peer.HandlePacket(pkt)
			}
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)

		select {
		case <-w.doneCh:
			return
		case <-w.wakeCh:
		case <-timer.C:
		}
	}
}

func TestVisionTCPHighBDP280msThroughput(t *testing.T) {
	cIP := net.IPv4(39, 144, 124, 80).To4()
	sIP := net.IPv4(198, 23, 244, 163).To4()

	// 140ms one-way each direction = 280ms RTT + 0.5% random packet loss + 1% reordering.
	cIO := newWANSimPacketIO(cIP, 52001, 140*time.Millisecond, 0.005, 0.01, 202601)
	sIO := newWANSimPacketIO(sIP, 9529, 140*time.Millisecond, 0.005, 0.01, 202602)
	defer cIO.Close()
	defer sIO.Close()

	clientRaw := NewVisionTCPConn(cIO, sIP, 9529, true, nil)
	serverRaw := NewVisionTCPConn(sIO, cIP, 52001, false, nil)
	cIO.SetPeer(serverRaw)
	sIO.SetPeer(clientRaw)
	defer clientRaw.Close()
	defer serverRaw.Close()

	if err := serverRaw.AcceptSYN(TCPPacket{SrcPort: 52001, DstPort: 9529, Seq: clientRaw.tcpSeq, Flags: FlagSYN}); err != nil {
		t.Fatalf("AcceptSYN: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := clientRaw.DialHandshake(ctx); err != nil {
		t.Fatalf("DialHandshake: %v", err)
	}

	linkKey := []byte("high-bdp-280ms-5g-stealth-key-32")
	cliDgram, err := newClientStealthDatagramConn(clientRaw, linkKey)
	if err != nil {
		t.Fatalf("newClientStealthDatagramConn: %v", err)
	}
	srvDgram, err := newServerStealthDatagramConn(serverRaw, [][]byte{linkKey}, newNonceReplayCache())
	if err != nil {
		t.Fatalf("newServerStealthDatagramConn: %v", err)
	}

	srvCh := make(chan *sctpFrameConn, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		fc, aerr := acceptSCTPFrameConn(ctx, srvDgram, serverRaw.LocalAddr(), serverRaw.RemoteAddr())
		if aerr != nil {
			srvErrCh <- aerr
			return
		}
		if _, rerr := exchangeRouteIDStealthMulti(ctx, fc, "vps-us-sim", [][]byte{linkKey}, newNonceReplayCache()); rerr != nil {
			_ = fc.Close()
			srvErrCh <- rerr
			return
		}
		srvCh <- fc
	}()

	cliFC, err := dialSCTPFrameConn(ctx, cliDgram, clientRaw.LocalAddr(), clientRaw.RemoteAddr())
	if err != nil {
		t.Fatalf("dialSCTPFrameConn: %v", err)
	}
	defer cliFC.Close()
	remoteID, err := exchangeRouteIDStealth(ctx, cliFC, "mobile-5g-sim", linkKey, false, nil)
	if err != nil {
		t.Fatalf("exchangeRouteIDStealth: %v", err)
	}
	if remoteID != "vps-us-sim" {
		t.Fatalf("unexpected remoteID %q", remoteID)
	}

	var srvFC *sctpFrameConn
	select {
	case srvFC = <-srvCh:
		defer srvFC.Close()
	case serr := <-srvErrCh:
		t.Fatalf("server accept/handshake failed: %v", serr)
	case <-ctx.Done():
		t.Fatalf("timeout waiting for server ARQ session")
	}

	const totalBytes = 8 * 1024 * 1024 // 8 MiB
	const frameChunk = 64 * 1024
	payload := make([]byte, totalBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantSHA := sha256.Sum256(payload)

	start := time.Now()
	sendErrCh := make(chan error, 1)
	go func() {
		for off := 0; off < totalBytes; off += frameChunk {
			end := off + frameChunk
			if end > totalBytes {
				end = totalBytes
			}
			if werr := cliFC.WriteFrame(payload[off:end]); werr != nil {
				sendErrCh <- werr
				return
			}
		}
		sendErrCh <- nil
	}()

	hasher := sha256.New()
	received := 0
	for received < totalBytes {
		fr, rerr := srvFC.ReadFrame()
		if rerr != nil {
			t.Fatalf("ReadFrame failed after %d/%d bytes: %v", received, totalBytes, rerr)
		}
		hasher.Write(fr)
		received += len(fr)
	}
	elapsed := time.Since(start)
	if werr := <-sendErrCh; werr != nil {
		t.Fatalf("WriteFrame error: %v", werr)
	}

	var gotSHA [sha256.Size]byte
	copy(gotSHA[:], hasher.Sum(nil))
	if gotSHA != wantSHA {
		t.Fatalf("SHA-256 mismatch: got %x, want %x", gotSHA, wantSHA)
	}

	mbps := float64(totalBytes) * 8 / elapsed.Seconds() / 1e6
	t.Logf("280ms RTT + 0.5%% loss + 1%% reorder: 8 MiB transferred in %v => %.2f Mbps (cliSent=%d drop=%d reord=%d; srvSent=%d drop=%d reord=%d)",
		elapsed.Round(time.Millisecond), mbps,
		cIO.sent.Load(), cIO.dropped.Load(), cIO.reord.Load(),
		sIO.sent.Load(), sIO.dropped.Load(), sIO.reord.Load(),
	)
	if mbps <= 25.0 {
		t.Fatalf("throughput %.2f Mbps did not exceed 25.00 Mbps target in 280ms 0.5%%-loss 1%%-reorder simulation", mbps)
	}
}

func TestVisionTCPServerBackwardCompatV1SCTP(t *testing.T) {
	for _, withKey := range []bool{false, true} {
		name := "plaintext"
		if withKey {
			name = "stealth"
		}
		t.Run(name, func(t *testing.T) {
			cIP := net.IPv4(10, 20, 0, 1).To4()
			sIP := net.IPv4(10, 20, 0, 2).To4()
			cIO := &memPacketIO{ip: cIP, port: 51101}
			sIO := &memPacketIO{ip: sIP, port: 9529}
			cIO.peer = sIO
			sIO.peer = cIO

			clientRaw := NewVisionTCPConn(cIO, sIP, 9529, true, nil)
			serverRaw := NewVisionTCPConn(sIO, cIP, 51101, false, nil)
			cIO.peerS = serverRaw
			sIO.peerS = clientRaw
			defer clientRaw.Close()
			defer serverRaw.Close()

			if err := serverRaw.AcceptSYN(TCPPacket{SrcPort: 51101, DstPort: 9529, Seq: clientRaw.tcpSeq, Flags: FlagSYN}); err != nil {
				t.Fatalf("AcceptSYN: %v", err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := clientRaw.DialHandshake(ctx); err != nil {
				t.Fatalf("DialHandshake: %v", err)
			}

			var cliDgram net.Conn = clientRaw
			var srvDgram net.Conn = serverRaw
			if withKey {
				linkKey := []byte("v1-sctp-backward-compat-key-0032")
				var err error
				cliDgram, err = newClientStealthDatagramConn(clientRaw, linkKey)
				if err != nil {
					t.Fatalf("newClientStealthDatagramConn: %v", err)
				}
				srvDgram, err = newServerStealthDatagramConn(serverRaw, [][]byte{linkKey}, newNonceReplayCache())
				if err != nil {
					t.Fatalf("newServerStealthDatagramConn: %v", err)
				}
			}

			srvCh := make(chan *sctpFrameConn, 1)
			srvErrCh := make(chan error, 1)
			go func() {
				fc, aerr := acceptSCTPFrameConn(ctx, srvDgram, serverRaw.LocalAddr(), serverRaw.RemoteAddr())
				if aerr != nil {
					srvErrCh <- aerr
					return
				}
				srvCh <- fc
			}()

			// Dial using legacy v1 pion/sctp client against v2 auto-detecting server.
			cliFC, err := dialSCTPFrameConnLegacy(ctx, cliDgram, clientRaw.LocalAddr(), clientRaw.RemoteAddr())
			if err != nil {
				t.Fatalf("dialSCTPFrameConnLegacy: %v", err)
			}
			defer cliFC.Close()

			var srvFC *sctpFrameConn
			select {
			case srvFC = <-srvCh:
				defer srvFC.Close()
			case serr := <-srvErrCh:
				t.Fatalf("v2 server acceptSCTPFrameConn failed on v1 SCTP client: %v", serr)
			case <-ctx.Done():
				t.Fatalf("timeout waiting for v1 SCTP backward compatibility accept")
			}
			if srvFC.arq != nil {
				t.Fatalf("expected server to fall back to v1 SCTP mode for legacy client")
			}

			msg := []byte("legacy-v1-sctp-frame-over-v2-server")
			if err := cliFC.WriteFrame(msg); err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			got, err := srvFC.ReadFrame()
			if err != nil {
				t.Fatalf("ReadFrame: %v", err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %q, want %q", got, msg)
			}
		})
	}
}

func TestStealthDatagramUniqueCounterNonces(t *testing.T) {
	cIP := net.IPv4(127, 0, 0, 1).To4()
	sIP := net.IPv4(127, 0, 0, 1).To4()
	cIO := &noopPacketIO{ip: cIP, port: 46001}
	sIO := &noopPacketIO{ip: sIP, port: 46002}

	cliRaw := NewVisionTCPConn(cIO, sIP, sIO.port, true, nil)
	srvRaw := NewVisionTCPConn(sIO, cIP, cIO.port, false, nil)
	defer cliRaw.Close()
	defer srvRaw.Close()

	linkKey := []byte("unique-counter-nonce-test-key-32")
	cliStealth, err := newClientStealthDatagramConn(cliRaw, linkKey)
	if err != nil {
		t.Fatalf("newClientStealthDatagramConn: %v", err)
	}
	replay := newNonceReplayCache()
	srvStealth, err := newServerStealthDatagramConn(srvRaw, [][]byte{linkKey}, replay)
	if err != nil {
		t.Fatalf("newServerStealthDatagramConn: %v", err)
	}

	const count = 200
	seenNonces := make(map[[24]byte]struct{}, count)
	var prefix [16]byte

	for i := 0; i < count; i++ {
		msg := []byte(fmt.Sprintf("msg-%d", i))
		if _, err := cliStealth.Write(msg); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}

	cIO.mu.Lock()
	pkts := append([][]byte(nil), cIO.pkts...)
	cIO.mu.Unlock()
	if len(pkts) != count {
		t.Fatalf("expected %d packets, got %d", count, len(pkts))
	}

	for i, rawSeg := range pkts {
		tcpPkt, perr := ParseTCPPacket(rawSeg)
		if perr != nil {
			t.Fatalf("ParseTCPPacket: %v", perr)
		}
		if len(tcpPkt.Payload) < 24 {
			t.Fatalf("payload too short: %d", len(tcpPkt.Payload))
		}
		var nonce [24]byte
		copy(nonce[:], tcpPkt.Payload[:24])
		if _, dup := seenNonces[nonce]; dup {
			t.Fatalf("duplicate nonce detected at packet %d", i)
		}
		seenNonces[nonce] = struct{}{}
		if i == 0 {
			copy(prefix[:], nonce[:16])
		} else if !bytes.Equal(nonce[:16], prefix[:]) {
			t.Fatalf("expected shared 16B session prefix across packets")
		}
		ctr := binary.BigEndian.Uint64(nonce[16:24])
		if ctr != uint64(i+1) {
			t.Fatalf("expected monotonic counter %d, got %d", i+1, ctr)
		}

		srvRaw.HandlePacket(tcpPkt)
		var out [128]byte
		n, rerr := srvStealth.Read(out[:])
		if rerr != nil {
			t.Fatalf("srvStealth.Read %d: %v", i, rerr)
		}
		if string(out[:n]) != fmt.Sprintf("msg-%d", i) {
			t.Fatalf("decrypted mismatch: got %q", out[:n])
		}
	}

	// Replaying packet #0 into a brand new server session with the same replay cache must be rejected.
	srv2Raw := NewVisionTCPConn(sIO, cIP, cIO.port, false, nil)
	defer srv2Raw.Close()
	srv2Stealth, err := newServerStealthDatagramConn(srv2Raw, [][]byte{linkKey}, replay)
	if err != nil {
		t.Fatal(err)
	}
	pkt0, _ := ParseTCPPacket(pkts[0])
	srv2Raw.HandlePacket(pkt0)
	_ = srv2Stealth.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	var out [128]byte
	if _, rerr := srv2Stealth.Read(out[:]); rerr == nil {
		t.Fatalf("expected cross-session replay of packet #0 to be rejected")
	}
	if !srv2Stealth.sawInvalid.Load() {
		t.Fatalf("expected sawInvalid to be marked on replayed session prefix")
	}
}

func TestVisionTCPARQLargeFrameZeroLenAndGoroutineLeak(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	func() {
		cIP := net.IPv4(10, 30, 0, 1).To4()
		sIP := net.IPv4(10, 30, 0, 2).To4()
		cIO := newWANSimPacketIO(cIP, 53001, 10*time.Millisecond, 0.02, 0.02, 777)
		sIO := newWANSimPacketIO(sIP, 9529, 10*time.Millisecond, 0.02, 0.02, 778)
		defer cIO.Close()
		defer sIO.Close()

		clientRaw := NewVisionTCPConn(cIO, sIP, 9529, true, nil)
		serverRaw := NewVisionTCPConn(sIO, cIP, 53001, false, nil)
		cIO.SetPeer(serverRaw)
		sIO.SetPeer(clientRaw)
		defer clientRaw.Close()
		defer serverRaw.Close()

		if err := serverRaw.AcceptSYN(TCPPacket{SrcPort: 53001, DstPort: 9529, Seq: clientRaw.tcpSeq, Flags: FlagSYN}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := clientRaw.DialHandshake(ctx); err != nil {
			t.Fatal(err)
		}

		srvCh := make(chan *sctpFrameConn, 1)
		go func() {
			fc, err := acceptSCTPFrameConn(ctx, serverRaw, serverRaw.LocalAddr(), serverRaw.RemoteAddr())
			if err == nil {
				srvCh <- fc
			}
		}()

		cliFC, err := dialSCTPFrameConn(ctx, clientRaw, clientRaw.LocalAddr(), clientRaw.RemoteAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer cliFC.Close()
		srvFC := <-srvCh
		defer srvFC.Close()

		// Test 0-byte frame + 1 MiB frame simultaneously in both directions under 2% loss + 2% reorder.
		bigA := make([]byte, 1024*1024)
		bigB := make([]byte, 1024*1024)
		_, _ = rand.Read(bigA)
		_, _ = rand.Read(bigB)

		errCh := make(chan error, 2)
		go func() {
			if err := cliFC.WriteFrame([]byte{}); err != nil {
				errCh <- err
				return
			}
			errCh <- cliFC.WriteFrame(bigA)
		}()
		go func() {
			if err := srvFC.WriteFrame([]byte{}); err != nil {
				errCh <- err
				return
			}
			errCh <- srvFC.WriteFrame(bigB)
		}()

		gotEmptyA, err := srvFC.ReadFrame()
		if err != nil || len(gotEmptyA) != 0 {
			t.Fatalf("expected 0-byte frame A, got len=%d err=%v", len(gotEmptyA), err)
		}
		gotBigA, err := srvFC.ReadFrame()
		if err != nil || !bytes.Equal(gotBigA, bigA) {
			t.Fatalf("bigA mismatch: len=%d err=%v", len(gotBigA), err)
		}
		gotEmptyB, err := cliFC.ReadFrame()
		if err != nil || len(gotEmptyB) != 0 {
			t.Fatalf("expected 0-byte frame B, got len=%d err=%v", len(gotEmptyB), err)
		}
		gotBigB, err := cliFC.ReadFrame()
		if err != nil || !bytes.Equal(gotBigB, bigB) {
			t.Fatalf("bigB mismatch: len=%d err=%v", len(gotBigB), err)
		}
		for i := 0; i < 2; i++ {
			if err := <-errCh; err != nil {
				t.Fatalf("write error: %v", err)
			}
		}
	}()

	// Wait briefly for closed goroutines to exit.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: base=%d, after=%d", baseGoroutines, runtime.NumGoroutine())
}
