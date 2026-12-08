package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type chunkedShortWriter struct {
	buf     bytes.Buffer
	maxStep int
}

func (w *chunkedShortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	step := len(p)
	if step > w.maxStep {
		step = w.maxStep
	}
	return w.buf.Write(p[:step])
}

func TestWriteReadLenFrameShortWritesZeroAndIncrementalLarge(t *testing.T) {
	for _, size := range []int{0, 1, 7, 64*1024 + 317} {
		payload := make([]byte, size)
		if size > 0 {
			_, _ = rand.Read(payload)
		}
		sw := &chunkedShortWriter{maxStep: 5}
		if err := writeLenFrame(sw, payload); err != nil {
			t.Fatalf("writeLenFrame(size=%d) failed on partial writer: %v", size, err)
		}
		got, err := readLenFrame(&sw.buf)
		if err != nil {
			t.Fatalf("readLenFrame(size=%d) failed: %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload mismatch at size=%d: got len=%d", size, len(got))
		}
	}

	if err := writeLenFrame(io.Discard, make([]byte, MaxFrameBytes+1)); err == nil {
		t.Fatal("expected oversized writeLenFrame to fail")
	}
}

func TestNormalizeModeAndPhysicalInterfacePreference(t *testing.T) {
	cases := map[string]Mode{
		"":           ModeAuto,
		"auto":       ModeAuto,
		"visiontcp":  ModeAuto,
		"vision-tcp": ModeAuto,
		"ftcp":       ModeAuto,
		"TCP":        ModeTCP,
		"webrtc":     ModeWebRTC,
		"p2p":        ModeWebRTC,
		"unknown":    ModeAuto,
	}
	for raw, want := range cases {
		if got := NormalizeMode(raw); got != want {
			t.Fatalf("NormalizeMode(%q) = %q, want %q", raw, got, want)
		}
	}
	if VisionTCPSupported() || VisionTCPv6Supported() || VisionTCPPrivilegeHint() != "" {
		t.Fatal("retired VisionTCP helpers returned unexpected values")
	}

	prev := PreferredPhysicalInterface()
	defer SetPreferredPhysicalInterface(prev)
	SetPreferredPhysicalInterface("  en0  ")
	if got := PreferredPhysicalInterface(); got != "en0" {
		t.Fatalf("PreferredPhysicalInterface = %q, want en0", got)
	}

	// Listen disabled in WebRTC mode.
	if _, err := Listen("127.0.0.1:0", "", "r1", ModeWebRTC, nil); err == nil {
		t.Fatal("expected Listen in ModeWebRTC to fail")
	}
	// DialAuto rejects empty target.
	if _, _, err := DialAuto(context.Background(), "", "", DialOptions{}); err == nil {
		t.Fatal("expected DialAuto empty target to fail")
	}
}

func TestBindControlsLoopbackAndEnvBypass(t *testing.T) {
	prev := PreferredPhysicalInterface()
	defer SetPreferredPhysicalInterface(prev)

	// Switching preferred interface must not deadlock or break loopback sockets.
	SetPreferredPhysicalInterface("en0")
	ucLoop, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ucLoop.Close()
	BindUDPConnToPreferredInterface(ucLoop)
	BindUDPConnToPreferredInterface(nil)

	// Dual-stack wildcard UDP socket with AETHERMESH_NO_PHYS_BIND=1 and normal mode.
	t.Setenv("AETHERMESH_NO_PHYS_BIND", "1")
	ucWild, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ucWild.Close()
	BindUDPConnToPreferredInterface(ucWild)

	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Setenv("AETHERMESH_NO_PHYS_BIND", "0")
		SetPreferredPhysicalInterface("nonexistent_iface_99")
		BindUDPConnToPreferredInterface(ucWild)

		// Verify SetSocketTTLControl and ReusePortDialControl succeed on loopback TCP dial.
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err == nil {
				_ = c.Close()
			}
		}()
		d := net.Dialer{Control: SetSocketTTLControl(4)}
		c, err := d.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatalf("SetSocketTTLControl dial loopback: %v", err)
		}
		_ = c.Close()
	}
}

func TestStealthMultiKeyAndReplayCacheEviction(t *testing.T) {
	ownerKey := []byte("owner-key-0123456789abcdef012345")
	friendKey := []byte("friend-key-0123456789abcdef01234")

	accepted := make(chan string, 4)
	srv, err := Listen("127.0.0.1:0", "", "srv-multi", ModeTCP, func(id string, c FrameConn) {
		accepted <- id
		_ = c.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetLinkKeys([][]byte{ownerKey, friendKey})

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.TCPPort()))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	for _, tc := range []struct {
		id  string
		key []byte
	}{
		{"owner-peer", ownerKey},
		{"friend-peer", friendKey},
	} {
		fc, remoteID, err := DialTCP(ctx, addr, DialOptions{
			LocalRouteID: tc.id,
			LinkKey:      tc.key,
		})
		if err != nil {
			t.Fatalf("DialTCP(%s) failed: %v", tc.id, err)
		}
		_ = fc.Close()
		if remoteID != "srv-multi" {
			t.Fatalf("got remoteID %q, want srv-multi", remoteID)
		}
		if got := <-accepted; got != tc.id {
			t.Fatalf("server got %q, want %q", got, tc.id)
		}
	}

	// Expired timestamp must be rejected by parseStealthHelloFrame.
	now := time.Now().UTC()
	staleFrame, err := buildStealthHelloFrame("stale-peer", ownerKey, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseStealthHelloFrame(staleFrame, ownerKey, now, newNonceReplayCache()); err == nil {
		t.Fatal("expected expired stealth frame to fail")
	}

	// Flood replay cache past stealthReplayMaxItems to verify bounded eviction.
	rc := newNonceReplayCache()
	var firstNonce [stealthNonceLen]byte
	firstNonce[0] = 0xAA
	if !rc.checkAndMark(firstNonce, now) {
		t.Fatal("first nonce mark failed")
	}
	if rc.checkAndMark(firstNonce, now) {
		t.Fatal("duplicate nonce should be rejected")
	}
	for i := 0; i < stealthReplayMaxItems+64; i++ {
		var n [stealthNonceLen]byte
		binary.BigEndian.PutUint64(n[:8], uint64(i+1))
		_ = rc.checkAndMark(n, now)
	}
	if len(rc.seen) > stealthReplayMaxItems {
		t.Fatalf("replay cache exceeded max items: %d > %d", len(rc.seen), stealthReplayMaxItems)
	}
}

func TestSTUNTCPTxIDVerificationAndXORPrecedence(t *testing.T) {
	// 1. Unit-test parseSTUNMappedAddr: MAPPED-ADDRESS (0x0001) corrupted by ALG to 192.168.1.50:1111
	//    followed by XOR-MAPPED-ADDRESS (0x0020) carrying real public 93.184.216.34:45678.
	const magic uint32 = 0x2112A442
	var magicAndTx [16]byte
	binary.BigEndian.PutUint32(magicAndTx[0:4], magic)
	_, _ = rand.Read(magicAndTx[4:16])

	var attrs []byte
	// Attr 1: MAPPED-ADDRESS (0x0001) -> 192.168.1.50:1111 (ALG-rewritten)
	attrs = binary.BigEndian.AppendUint16(attrs, 0x0001)
	attrs = binary.BigEndian.AppendUint16(attrs, 8)
	attrs = append(attrs, 0x00, 0x01, 0x04, 0x57, 192, 168, 1, 50)
	// Attr 2: XOR-MAPPED-ADDRESS (0x0020) -> 93.184.216.34:45678
	attrs = binary.BigEndian.AppendUint16(attrs, 0x0020)
	attrs = binary.BigEndian.AppendUint16(attrs, 8)
	xorPort := uint16(45678) ^ uint16(magic>>16)
	wantIP := net.IPv4(93, 184, 216, 34).To4()
	attrs = append(attrs, 0x00, 0x01, byte(xorPort>>8), byte(xorPort))
	for i := 0; i < 4; i++ {
		attrs = append(attrs, wantIP[i]^magicAndTx[i])
	}

	gotIP, gotPort, ok := parseSTUNMappedAddr(attrs, magicAndTx[:])
	if !ok || !gotIP.Equal(wantIP) || gotPort != 45678 {
		t.Fatalf("expected XOR-MAPPED-ADDRESS 93.184.216.34:45678 to win over MAPPED-ADDRESS, got %v:%d (ok=%v)", gotIP, gotPort, ok)
	}

	// Zero port or unspecified 0.0.0.0 must be rejected.
	var badAttrs []byte
	badAttrs = binary.BigEndian.AppendUint16(badAttrs, 0x0001)
	badAttrs = binary.BigEndian.AppendUint16(badAttrs, 8)
	badAttrs = append(badAttrs, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0)
	if _, _, ok := parseSTUNMappedAddr(badAttrs, magicAndTx[:]); ok {
		t.Fatal("expected 0.0.0.0:0 MAPPED-ADDRESS to be rejected")
	}

	// 2. End-to-end TCP STUN server: server 1 returns wrong Transaction ID (must be rejected),
	//    server 2 returns valid matching Transaction ID (must succeed).
	badSrv, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badSrv.Close()
	go func() {
		c, err := badSrv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var req [20]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			return
		}
		var resp [32]byte
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], magic)
		for i := 8; i < 20; i++ {
			resp[i] = req[i] ^ 0xFF // tampered txID!
		}
		binary.BigEndian.PutUint16(resp[20:22], 0x0001)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01
		binary.BigEndian.PutUint16(resp[26:28], 50000)
		copy(resp[28:32], []byte{1, 2, 3, 4})
		_, _ = c.Write(resp[:])
	}()

	goodSrv, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer goodSrv.Close()
	go func() {
		c, err := goodSrv.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var req [20]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			return
		}
		var resp [32]byte
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], magic)
		copy(resp[8:20], req[8:20])
		binary.BigEndian.PutUint16(resp[20:22], 0x0001)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01
		binary.BigEndian.PutUint16(resp[26:28], 51234)
		copy(resp[28:32], []byte{93, 184, 216, 34})
		_, _ = c.Write(resp[:])
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	mapped, err := ProbePublicTCPAddrStrict(ctx, 0, []string{badSrv.Addr().String(), goodSrv.Addr().String()})
	if err != nil || mapped != "93.184.216.34:51234" {
		t.Fatalf("ProbePublicTCPAddrStrict = (%q, %v), want 93.184.216.34:51234", mapped, err)
	}
}

func TestARQMalformedContinuationPingPongResetAndSackRanges(t *testing.T) {
	rawA, rawB := newSimDatagramPair(0, 0)
	defer rawA.Close()
	defer rawB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		cliFC, srvFC   FrameConn
		cliErr, srvErr error
		wg             sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cliFC, cliErr = DialARQFrameConn(ctx, rawA, rawA.LocalAddr(), rawA.RemoteAddr(), "")
	}()
	go func() {
		defer wg.Done()
		srvFC, srvErr = AcceptARQFrameConn(ctx, rawB, rawB.LocalAddr(), rawB.RemoteAddr(), "")
	}()
	wg.Wait()
	if cliErr != nil || srvErr != nil {
		t.Fatalf("ARQ connect: cli=%v srv=%v", cliErr, srvErr)
	}
	defer cliFC.Close()
	defer srvFC.Close()

	srvARQ := srvFC.(*arqFrameConn).arq

	// Exercise Ping/Pong RTT sample & extended SACK range snapshot (>128 gap).
	var pingPayload [8]byte
	binary.BigEndian.PutUint64(pingPayload[:], uint64(time.Now().Add(-10*time.Millisecond).UnixNano()))
	srvARQ.handleIncomingPacket(arqPacketHeader{pktType: arqPktPing}, pingPayload[:], nil)
	srvARQ.handleIncomingPacket(arqPacketHeader{pktType: arqPktPong}, pingPayload[:], nil)

	// Inject out-of-order chunk at seq=140 (>128) to exercise extended SACK range encoding/decoding.
	srvARQ.mu.Lock()
	srvARQ.handleDataPacketLocked(arqPacketHeader{pktType: arqPktData, flags: arqFlagFrameStart, seq: 140}, []byte("far"), time.Now())
	snap := srvARQ.buildAckSnapshotLocked(true)
	srvARQ.mu.Unlock()
	if len(snap.sackRanges) == 0 {
		t.Fatal("expected extended SACK range for out-of-order seq > rcvNxt+128")
	}
	encodedAck := encodeARQPacket(nil, arqPacketHeader{
		pktType: arqPktAck,
		cumAck:  snap.cumAck,
		advWin:  snap.advWin,
	}, nil, snap.sackRanges)
	decH, _, decRanges, ok := decodeARQPacket(encodedAck)
	if !ok || decH.pktType != arqPktAck || len(decRanges) != len(snap.sackRanges) {
		t.Fatalf("extended SACK encode/decode mismatch: ok=%v ranges=%v", ok, decRanges)
	}

	// Inject malformed continuation chunk carrying unexpected arqFlagFrameStart: ReadFrame must reject.
	srvARQ.mu.Lock()
	srvARQ.inOrderQueue = []arqPendingChunk{
		{flags: arqFlagFrameStart, data: []byte("part1")},
		{flags: arqFlagFrameStart | arqFlagFrameEnd, data: []byte("spliced")},
	}
	signalChanNonBlocking(srvARQ.rxNotifyCh)
	srvARQ.mu.Unlock()

	if _, err := srvFC.ReadFrame(); err == nil || !strings.Contains(err.Error(), "unexpected frame start") {
		t.Fatalf("expected malformed mid-frame start flag error, got %v", err)
	}
}
