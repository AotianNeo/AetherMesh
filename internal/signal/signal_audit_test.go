package signal

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCodecIntraWindowReplayAndStaleTimestampRejection(t *testing.T) {
	sender, err := newCodec("room-replay", "tok-replay")
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := newCodec("room-replay", "tok-replay")
	if err != nil {
		t.Fatal(err)
	}

	wire, err := sender.encode(Message{
		SessionID: "sess-r1",
		Role:      "client",
		Type:      "offer",
		SDP:       "test-sdp",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1st delivery succeeds.
	msg, valid, err := receiver.decode(wire)
	if err != nil || !valid || msg.SessionID != "sess-r1" {
		t.Fatalf("expected first decode valid, got valid=%v err=%v msg=%+v", valid, err, msg)
	}
	// Exact ciphertext replay within the 180s window must be rejected!
	if _, valid, err := receiver.decode(wire); err != nil || valid {
		t.Fatalf("expected exact ciphertext replay to be rejected, got valid=%v err=%v", valid, err)
	}

	// Stale timestamp (>180s old) must be rejected.
	staleWire, err := sender.encode(Message{
		SessionID: "sess-stale",
		Role:      "client",
		Type:      "offer",
		Timestamp: time.Now().Add(-10 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, valid, err := receiver.decode(staleWire); err != nil || valid {
		t.Fatalf("expected stale timestamp packet to be rejected, got valid=%v err=%v", valid, err)
	}
}

func TestLANUnicastAntiReplayStaleTimestampAndFloodResistance(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	aad := []byte("lan-aad")

	// Stale timestamp inside encrypted LAN unicast must be rejected.
	stalePkt, err := sealLANUnicast(key, aad, lanUnicastEnvelope{
		S: "peer-1",
		M: Message{
			SessionID: "s-old",
			Type:      "announce",
			Timestamp: time.Now().Add(-5 * time.Minute).Unix(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openLANUnicast(key, aad, stalePkt); err == nil {
		t.Fatal("expected stale LAN unicast packet to be rejected")
	}

	// Valid packet must be rejected on replay even >5s later (TTL=200s > 180s skew window),
	// and unauthenticated garbage must NOT bloat lanChannel.seen.
	ucSrv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	c, err := newCodec("lan-sec-room", "lan-sec-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	lc := &lanChannel{
		codec:           c,
		beaconKey:       deriveLANBeaconKey("lan-sec-room", "lan-sec-token"),
		unicast:         ucSrv,
		uport:           uint16(ucSrv.LocalAddr().(*net.UDPAddr).Port),
		recvCh:          make(chan Message, 16),
		peers:           make(map[string]time.Time),
		ownCookies:      make(map[string]time.Time),
		lastBeaconReply: make(map[string]time.Time),
		seen:            make(map[string]time.Time),
		ctx:             ctx,
		cancel:          cancel,
	}
	lc.wg.Add(1)
	go lc.readUnicastLoop()
	defer func() {
		_ = lc.Close()
		lc.wg.Wait()
	}()

	senderSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer senderSock.Close()
	dst := ucSrv.LocalAddr().(*net.UDPAddr)

	// Send 50 unauthenticated garbage UDP datagrams -> seen map must remain empty!
	for i := 0; i < 50; i++ {
		garbage := []byte("unauthenticated-garbage-packet-" + string(rune('A'+i)))
		_, _ = senderSock.WriteToUDP(garbage, dst)
	}
	time.Sleep(40 * time.Millisecond)
	lc.dedupMu.Lock()
	seenAfterGarbage := len(lc.seen)
	lc.dedupMu.Unlock()
	if seenAfterGarbage != 0 {
		t.Fatalf("unauthenticated UDP flood polluted dedup cache: len=%d, want 0", seenAfterGarbage)
	}

	// Send a valid encrypted packet, then replay the exact same packet -> only 1 message delivered.
	validPkt, err := sealLANUnicast(c.key, []byte(c.topic), lanUnicastEnvelope{
		S: "other-sender-uuid",
		M: Message{SessionID: "lan-once", Type: "offer", FromNode: "n1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = senderSock.WriteToUDP(validPkt, dst)
	select {
	case got := <-lc.recvCh:
		if got.SessionID != "lan-once" {
			t.Fatalf("unexpected msg: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for valid LAN unicast")
	}

	// Backdate seen entry by 60s (previously expired after 5s!) and replay exact packet -> must still reject!
	lc.dedupMu.Lock()
	for k := range lc.seen {
		lc.seen[k] = time.Now().Add(-60 * time.Second)
	}
	lc.dedupMu.Unlock()

	_, _ = senderSock.WriteToUDP(validPkt, dst)
	select {
	case dup := <-lc.recvCh:
		t.Fatalf("60s replayed LAN unicast should have been dropped, got %+v", dup)
	case <-time.After(80 * time.Millisecond):
	}
}

func TestDNSCompressionPointerLoopAndParseLANURL(t *testing.T) {
	// Self-referencing DNS compression pointer at offset 12 (\xC0\x0C) must be rejected immediately.
	loopPkt := make([]byte, 16)
	binary.BigEndian.PutUint16(loopPkt[2:4], 0x8400)
	binary.BigEndian.PutUint16(loopPkt[6:8], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	if _, _, ok := decodeDNSName(loopPkt, 12); ok {
		t.Fatal("expected self-referencing DNS compression pointer to fail")
	}
	// Forward compression pointer (\xC0\x14 at offset 12) must also fail.
	fwdPkt := make([]byte, 24)
	fwdPkt[12] = 0xC0
	fwdPkt[13] = 0x14
	if _, _, ok := decodeDNSName(fwdPkt, 12); ok {
		t.Fatal("expected forward DNS compression pointer to fail")
	}

	if _, port, err := parseLANURL("lan://multicast"); err != nil || port != defaultMDNSPort {
		t.Fatalf("parseLANURL default: port=%d err=%v", port, err)
	}
	if ua, port, err := parseLANURL("lan://224.0.0.251:15353/"); err != nil || port != 15353 || ua.IP.String() != "224.0.0.251" {
		t.Fatalf("parseLANURL explicit: ua=%v port=%d err=%v", ua, port, err)
	}
	for _, bad := range []string{"lan://multicast:0", "lan://multicast:99999", "lan://not-a-host-or-ip"} {
		if _, _, err := parseLANURL(bad); err == nil {
			t.Fatalf("expected parseLANURL(%q) to fail", bad)
		}
	}
}

func TestBencodeBombMalformedInputsAndPoisonedDHTValues(t *testing.T) {
	// 1. Deeply nested bencode list bomb ('l'*5000 + 'e'*5000) must fail cleanly without stack overflow.
	bomb := append(bytes.Repeat([]byte{'l'}, 5000), bytes.Repeat([]byte{'e'}, 5000)...)
	if _, _, err := bencodeDecode(bomb); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected max nesting depth error on bencode bomb, got %v", err)
	}

	// 2. Malformed bencode integers & string prefixes.
	for _, bad := range []string{"ie", "i01e", "i-0e", "01:a", "999:short", "d1:ai1e", "l1:a"} {
		if _, _, err := bencodeDecode([]byte(bad)); err == nil {
			t.Fatalf("expected malformed bencode %q to fail", bad)
		}
	}

	// 3. On mainline DHT (explicitBootstrap == ""), poisoned BEP-5 compact peers (127.0.0.1, 192.168.1.1, 198.18.0.1)
	//    must NOT be registered into discovered targets!
	c, err := newCodec("dht-sec", "tok-sec")
	if err != nil {
		t.Fatal(err)
	}
	dc := &dhtChannel{
		opts:         Options{Room: "dht-sec", Token: "tok-sec"},
		codec:        c,
		routingNodes: make(map[string]dhtNode),
		discovered:   make(map[string]*net.UDPAddr),
		tokens:       make(map[string][]byte),
	}
	for _, badIP := range []string{"127.0.0.1", "192.168.1.1", "198.18.0.5", "10.24.0.9", "224.0.0.251"} {
		dc.registerPeer(&net.UDPAddr{IP: net.ParseIP(badIP), Port: 6881})
	}
	if len(dc.discovered) != 0 {
		t.Fatalf("expected poisoned/private peers rejected in mainline mode, got %v", dc.discovered)
	}
	// Public peer is accepted in mainline mode.
	dc.registerPeer(&net.UDPAddr{IP: net.ParseIP("93.184.216.34"), Port: 6881})
	if len(dc.discovered) != 1 {
		t.Fatalf("expected public peer accepted, got %d", len(dc.discovered))
	}
}

func TestMultiChannelEncMetaUpdatesDedupExpiryAndRefresh(t *testing.T) {
	bus1, close1 := NewMemoryBus()
	defer close1()
	bus2, close2 := NewMemoryBus()
	defer close2()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var statusMu sync.Mutex
	var sawOnline int
	sender, err := ConnectMulti(ctx, MultiOptions{
		URLs:  []string{bus1, bus2},
		Room:  "multi-room",
		Token: "multi-tok",
		OnStatus: func(st MultiStatus) {
			statusMu.Lock()
			if st.Connected > sawOnline {
				sawOnline = st.Connected
			}
			statusMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	receiver, err := ConnectMulti(ctx, MultiOptions{
		URLs:          []string{bus1, bus2},
		Room:          "multi-room",
		Token:         "multi-tok",
		AutoReconnect: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()

	// Wait briefly for both sub-channels to come online so active-active dedup is exercised.
	time.Sleep(80 * time.Millisecond)
	if r, ok := receiver.(NetworkRefresher); ok {
		r.RefreshNetwork()
	}

	// Send announce #1 and immediately announce #2 with updated EncMeta (same SessionID & FromNode!):
	// bus1+bus2 copies of #1 must dedup to 1 message, while #2 with new EncMeta MUST NOT be falsely dropped!
	ts := time.Now().Unix()
	if err := sender.Send(ctx, Message{
		SessionID: "mesh-s1",
		Role:      "mesh",
		FromNode:  "node-1",
		Type:      "announce",
		EncMeta:   "leaseset-v1",
		Timestamp: ts,
	}); err != nil {
		t.Fatalf("send v1: %v", err)
	}
	if err := sender.Send(ctx, Message{
		SessionID: "mesh-s1",
		Role:      "mesh",
		FromNode:  "node-1",
		Type:      "announce",
		EncMeta:   "leaseset-v2-updated",
		Timestamp: ts,
	}); err != nil {
		t.Fatalf("send v2: %v", err)
	}

	var gotMetas []string
	for i := 0; i < 2; i++ {
		select {
		case m := <-receiver.Receive():
			gotMetas = append(gotMetas, m.EncMeta)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for announce %d (got %v)", i+1, gotMetas)
		}
	}
	if gotMetas[0] != "leaseset-v1" || gotMetas[1] != "leaseset-v2-updated" {
		t.Fatalf("unexpected EncMeta sequence: %v", gotMetas)
	}

	// Verify expired seen entry (>3min) in multiChannel is no longer treated as duplicate when len(seen) <= 512.
	mc := receiver.(*multiChannel)
	probeMsg := Message{SessionID: "exp-1", Type: "announce", EncMeta: "meta-x", Timestamp: ts}
	if !mc.isDuplicate(probeMsg) {
		// Newly inserted on first check; second check must be true.
		if !mc.isDuplicate(probeMsg) {
			t.Fatal("expected immediate repeat to be marked duplicate")
		}
	}
	mc.dedupMu.Lock()
	for k := range mc.seen {
		mc.seen[k] = time.Now().Add(-4 * time.Minute)
	}
	mc.dedupMu.Unlock()
	if mc.isDuplicate(probeMsg) {
		t.Fatal("expected >3min expired dedup entry to allow message even when len(seen) <= 512")
	}
}
