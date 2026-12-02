package signal

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

func parseMDNSRRTypesAndTTLs(t *testing.T, pkt []byte) (types map[uint16]uint32, ptrTarget string) {
	t.Helper()
	if len(pkt) < 12 {
		t.Fatalf("short mDNS packet: %d", len(pkt))
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, ok := decodeDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			t.Fatalf("invalid question at %d", i)
		}
		off = next + 4
	}

	types = make(map[uint16]uint32)
	total := anCount + nsCount + arCount
	for i := 0; i < total; i++ {
		_, next, ok := decodeDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			t.Fatalf("invalid RR at %d", i)
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			t.Fatalf("truncated RDATA at %d", i)
		}
		types[rrType] = ttl
		if rrType == 12 {
			if target, _, ok := decodeDNSName(pkt, rdataOff); ok {
				ptrTarget = target
			}
		}
		off = rdataOff + rdLen
	}
	return types, ptrTarget
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate UDP port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func TestMDNSBeaconFormatAndZeroFingerprint(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	day := time.Now().UTC().Format("2006-01-02")

	rpBA1 := randomHex(8)
	rpHA1 := computeBeaconTag(key, day, rpBA1)
	pkt1 := encodeMDNSBeacon(processMDNSInstance, 54321, rpBA1, rpHA1)

	if len(pkt1) < 12 || binary.BigEndian.Uint16(pkt1[2:4]) != 0x8400 {
		t.Fatalf("expected standard mDNS response header 0x8400")
	}
	for _, forbidden := range []string{"AMLD", "sender_id", "aethermesh"} {
		if bytes.Contains(bytes.ToLower(pkt1), []byte(forbidden)) {
			t.Fatalf("mDNS beacon leaked forbidden string %q", forbidden)
		}
	}
	if !bytes.Contains(pkt1, []byte("_companion-link")) {
		t.Fatalf("expected _companion-link service name in mDNS beacon")
	}

	rrTTLs, ptrTarget1 := parseMDNSRRTypesAndTTLs(t, pkt1)
	for _, wantType := range []uint16{12, 33, 16, 1} { // PTR, SRV, TXT, A
		ttl, exists := rrTTLs[wantType]
		if !exists {
			t.Fatalf("expected DNS record type %d in mDNS beacon", wantType)
		}
		if ttl < 60 {
			t.Fatalf("expected realistic TTL (>=60s) for record type %d, got %d", wantType, ttl)
		}
	}
	if ptrTarget1 != processMDNSInstance+"."+mdnsServiceSuffix {
		t.Fatalf("unexpected PTR target %q", ptrTarget1)
	}

	gotPort, gotBA, gotHA, ok := parseMDNSBeacon(pkt1)
	if !ok || gotPort != 54321 || gotBA != rpBA1 || gotHA != rpHA1 {
		t.Fatalf("parseMDNSBeacon mismatch: ok=%v port=%d ba=%q ha=%q", ok, gotPort, gotBA, gotHA)
	}
	if !verifyBeaconTag(key, gotBA, gotHA) {
		t.Fatalf("verifyBeaconTag failed for valid key")
	}

	wrongKey := make([]byte, 32)
	if verifyBeaconTag(wrongKey, gotBA, gotHA) {
		t.Fatalf("verifyBeaconTag unexpectedly succeeded for wrong key")
	}

	rpBA2 := randomHex(8)
	rpHA2 := computeBeaconTag(key, day, rpBA2)
	pkt2 := encodeMDNSBeacon(processMDNSInstance, 54321, rpBA2, rpHA2)
	_, ptrTarget2 := parseMDNSRRTypesAndTTLs(t, pkt2)
	if ptrTarget1 != ptrTarget2 {
		t.Fatalf("expected stable per-process instance name across beacons: %q vs %q", ptrTarget1, ptrTarget2)
	}
	if rpBA1 == rpBA2 || rpHA1 == rpHA2 {
		t.Fatalf("consecutive beacons must randomize rpBA and rpHA")
	}
}

func TestLANUnicastZeroFingerprintCiphertext(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xA0 + i)
	}
	aad := []byte("topic-test")
	env := lanUnicastEnvelope{
		S: "sender-1",
		M: Message{
			SessionID: "sess-1",
			FromNode:  "mac-neo",
			Type:      "offer",
			SDP:       "v=0\r\n",
		},
	}
	pkt, err := sealLANUnicast(key, aad, env)
	if err != nil {
		t.Fatalf("sealLANUnicast: %v", err)
	}
	for _, forbidden := range []string{"AMLD", "sender_id", "mac-neo", "offer", "sess-1", `"s"`} {
		if bytes.Contains(pkt, []byte(forbidden)) {
			t.Fatalf("encrypted unicast leaked plaintext %q", forbidden)
		}
	}

	got, err := openLANUnicast(key, aad, pkt)
	if err != nil {
		t.Fatalf("openLANUnicast: %v", err)
	}
	if got.S != env.S || got.M.FromNode != env.M.FromNode || got.M.SDP != env.M.SDP {
		t.Fatalf("decrypted mismatch: %+v", got)
	}

	wrongKey := make([]byte, 32)
	if _, err := openLANUnicast(wrongKey, aad, pkt); err == nil {
		t.Fatal("expected decryption failure with wrong key")
	}
}

func TestLANDiscoveryChannel(t *testing.T) {
	port := freeUDPPort(t)
	url := fmt.Sprintf("lan://multicast:%d", port)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	chA, err := Connect(ctx, Options{URL: url, Room: "lan-room", Token: "secret-token-1"})
	if err != nil {
		t.Fatalf("Connect chA: %v", err)
	}
	defer func() { _ = chA.Close() }()

	chB, err := Connect(ctx, Options{URL: url, Room: "lan-room", Token: "secret-token-1"})
	if err != nil {
		t.Fatalf("Connect chB: %v", err)
	}
	defer func() { _ = chB.Close() }()

	chWrong, err := Connect(ctx, Options{URL: url, Room: "lan-room", Token: "wrong-token"})
	if err != nil {
		t.Fatalf("Connect chWrong: %v", err)
	}
	defer func() { _ = chWrong.Close() }()

	if lcA, ok := chA.(*lanChannel); ok {
		if lcA.mdnsConn == nil || lcA.mdnsConn.LocalAddr().(*net.UDPAddr).Port != port {
			t.Fatalf("expected chA mDNS socket bound on port %d, got %v", port, lcA.mdnsConn)
		}
		if lcA.instance == "" || lcA.instance != processMDNSInstance {
			t.Fatalf("expected stable per-process instance name %q, got %q", processMDNSInstance, lcA.instance)
		}
	}

	want := Message{
		SessionID: "sess-lan-1",
		Role:      "mesh",
		FromNode:  "node-alpha",
		Type:      "announce",
		EncMeta:   "opaque-encrypted-meta",
	}
	if err := chA.Send(ctx, want); err != nil {
		t.Fatalf("chA.Send: %v", err)
	}

	select {
	case got := <-chB.Receive():
		if got.FromNode != want.FromNode || got.EncMeta != want.EncMeta || got.Type != want.Type {
			t.Fatalf("chB got unexpected message: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stealth mDNS + unicast message on chB")
	}

	select {
	case leak := <-chWrong.Receive():
		t.Fatalf("wrong token channel should not decrypt LAN message, got %+v", leak)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestLANBeaconKeyArgon2idHardening(t *testing.T) {
	k1 := deriveLANBeaconKey("room-a", "weak-passphrase")
	k2 := deriveLANBeaconKey("room-a", "weak-passphrase")
	k3 := deriveLANBeaconKey("room-b", "weak-passphrase")
	k4 := deriveLANBeaconKey("room-a", "other-passphrase")
	if len(k1) != 32 || !bytes.Equal(k1, k2) {
		t.Fatalf("expected deterministic 32-byte Argon2id beacon key")
	}
	if bytes.Equal(k1, k3) {
		t.Fatalf("beacon key must bind room salt")
	}
	if bytes.Equal(k1, k4) {
		t.Fatalf("beacon key must bind token")
	}
	c, err := newCodec("room-a", "weak-passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, c.key) {
		t.Fatalf("beacon key must be domain-separated from HKDF codec key")
	}
	day := time.Now().UTC().Format("2006-01-02")
	rpBA := randomHex(8)
	rpHA := computeBeaconTag(k1, day, rpBA)
	if !verifyBeaconTag(k1, rpBA, rpHA) {
		t.Fatalf("verifyBeaconTag failed for Argon2id beacon key")
	}
	if verifyBeaconTag(c.key, rpBA, rpHA) {
		t.Fatalf("raw codec key must not verify Argon2id-derived beacon tag")
	}
}

func TestLANLoopbackUnicastBeaconDiscovery(t *testing.T) {
	// Even if two peers use different multicast ports (simulating blocked multicast across QEMU/NAT),
	// deterministic unicast discovery ports (19530..19535) must discover and deliver signaling over 127.0.0.1.
	p1 := freeUDPPort(t)
	p2 := freeUDPPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	chA, err := Connect(ctx, Options{URL: fmt.Sprintf("lan://multicast:%d", p1), Room: "loop-room", Token: "loop-token-secret"})
	if err != nil {
		t.Fatalf("Connect chA: %v", err)
	}
	defer func() { _ = chA.Close() }()

	chB, err := Connect(ctx, Options{URL: fmt.Sprintf("lan://multicast:%d", p2), Room: "loop-room", Token: "loop-token-secret"})
	if err != nil {
		t.Fatalf("Connect chB: %v", err)
	}
	defer func() { _ = chB.Close() }()

	want := Message{
		SessionID: "sess-loop-1",
		Role:      "mesh",
		FromNode:  "sim-ios",
		Type:      "announce",
		EncMeta:   "loopback-encrypted-meta",
	}
	if err := chA.Send(ctx, want); err != nil {
		t.Fatalf("chA.Send: %v", err)
	}

	select {
	case got := <-chB.Receive():
		if got.FromNode != want.FromNode || got.EncMeta != want.EncMeta {
			t.Fatalf("unexpected message on chB: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for unicast loopback beacon discovery between chA and chB")
	}
}
