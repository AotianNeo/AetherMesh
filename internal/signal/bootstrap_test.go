package signal

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	wcrypto "aethermesh/internal/crypto"
)

func encodeCompactPeer(ua *net.UDPAddr) string {
	ip4 := ua.IP.To4()
	buf := make([]byte, 6)
	copy(buf[:4], ip4)
	binary.BigEndian.PutUint16(buf[4:6], uint16(ua.Port))
	return string(buf)
}

func TestDHTBootstrapSignaling(t *testing.T) {
	// Start an in-process minimal BEP-5 DHT router on 127.0.0.1:0.
	routerConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer routerConn.Close()

	go func() {
		peersByHash := make(map[string]map[string]*net.UDPAddr)
		buf := make([]byte, 4096)
		for {
			n, remote, err := routerConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			val, _, err := bencodeDecode(buf[:n])
			if err != nil {
				continue
			}
			dict, ok := val.(map[string]any)
			if !ok {
				continue
			}
			if dict["y"] != "q" {
				continue
			}
			tid, _ := dict["t"].(string)
			q, _ := dict["q"].(string)
			ver, _ := dict["v"].(string)
			if len(tid) != 2 || strings.HasPrefix(tid, "gp") || strings.HasPrefix(tid, "ap") {
				t.Errorf("unexpected DHT transaction id %q", tid)
			}
			if ver != dhtClientVersion {
				t.Errorf("unexpected DHT client version %q", ver)
			}
			args, _ := dict["a"].(map[string]any)
			ih, _ := args["info_hash"].(string)
			if peersByHash[ih] == nil {
				peersByHash[ih] = make(map[string]*net.UDPAddr)
			}
			switch q {
			case "get_peers":
				peersByHash[ih][remote.String()] = remote
				var vals []any
				for _, ua := range peersByHash[ih] {
					if ua.String() != remote.String() {
						vals = append(vals, encodeCompactPeer(ua))
					}
				}
				r := map[string]any{
					"id":    strings.Repeat("R", 20),
					"token": "tok123",
				}
				if len(vals) > 0 {
					r["values"] = vals
				}
				resp := bencodeEncode(map[string]any{"t": tid, "y": "r", "r": r})
				_, _ = routerConn.WriteToUDP(resp, remote)
			case "announce_peer":
				peersByHash[ih][remote.String()] = remote
				resp := bencodeEncode(map[string]any{"t": tid, "y": "r", "r": map[string]any{"id": strings.Repeat("R", 20)}})
				_, _ = routerConn.WriteToUDP(resp, remote)
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dhtURL := "dht://" + routerConn.LocalAddr().String()
	ch1, err := Connect(ctx, Options{URL: dhtURL, Room: "room-dht", Token: "secret-tok-123"})
	if err != nil {
		t.Fatalf("connect ch1: %v", err)
	}
	defer ch1.Close()

	ch2, err := Connect(ctx, Options{URL: dhtURL, Room: "room-dht", Token: "secret-tok-123"})
	if err != nil {
		t.Fatalf("connect ch2: %v", err)
	}
	defer ch2.Close()

	// Wait briefly for BEP-5 get_peers + announce_peer discovery, then exchange encrypted announces so both peers discover each other regardless of query order.
	deadline := time.Now().Add(6 * time.Second)
	var got Message
	var ok bool
	for time.Now().Before(deadline) && !ok {
		_ = ch2.Send(ctx, Message{
			SessionID: "sess-2",
			Role:      "mesh",
			FromNode:  "node-b",
			Type:      "announce",
		})
		_ = ch1.Send(ctx, Message{
			SessionID: "sess-1",
			Role:      "mesh",
			FromNode:  "node-a",
			Type:      "announce",
		})
		select {
		case got = <-ch2.Receive():
			ok = true
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !ok || got.FromNode != "node-a" || got.SessionID != "sess-1" {
		t.Fatalf("did not receive encrypted DHT message on ch2 (ok=%v, got=%+v)", ok, got)
	}
}

func TestMemBusEncryptedSignalingAndIsolation(t *testing.T) {
	busURL, closeBus := NewMemoryBus()
	defer closeBus()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ch1, err := Connect(ctx, Options{URL: busURL, Room: "room-mem", Token: "tok-secret-1"})
	if err != nil {
		t.Fatalf("connect mem ch1: %v", err)
	}
	defer ch1.Close()

	ch2, err := Connect(ctx, Options{URL: busURL, Room: "room-mem", Token: "tok-secret-1"})
	if err != nil {
		t.Fatalf("connect mem ch2: %v", err)
	}
	defer ch2.Close()

	// Unrelated room/token subscriber on the same bus must never receive ch1's messages.
	chOther, err := Connect(ctx, Options{URL: busURL, Room: "room-mem", Token: "tok-wrong"})
	if err != nil {
		t.Fatalf("connect mem chOther: %v", err)
	}
	defer chOther.Close()

	if err := ch1.Send(ctx, Message{SessionID: "mem-1", Role: "mesh", FromNode: "mem-a", Type: "announce"}); err != nil {
		t.Fatalf("mem send: %v", err)
	}

	select {
	case msg := <-ch2.Receive():
		if msg.FromNode != "mem-a" || msg.SessionID != "mem-1" {
			t.Fatalf("unexpected mem msg: %+v", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for mem signaling message")
	}

	select {
	case leaked := <-chOther.Receive():
		t.Fatalf("wrong room/token unexpectedly received message: %+v", leaked)
	case <-time.After(150 * time.Millisecond):
	}

	// Verify ConnectMulti skips unreachable memory bus and brings live bus online.
	multi, err := ConnectMulti(ctx, MultiOptions{
		URLs:  []string{"mem://nonexistent-bus", busURL},
		Room:  "room-multi",
		Token: "tok-multi",
	})
	if err != nil {
		t.Fatalf("ConnectMulti failover on mem:// failed: %v", err)
	}
	_ = multi.Close()

	// Verify legacy ws:// / wt:// schemes are rejected.
	if _, err := Connect(ctx, Options{URL: "ws://127.0.0.1:9527/signal", Room: "r", Token: "t"}); err == nil {
		t.Fatal("expected ws:// scheme to be unsupported")
	}
	if _, err := Connect(ctx, Options{URL: "wt://tracker.openwebtorrent.com", Room: "r", Token: "t"}); err == nil {
		t.Fatal("expected wt:// scheme to be unsupported")
	}
}

func TestTopicHashZeroBrandPrefix(t *testing.T) {
	topic := wcrypto.TopicHash("my-room", "my-token")
	if len(topic) != 32 {
		t.Fatalf("expected 32-char hex TopicHash, got %d chars: %q", len(topic), topic)
	}
	if strings.Contains(topic, "aethermesh") || strings.Contains(topic, "/") {
		t.Fatalf("TopicHash leaked brand prefix: %q", topic)
	}
	if _, err := hex.DecodeString(topic); err != nil {
		t.Fatalf("TopicHash is not valid hex: %v", err)
	}
}

func TestCipherRoundTrip(t *testing.T) {
	key, err := wcrypto.DeriveKey("room-a", "tok-a")
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte(wcrypto.TopicHash("room-a", "tok-a"))
	ct, err := wcrypto.Encrypt(key, []byte("hello-signal"), aad)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := wcrypto.Decrypt(key, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "hello-signal" {
		t.Fatalf("unexpected plaintext: %q", pt)
	}
}

func TestDHTPutPacketStealthAndToken(t *testing.T) {
	c, err := newCodec("room-dht", "tok-dht")
	if err != nil {
		t.Fatal(err)
	}
	d := &dhtChannel{
		codec:  c,
		tokens: map[string][]byte{"127.0.0.1:6881": []byte("tok-xyz")},
	}
	enc, err := c.encode(Message{SessionID: "s1", Role: "mesh", FromNode: "n1", Type: "announce"})
	if err != nil {
		t.Fatal(err)
	}
	pkt := d.buildPutPacket("dGVzdA", d.tokens["127.0.0.1:6881"])
	val, _, err := bencodeDecode(pkt)
	if err != nil {
		t.Fatal(err)
	}
	dict := val.(map[string]any)
	if len(dict["t"].(string)) != 2 {
		t.Fatalf("expected 2-byte tid, got %q", dict["t"])
	}
	if dict["v"] != dhtClientVersion {
		t.Fatalf("expected version %q, got %q", dhtClientVersion, dict["v"])
	}
	args := dict["a"].(map[string]any)
	if args["token"] != "tok-xyz" {
		t.Fatalf("expected per-node token, got %q", args["token"])
	}
	_ = enc
}

func TestFilterNoBT(t *testing.T) {
	busURL, closeBus := NewMemoryBus()
	defer closeBus()
	in := []string{"lan://multicast", "dht://mainline", busURL}
	out := config.FilterSignalURLs(in, true)
	if len(out) != 2 || out[0] != "lan://multicast" || out[1] != busURL {
		t.Fatalf("unexpected FilterSignalURLs output: %v", out)
	}
}
