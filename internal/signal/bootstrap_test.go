package signal

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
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

func TestWebTorrentSignaling(t *testing.T) {
	var mu sync.Mutex
	var conns []*websocket.Conn
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Go-http-client") {
			t.Errorf("unexpected WebTorrent User-Agent: %q", ua)
		}
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		c.SetReadLimit(1 << 20)
		defer c.CloseNow()
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var ann wtAnnounce
			if json.Unmarshal(data, &ann) == nil && len(ann.Offers) > 0 {
				if len(ann.Offers) > 3 {
					t.Errorf("expected at most 3 offers, got %d", len(ann.Offers))
				}
				seenIDs := make(map[string]bool)
				seenSDPs := make(map[string]bool)
				for _, off := range ann.Offers {
					if seenIDs[off.OfferID] {
						t.Errorf("duplicate offer_id %q", off.OfferID)
					}
					seenIDs[off.OfferID] = true
					if seenSDPs[off.Offer.SDP] {
						t.Errorf("duplicate SDP in offers")
					}
					seenSDPs[off.Offer.SDP] = true
					if !strings.HasPrefix(off.Offer.SDP, "v=0\r\no=- ") || !strings.Contains(off.Offer.SDP, "a=fmtp:98 ") {
						t.Errorf("offer.sdp is not valid WebRTC SDP: %q", off.Offer.SDP)
					}
					if strings.Contains(off.Offer.SDP, `{"sender_id":`) {
						t.Errorf("offer.sdp leaked raw WirePacket JSON")
					}
				}
				mu.Lock()
				peers := append([]*websocket.Conn(nil), conns...)
				mu.Unlock()
				for _, peer := range peers {
					if peer != c {
						_ = wsjson.Write(r.Context(), peer, map[string]any{
							"action":    "announce",
							"info_hash": ann.InfoHash,
							"peer_id":   ann.PeerID,
							"offer_id":  ann.Offers[0].OfferID,
							"offer":     ann.Offers[0].Offer,
						})
					}
				}
			}
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wtURL := "wt://" + strings.TrimPrefix(srv.URL, "http://")
	ch1, err := Connect(ctx, Options{URL: wtURL, Room: "room-wt", Token: "secret-tok-wt"})
	if err != nil {
		t.Fatalf("connect wt ch1: %v", err)
	}
	defer ch1.Close()

	ch2, err := Connect(ctx, Options{URL: wtURL, Room: "room-wt", Token: "secret-tok-wt"})
	if err != nil {
		t.Fatalf("connect wt ch2: %v", err)
	}
	defer ch2.Close()

	// Verify UTC day infoHash rotation.
	wt1 := ch1.(*wtChannel)
	wt1.ihMu.Lock()
	wt1.infoHashDate = "1999-12-31"
	oldIH := wt1.infoHash
	wt1.ihMu.Unlock()
	newIH, rotated := wt1.currentInfoHash()
	if !rotated || newIH == "" || newIH != oldIH && len(newIH) == 0 {
		t.Fatalf("expected infoHash rotation across UTC day boundary")
	}

	if err := ch1.Send(ctx, Message{SessionID: "wt-1", Role: "mesh", FromNode: "wt-a", Type: "announce"}); err != nil {
		t.Fatalf("wt send: %v", err)
	}

	select {
	case msg := <-ch2.Receive():
		if msg.FromNode != "wt-a" || msg.SessionID != "wt-1" {
			t.Fatalf("unexpected wt msg: %+v", msg)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("timeout waiting for WebTorrent signaling message")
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

func TestWSUserAgentNoGoHTTPClient(t *testing.T) {
	gotUA := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA <- r.Header.Get("User-Agent")
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err == nil {
			_ = c.Close(websocket.StatusNormalClosure, "")
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	ch, err := Connect(ctx, Options{URL: wsURL, Room: "r1", Token: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()

	ua := <-gotUA
	if ua == "" || strings.Contains(ua, "Go-http-client") {
		t.Fatalf("unexpected ws User-Agent: %q", ua)
	}
}

func TestFilterNoBT(t *testing.T) {
	in := []string{"ws://127.0.0.1:9527/signal", "dht://mainline", "wt://tracker.openwebtorrent.com", "wss://example.com/sig"}
	out := config.FilterSignalURLs(in, true)
	if len(out) != 2 || out[0] != "ws://127.0.0.1:9527/signal" || out[1] != "wss://example.com/sig" {
		t.Fatalf("unexpected FilterSignalURLs output: %v", out)
	}
}
