package p2p

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestSTUNParserXORPrecedenceIPv6AndBounds(t *testing.T) {
	req, wantTx := buildSTUNBindingRequest()
	if len(req) != 20 {
		t.Fatalf("unexpected STUN request len %d", len(req))
	}

	// Build response with ALG-corrupted MAPPED-ADDRESS (192.168.0.2:1000) first,
	// followed by authentic XOR-MAPPED-ADDRESS (203.0.113.7:54321).
	var attrs []byte
	attrs = binary.BigEndian.AppendUint16(attrs, 0x0001)
	attrs = binary.BigEndian.AppendUint16(attrs, 8)
	attrs = append(attrs, 0x00, 0x01, 0x03, 0xE8, 192, 168, 0, 2)

	attrs = binary.BigEndian.AppendUint16(attrs, 0x0020)
	attrs = binary.BigEndian.AppendUint16(attrs, 8)
	xp := uint16(54321) ^ uint16(stunMagicCookie>>16)
	attrs = append(attrs, 0x00, 0x01, byte(xp>>8), byte(xp))
	var magicBytes [4]byte
	binary.BigEndian.PutUint32(magicBytes[:], stunMagicCookie)
	wantV4 := net.IPv4(203, 0, 113, 7).To4()
	for i := 0; i < 4; i++ {
		attrs = append(attrs, wantV4[i]^magicBytes[i])
	}

	resp := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(attrs)))
	binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
	copy(resp[8:20], wantTx[:])
	copy(resp[20:], attrs)

	gotTx, gotIP, gotPort, ok := parseSTUNBindingResponse(resp)
	if !ok || gotTx != wantTx || !gotIP.Equal(wantV4) || gotPort != 54321 {
		t.Fatalf("XOR precedence failed: ok=%v ip=%v port=%d", ok, gotIP, gotPort)
	}

	// IPv6 XOR-MAPPED-ADDRESS (0x0020, fam=0x02).
	wantV6 := net.ParseIP("2001:db8::abcd:1234").To16()
	var attrs6 []byte
	attrs6 = binary.BigEndian.AppendUint16(attrs6, 0x0020)
	attrs6 = binary.BigEndian.AppendUint16(attrs6, 20)
	attrs6 = append(attrs6, 0x00, 0x02, byte(xp>>8), byte(xp))
	for i := 0; i < 16; i++ {
		attrs6 = append(attrs6, wantV6[i]^resp[4+i])
	}
	resp6 := make([]byte, 20+len(attrs6))
	copy(resp6[:20], resp[:20])
	binary.BigEndian.PutUint16(resp6[2:4], uint16(len(attrs6)))
	copy(resp6[20:], attrs6)

	_, gotIP6, gotPort6, ok := parseSTUNBindingResponse(resp6)
	if !ok || !gotIP6.Equal(wantV6) || gotPort6 != 54321 {
		t.Fatalf("IPv6 XOR-MAPPED-ADDRESS failed: ok=%v ip=%v port=%d", ok, gotIP6, gotPort6)
	}

	// Misaligned msgLen (not a multiple of 4) or truncated packet must fail.
	badAlign := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(badAlign[2:4], 10)
	if _, _, _, ok := parseSTUNBindingResponse(badAlign); ok {
		t.Fatal("expected misaligned STUN msgLen to be rejected")
	}
	if _, _, _, ok := parseSTUNBindingResponse(resp[:19]); ok {
		t.Fatal("expected short STUN packet to be rejected")
	}
}

func TestPickRandomSTUNAndEffectiveHosts(t *testing.T) {
	if got := pickRandomSTUNServers(DefaultSTUNServers, 0); got != nil {
		t.Fatalf("expected nil for n=0, got %v", got)
	}
	sub := pickRandomSTUNServers(DefaultSTUNServers, 2)
	if len(sub) != 2 || sub[0] == sub[1] {
		t.Fatalf("expected 2 distinct servers, got %v", sub)
	}
	if (ICEOptions{DisableSTUN: true, STUNServers: []string{"stun:127.0.0.1:3478"}}).effectiveSTUNHosts() != nil {
		t.Fatal("DisableSTUN=true must return nil hosts")
	}
	hosts := (ICEOptions{STUNServers: []string{"stun:127.0.0.1", "stuns:127.0.0.1:5349", "  "}}).effectiveSTUNHosts()
	if len(hosts) != 2 || hosts[0] != "127.0.0.1:3478" || hosts[1] != "127.0.0.1:5349" {
		t.Fatalf("unexpected effectiveSTUNHosts: %v", hosts)
	}
}

func TestUDPPuncherRejectsHostnamesAndOverlayCandidates(t *testing.T) {
	var reflexives []string
	var rMu sync.Mutex
	up, err := newUDPPuncher(func(cand string) {
		rMu.Lock()
		reflexives = append(reflexives, cand)
		rMu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	// Untrusted hostnames (would block on DNS if not rejected!), Fake-IP, overlay VIP, multicast, and port 0 must be ignored.
	for _, bad := range []string{
		"nonexistent.invalid.example:9000",
		"198.18.0.10:9000",
		"10.24.1.5:9000",
		"0.0.0.0:9000",
		"224.0.0.251:5353",
		"127.0.0.1:0",
		"127.0.0.1:70000",
	} {
		up.AddRemoteCandidate(bad)
	}
	up.mu.Lock()
	badCount := len(up.remoteCands)
	up.mu.Unlock()
	if badCount != 0 {
		t.Fatalf("expected all disallowed/hostname candidates rejected, got %d", badCount)
	}

	up.AddRemoteCandidate("127.0.0.1:41234")
	up.AddRemoteCandidate("127.0.0.1:41234") // duplicate ignored
	up.mu.Lock()
	goodCount := len(up.remoteCands)
	up.mu.Unlock()
	if goodCount != 1 {
		t.Fatalf("expected 1 deduplicated loopback candidate, got %d", goodCount)
	}

	// Local mock UDP STUN responder verifies StartSTUNDiscovery end-to-end offline.
	stunUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer stunUDP.Close()
	go func() {
		var buf [64]byte
		n, raddr, err := stunUDP.ReadFromUDP(buf[:])
		if err != nil || n < 20 {
			return
		}
		var resp [32]byte
		binary.BigEndian.PutUint16(resp[0:2], 0x0101)
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
		copy(resp[8:20], buf[8:20])
		binary.BigEndian.PutUint16(resp[20:22], 0x0001)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01
		binary.BigEndian.PutUint16(resp[26:28], uint16(raddr.Port))
		copy(resp[28:32], []byte{93, 184, 216, 34})
		_, _ = stunUDP.WriteToUDP(resp[:], raddr)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	up.StartSTUNDiscovery(ctx, ICEOptions{STUNServers: []string{stunUDP.LocalAddr().String()}})

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		rMu.Lock()
		got := len(reflexives)
		rMu.Unlock()
		if got > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rMu.Lock()
	defer rMu.Unlock()
	if len(reflexives) != 1 || reflexives[0] != net.JoinHostPort("93.184.216.34", strconv.Itoa(up.localPort)) {
		t.Fatalf("unexpected STUN reflexive candidates: %v", reflexives)
	}
}

func TestPureUDPPunchModeAndConcurrentTunnelConnInfoRace(t *testing.T) {
	// Nil Tunnel safety.
	var nilTun *Tunnel
	if nilTun.ConnInfo().ICEState != "disconnected" {
		t.Fatal("nil Tunnel ConnInfo mismatch")
	}
	select {
	case <-nilTun.Done():
	default:
		t.Fatal("nil Tunnel Done() should be closed")
	}
	_ = nilTun.Close()

	// Disable TCP punch to force pure UDP hole-punch + XChaCha20-Poly1305 + VisionARQ path,
	// while hammering HostSession.Tunnel.ConnInfo() concurrently under -race!
	t.Setenv("AETHERMESH_DISABLE_TCP_PUNCH", "1")

	memURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hostSig, err := signal.Connect(ctx, signal.Options{URL: memURL, Room: "udp-only", Token: "tok-udp"})
	if err != nil {
		t.Fatal(err)
	}
	defer hostSig.Close()

	cliSig, err := signal.Connect(ctx, signal.Options{URL: memURL, Room: "udp-only", Token: "tok-udp"})
	if err != nil {
		t.Fatal(err)
	}
	defer cliSig.Close()

	var sessMu sync.Mutex
	var activeSess *HostSession
	stopPoll := make(chan struct{})
	defer close(stopPoll)

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case msg, ok := <-hostSig.Receive():
				if !ok {
					return
				}
				if msg.Type == "offer" {
					s, err := AcceptOffer(
						ctx,
						msg,
						hostSig,
						ICEOptions{DisableSTUN: true},
						func(_ *Tunnel) protocol.RequestHandler {
							return func(_ context.Context, req protocol.Envelope) protocol.Envelope {
								raw, _ := json.Marshal(map[string]string{"echo": req.Method})
								return protocol.Envelope{
									ID:     req.ID,
									Type:   "resp",
									Result: raw,
								}
							}
						},
						nil,
						nil,
					)
					if err == nil {
						sessMu.Lock()
						activeSess = s
						sessMu.Unlock()
					}
				} else if msg.Type == "candidates" {
					sessMu.Lock()
					s := activeSess
					sessMu.Unlock()
					if s != nil {
						s.AddRemoteCandidates(msg.Candidates)
					}
				}
			}
		}
	}()

	// Concurrently poll ConnInfo() while AcceptOffer transitions placeholder -> connected.
	go func() {
		for {
			select {
			case <-stopPoll:
				return
			default:
				sessMu.Lock()
				s := activeSess
				sessMu.Unlock()
				if s != nil {
					_ = s.Tunnel.ConnInfo()
				}
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	cliTun, err := DialWithChannel(ctx, cliSig, "sess-udp-only-1", ICEOptions{DisableSTUN: true})
	if err != nil {
		t.Fatalf("DialWithChannel (pure UDP punch): %v", err)
	}
	defer cliTun.Close()

	if info := cliTun.ConnInfo(); info.Transport != "udp-punch" {
		t.Fatalf("expected transport udp-punch when TCP punch disabled, got %q", info.Transport)
	}
	var out map[string]string
	if err := cliTun.RPC.Call(ctx, "ping_udp", nil, &out); err != nil || out["echo"] != "ping_udp" {
		t.Fatalf("RPC over pure UDP ARQ failed: out=%v err=%v", out, err)
	}

	// Also exercise dual-stack mode (TCP-Punch + UDP-Punch racing concurrently) over DialWithChannel.
	t.Setenv("AETHERMESH_DISABLE_TCP_PUNCH", "0")
	cliTunDual, err := DialWithChannel(ctx, cliSig, "sess-dual-stack-2", ICEOptions{DisableSTUN: true})
	if err != nil {
		t.Fatalf("DialWithChannel (dual-stack): %v", err)
	}
	defer cliTunDual.Close()
	if err := cliTunDual.RPC.Call(ctx, "ping_dual", nil, &out); err != nil || out["echo"] != "ping_dual" {
		t.Fatalf("RPC over dual-stack P2P failed: out=%v err=%v", out, err)
	}
}

func TestCandidateEncodingSessionDescErrorsAndUDPPeerDeadlines(t *testing.T) {
	if k, a, ok := decodeTypedCandidate("tcp:127.0.0.1:8080"); !ok || k != "tcp" || a != "127.0.0.1:8080" {
		t.Fatalf("decodeTypedCandidate tcp shorthand failed: %s %s %v", k, a, ok)
	}
	if k, a, ok := decodeTypedCandidate("udp:127.0.0.1:9090"); !ok || k != "udp" || a != "127.0.0.1:9090" {
		t.Fatalf("decodeTypedCandidate udp shorthand failed: %s %s %v", k, a, ok)
	}
	if k, a, ok := decodeTypedCandidate(`{"a":"127.0.0.1:7000"}`); !ok || k != "udp" || a != "127.0.0.1:7000" {
		t.Fatalf("decodeTypedCandidate default kind failed: %s %s %v", k, a, ok)
	}
	if _, _, ok := decodeTypedCandidate("garbage"); ok {
		t.Fatal("expected garbage candidate string to fail")
	}

	for _, badSDP := range []string{"{bad", `{"v":1,"pub":"abc","tok":"0123456789abcdef"}`, `{"v":2,"pub":"","tok":"short"}`} {
		if _, err := decodeSessionDesc(badSDP); err == nil {
			t.Fatalf("expected invalid session desc %q to fail", badSDP)
		}
	}

	opts := DialOptions{
		SignalURL:  " mem://a ",
		SignalURLs: []string{"mem://a", "mem://b", "  "},
	}
	if urls := opts.EffectiveSignalURLs(); len(urls) != 2 || urls[0] != "mem://a" || urls[1] != "mem://b" {
		t.Fatalf("EffectiveSignalURLs = %v", urls)
	}

	up, err := newUDPPuncher(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := up.SetPeerAuth([]byte("k"), "not-hex"); err == nil {
		t.Fatal("expected invalid peer token hex to fail")
	}
	pc := newUDPPeerConn(up, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9999}, []byte("0123456789abcdef"))
	defer pc.Close()

	// Expired read & write deadlines must return os.ErrDeadlineExceeded immediately.
	_ = pc.SetDeadline(time.Now().Add(-10 * time.Millisecond))
	var small [2]byte
	if _, err := pc.Read(small[:]); err == nil {
		t.Fatal("expected expired read deadline to fail")
	}
	if _, err := pc.Write([]byte("hi")); err == nil {
		t.Fatal("expected expired write deadline to fail")
	}
	_ = pc.SetDeadline(time.Time{})

	// Short read buffer returns io.ErrShortBuffer.
	pc.deliver([]byte("12345"))
	if _, err := pc.Read(small[:]); err == nil {
		t.Fatal("expected short read buffer error")
	}
}
