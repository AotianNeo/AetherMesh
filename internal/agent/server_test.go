package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func startLocalAgent(t *testing.T, authUser, authPass string, dial DialFunc) (addr string, cancel context.CancelFunc) {
	t.Helper()
	// Allocate a free loopback port, then let ServeDualAgent / ServeDualAgentWithAuth bind it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probe.Addr().String()
	_ = probe.Close()

	ctx, cancelFn := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		if authUser != "" || authPass != "" {
			errCh <- ServeDualAgentWithAuth(ctx, listenAddr, authUser, authPass, dial)
		} else {
			errCh <- ServeDualAgent(ctx, listenAddr, dial)
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", listenAddr, 50*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return listenAddr, func() {
				cancelFn()
				select {
				case <-errCh:
				case <-time.After(2 * time.Second):
				}
			}
		}
		select {
		case err := <-errCh:
			t.Fatalf("agent exited early: %v", err)
		default:
			time.Sleep(15 * time.Millisecond)
		}
	}
	cancelFn()
	t.Fatalf("agent failed to listen on %s", listenAddr)
	return "", nil
}

func TestServeDualAgentRejectsNonLoopbackWithoutAuth(t *testing.T) {
	noopDial := func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		return nil, errors.New("unused")
	}
	for _, badAddr := range []string{"0.0.0.0:10808", ":10808", "192.168.1.50:10808", "[::]:10808", "bad-addr"} {
		if err := ServeDualAgent(context.Background(), badAddr, noopDial); err == nil {
			t.Fatalf("expected unauthenticated ServeDualAgent(%q) to be rejected", badAddr)
		}
	}
	if err := ServeDualAgent(context.Background(), "127.0.0.1:0", nil); err == nil {
		t.Fatal("expected nil DialFunc to be rejected")
	}
	if err := ServeDualAgentWithAuth(context.Background(), "127.0.0.1:0", "", "pass", noopDial); err == nil {
		t.Fatal("expected empty username to be rejected")
	}
	if err := ServeDualAgentWithAuth(context.Background(), "127.0.0.1:0", "user", "", noopDial); err == nil {
		t.Fatal("expected empty password to be rejected")
	}
	if err := ServeDualAgentWithAuth(context.Background(), "bad-listen", "user", "pass", noopDial); err == nil {
		t.Fatal("expected invalid listen address to be rejected")
	}
}

func TestSOCKS5UnauthenticatedAndValidation(t *testing.T) {
	var mu sync.Mutex
	var dialed []string

	mockDial := func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		if strings.HasPrefix(addr, "fail.example:") {
			return nil, errors.New("upstream unreachable")
		}
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			_, _ = io.Copy(c2, c2)
		}()
		return c1, nil
	}

	proxyAddr, stop := startLocalAgent(t, "", "", mockDial)
	defer stop()

	// 1. SOCKS5 Domain (0x03) round-trip
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("unexpected SOCKS5 greeting reply: %v err=%v", greet, err)
	}
	dom := "api.example.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, []byte(dom)...)
	req = append(req, 0x01, 0xBB) // port 443
	_, _ = c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 domain connect failed: %v err=%v", rep, err)
	}
	_, _ = c.Write([]byte("PING_SOCKS5"))
	echo := make([]byte, 11)
	if _, err := io.ReadFull(c, echo); err != nil || string(echo) != "PING_SOCKS5" {
		t.Fatalf("SOCKS5 echo mismatch: %q err=%v", string(echo), err)
	}
	_ = c.Close()

	// 2. SOCKS5 IPv4 (0x01) and IPv6 (0x04)
	for _, tc := range []struct {
		atyp byte
		addr []byte
		port uint16
		want string
	}{
		{0x01, []byte{203, 0, 113, 9}, 8080, "203.0.113.9:8080"},
		{0x04, net.ParseIP("2001:db8::42").To16(), 8443, "[2001:db8::42]:8443"},
	} {
		sc, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
		_, _ = io.ReadFull(sc, greet)
		var pkt []byte
		pkt = append(pkt, 0x05, 0x01, 0x00, tc.atyp)
		pkt = append(pkt, tc.addr...)
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], tc.port)
		pkt = append(pkt, pb[:]...)
		_, _ = sc.Write(pkt)
		if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x00 {
			t.Fatalf("SOCKS5 atyp=%#x failed: %v err=%v", tc.atyp, rep, err)
		}
		_ = sc.Close()
	}

	// 3. Negative SOCKS5 checks: non-0x00 method, BIND(0x02), bad ATYP(0x09), empty domain, port 0, dial error.
	// 3a: client only offers 0x02 when server is unauthenticated -> 0xFF
	sc, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	_, _ = sc.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(sc, greet)
	_ = sc.Close()
	if greet[1] != 0xFF {
		t.Fatalf("expected 0xFF when client does not offer 0x00, got %#x", greet[1])
	}

	checkSOCKS5Err := func(reqBytes []byte, wantCode byte) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
		_, _ = io.ReadFull(conn, greet)
		_, _ = conn.Write(reqBytes)
		r := make([]byte, 10)
		if _, err := io.ReadFull(conn, r); err != nil {
			t.Fatalf("read error reply: %v", err)
		}
		if r[1] != wantCode {
			t.Fatalf("expected SOCKS5 reply %#x, got %#x", wantCode, r[1])
		}
	}

	// Unsupported CMD=0x02 (BIND) -> 0x07
	checkSOCKS5Err([]byte{0x05, 0x02, 0x00, 0x01, 1, 1, 1, 1, 0, 80}, 0x07)
	// Unsupported ATYP=0x09 -> 0x08
	checkSOCKS5Err([]byte{0x05, 0x01, 0x00, 0x09, 0, 80}, 0x08)
	// Empty domain dlen=0 -> 0x04 (must NOT dial ":80"!)
	checkSOCKS5Err([]byte{0x05, 0x01, 0x00, 0x03, 0x00, 0, 80}, 0x04)
	// Port 0 -> 0x04
	checkSOCKS5Err([]byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0, 0}, 0x04)
	// Dial failure -> 0x05
	failDom := "fail.example"
	failReq := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(failDom))}, []byte(failDom)...)
	failReq = append(failReq, 0, 80)
	checkSOCKS5Err(failReq, 0x05)

	mu.Lock()
	defer mu.Unlock()
	for _, d := range dialed {
		if strings.HasPrefix(d, ":") {
			t.Fatalf("SSRF regression: agent dialed empty-host target %q", d)
		}
	}
}

func TestAuthenticatedSOCKS5AndHTTPProxySecurity(t *testing.T) {
	var mu sync.Mutex
	var upstreamReqs []*http.Request
	var dialedTargets []string

	mockDial := func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		mu.Lock()
		dialedTargets = append(dialedTargets, addr)
		mu.Unlock()

		if strings.HasPrefix(addr, "fail.example:") {
			return nil, errors.New("upstream down")
		}
		c1, c2 := net.Pipe()
		if strings.HasSuffix(addr, ":443") || strings.Contains(addr, "ws.example") {
			// Echo tunnel for CONNECT / WebSocket Upgrade
			go func() {
				defer c2.Close()
				_, _ = io.Copy(c2, c2)
			}()
			return c1, nil
		}
		// Plain HTTP origin server: reads requests on this connection and verifies no smuggled 2nd request arrives.
		go func() {
			defer c2.Close()
			br := bufio.NewReader(c2)
			for {
				r, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				mu.Lock()
				upstreamReqs = append(upstreamReqs, r)
				mu.Unlock()
				_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
				return
			}
		}()
		return c1, nil
	}

	proxyAddr, stop := startLocalAgent(t, "alice", "s3cr3t-pass", mockDial)
	defer stop()

	// 1. SOCKS5 RFC 1929: wrong password must fail with 0x01,0x01
	cBad, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cBad.Write([]byte{0x05, 0x02, 0x00, 0x02})
	g := make([]byte, 2)
	_, _ = io.ReadFull(cBad, g)
	if g[1] != 0x02 {
		t.Fatalf("expected server to select 0x02 user/pass auth, got %v", g)
	}
	_, _ = cBad.Write([]byte("\x01\x05alice\x05wrong"))
	ar := make([]byte, 2)
	_, _ = io.ReadFull(cBad, ar)
	_ = cBad.Close()
	if ar[1] != 0x01 {
		t.Fatalf("expected auth rejection 0x01, got %v", ar)
	}

	// 2. SOCKS5 RFC 1929: valid credentials must succeed
	cOK, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cOK.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(cOK, g)
	authPkt := []byte{0x01, 0x05}
	authPkt = append(authPkt, []byte("alice")...)
	authPkt = append(authPkt, byte(len("s3cr3t-pass")))
	authPkt = append(authPkt, []byte("s3cr3t-pass")...)
	_, _ = cOK.Write(authPkt)
	_, _ = io.ReadFull(cOK, ar)
	if ar[1] != 0x00 {
		t.Fatalf("expected SOCKS5 auth success, got %v", ar)
	}
	_, _ = cOK.Write([]byte{0x05, 0x01, 0x00, 0x01, 198, 51, 100, 7, 0x01, 0xBB})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(cOK, rep); err != nil || rep[1] != 0x00 {
		t.Fatalf("authenticated SOCKS5 CONNECT failed: %v err=%v", rep, err)
	}
	_ = cOK.Close()

	// 3. HTTP proxy without Proxy-Authorization or with bad credentials must return 407
	for _, hdr := range []string{
		"",
		"Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong")) + "\r\n",
		"Proxy-Authorization: Bearer token\r\n",
		"Proxy-Authorization: Basic %%%invalid%%%\r\n",
	} {
		hc, err := net.DialTimeout("tcp", proxyAddr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = hc.Write([]byte("GET http://app.example/ HTTP/1.1\r\nHost: app.example\r\n" + hdr + "\r\n"))
		resp, err := http.ReadResponse(bufio.NewReader(hc), nil)
		_ = hc.Close()
		if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("expected 407 for header %q, got resp=%+v err=%v", hdr, resp, err)
		}
	}

	validBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t-pass"))

	// 4. HTTP empty host SSRF attempt ("GET / HTTP/1.1" with empty Host) must return 400, NOT dial ":80"
	hcEmpty, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	_, _ = hcEmpty.Write([]byte("GET / HTTP/1.1\r\nHost: \r\nProxy-Authorization: " + validBasic + "\r\n\r\n"))
	respEmpty, err := http.ReadResponse(bufio.NewReader(hcEmpty), nil)
	_ = hcEmpty.Close()
	if err != nil || respEmpty.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty Host, got %+v err=%v", respEmpty, err)
	}

	// 5. Plain HTTP with IPv6 literal host (no port) + pipelined unauthenticated 2nd request smuggling attempt:
	//    - Must dial "[2001:db8::9]:80"
	//    - Must strip Proxy-Authorization before sending to origin
	//    - Must NOT forward the smuggled 2nd request
	hcPipe, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	pipelined := "GET http://[2001:db8::9]/first HTTP/1.1\r\n" +
		"Host: [2001:db8::9]\r\n" +
		"Proxy-Authorization: " + validBasic + "\r\n" +
		"Proxy-Connection: keep-alive\r\n\r\n" +
		"GET /smuggled-unauthenticated HTTP/1.1\r\nHost: [2001:db8::9]\r\n\r\n"
	_, _ = hcPipe.Write([]byte(pipelined))
	resp1, err := http.ReadResponse(bufio.NewReader(hcPipe), nil)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("expected 200 on first HTTP request, got %+v err=%v", resp1, err)
	}
	_ = resp1.Body.Close()
	_ = hcPipe.Close()

	mu.Lock()
	if len(upstreamReqs) != 1 {
		t.Fatalf("expected exactly 1 upstream HTTP request, got %d", len(upstreamReqs))
	}
	gotReq := upstreamReqs[0]
	mu.Unlock()
	if gotReq.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("credential leak: Proxy-Authorization header was forwarded to upstream origin")
	}
	if !strings.EqualFold(gotReq.Header.Get("Connection"), "close") {
		t.Fatalf("expected Connection: close upstream, got %q", gotReq.Header.Get("Connection"))
	}

	// 6. HTTP CONNECT with IPv6 literal default :443 + dial failure -> 502
	hcConn, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	_, _ = hcConn.Write([]byte("CONNECT [2001:db8::77] HTTP/1.1\r\nHost: [2001:db8::77]\r\nProxy-Authorization: " + validBasic + "\r\n\r\n"))
	brConn := bufio.NewReader(hcConn)
	respConn, err := http.ReadResponse(brConn, nil)
	if err != nil || respConn.StatusCode != 200 {
		t.Fatalf("CONNECT [2001:db8::77] failed: %+v err=%v", respConn, err)
	}
	_, _ = hcConn.Write([]byte("TLS_HELLO"))
	tlsEcho := make([]byte, 9)
	if _, err := io.ReadFull(brConn, tlsEcho); err != nil || string(tlsEcho) != "TLS_HELLO" {
		t.Fatalf("CONNECT tunnel echo failed: %q err=%v", string(tlsEcho), err)
	}
	_ = hcConn.Close()

	hcFail, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	_, _ = hcFail.Write([]byte("CONNECT fail.example:443 HTTP/1.1\r\nHost: fail.example:443\r\nProxy-Authorization: " + validBasic + "\r\n\r\n"))
	respFail, err := http.ReadResponse(bufio.NewReader(hcFail), nil)
	_ = hcFail.Close()
	if err != nil || respFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on CONNECT dial error, got %+v err=%v", respFail, err)
	}

	// 7. HTTP WebSocket Upgrade passthrough (headers + post-upgrade bidirectional frame)
	hcWS, _ := net.DialTimeout("tcp", proxyAddr, time.Second)
	_, _ = hcWS.Write([]byte("GET http://ws.example:8080/ws HTTP/1.1\r\nHost: ws.example:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Authorization: " + validBasic + "\r\n\r\nWS_FRAME_PAYLOAD"))
	_ = hcWS.SetReadDeadline(time.Now().Add(time.Second))
	wsBuf := make([]byte, 512)
	var wsGot bytes.Buffer
	for !bytes.Contains(wsGot.Bytes(), []byte("WS_FRAME_PAYLOAD")) {
		n, rerr := hcWS.Read(wsBuf)
		if n > 0 {
			wsGot.Write(wsBuf[:n])
		}
		if rerr != nil {
			break
		}
	}
	_ = hcWS.Close()
	if !bytes.Contains(wsGot.Bytes(), []byte("Upgrade: websocket")) || !bytes.Contains(wsGot.Bytes(), []byte("WS_FRAME_PAYLOAD")) {
		t.Fatalf("expected WebSocket upgrade + frame pass-through, got %q", wsGot.String())
	}
}

func TestParseForwardSpecAndServePortForward(t *testing.T) {
	validSpecs := []struct {
		spec       string
		wantLocal  string
		wantRemote string
	}{
		{"8080:10.0.0.2:80", "127.0.0.1:8080", "10.0.0.2:80"},
		{"0.0.0.0:18080:db.internal:5432", "0.0.0.0:18080", "db.internal:5432"},
		{"8080:[2001:db8::1]:443", "127.0.0.1:8080", "[2001:db8::1]:443"},
		{"[::1]:8080:[2001:db8::2]:8443", "[::1]:8080", "[2001:db8::2]:8443"},
	}
	for _, tc := range validSpecs {
		la, ra, err := ParseForwardSpec(tc.spec)
		if err != nil || la != tc.wantLocal || ra != tc.wantRemote {
			t.Fatalf("ParseForwardSpec(%q) = (%q, %q, %v), want (%q, %q, nil)",
				tc.spec, la, ra, err, tc.wantLocal, tc.wantRemote)
		}
	}

	invalidSpecs := []string{
		"",
		"8080:10.0.0.2",
		"::80",
		"8080::80",
		"abc:10.0.0.2:80",
		"70000:10.0.0.2:80",
		"8080:10.0.0.2:0",
		"8080:10.0.0.2:70000",
		"8080:bad/host:80",
		"[::1:8080:10.0.0.2:80",
		"::1]:8080:10.0.0.2:80",
		"1:2:3:4:5",
	}
	for _, bad := range invalidSpecs {
		if la, ra, err := ParseForwardSpec(bad); err == nil {
			t.Fatalf("expected ParseForwardSpec(%q) to fail, got (%q, %q)", bad, la, ra)
		}
	}

	// ServePortForward validation & end-to-end forwarding
	if err := ServePortForward(context.Background(), "127.0.0.1:0", "10.0.0.1:80", nil); err == nil {
		t.Fatal("expected nil dial error")
	}
	if err := ServePortForward(context.Background(), "127.0.0.1:0", ":80", func(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
		return nil, nil
	}); err == nil {
		t.Fatal("expected empty remote host error")
	}

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fwdAddr := probe.Addr().String()
	_ = probe.Close()

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ServePortForward(ctx, fwdAddr, "10.20.30.40:9000", func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = c2.Write([]byte("FWD:" + addr + ":"))
				_, _ = io.Copy(c2, c2)
			}()
			return c1, nil
		})
	}()

	var conn net.Conn
	for i := 0; i < 30; i++ {
		conn, err = net.DialTimeout("tcp", fwdAddr, 50*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("dial ServePortForward failed: %v", err)
	}
	_, _ = conn.Write([]byte("HELLO"))
	got := make([]byte, len("FWD:10.20.30.40:9000:HELLO"))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read forwarded stream: %v", err)
	}
	_ = conn.Close()
	if string(got) != "FWD:10.20.30.40:9000:HELLO" {
		t.Fatalf("unexpected forwarded stream: %q", string(got))
	}

	cancel()
	select {
	case fwdErr := <-errCh:
		if fwdErr != nil {
			t.Fatalf("ServePortForward returned error on cancel: %v", fwdErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServePortForward did not exit after cancel")
	}
}
