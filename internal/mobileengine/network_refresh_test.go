package mobileengine

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/transport"
)

func TestSanitizeDNSServersExcludesTunnelAndFakeIP(t *testing.T) {
	_, tunNet, _ := net.ParseCIDR("172.19.0.1/30")
	got := sanitizeDNSServers([]string{
		"172.19.0.2",
		"198.18.0.2:53",
		"10.24.0.1",
		"127.0.0.1",
		"203.0.113.53",
		"2409:8020:2000::6",
	}, []*net.IPNet{tunNet})

	banned := map[string]bool{
		"172.19.0.2:53": true,
		"198.18.0.2:53": true,
		"10.24.0.1:53":  true,
		"127.0.0.1:53":  true,
	}
	var sawCarrierV4, sawCarrierV6, sawPublicV6 bool
	for _, s := range got {
		if banned[s] {
			t.Fatalf("poisoned/tunnel DNS %s leaked into sanitized list %v", s, got)
		}
		switch s {
		case "203.0.113.53:53":
			sawCarrierV4 = true
		case "[2409:8020:2000::6]:53":
			sawCarrierV6 = true
		case "[2400:3200::1]:53":
			sawPublicV6 = true
		}
	}
	if !sawCarrierV4 || !sawCarrierV6 || !sawPublicV6 {
		t.Fatalf("expected carrier v4/v6 and public v6 fallback DNS, got %v", got)
	}
}

func TestAPINetworkRefreshEndpoint(t *testing.T) {
	eng := NewEngine(t.TempDir(), "test-mobile-token-123456")
	defer eng.Close()
	defer transport.SetPreferredPhysicalInterface("")

	h := eng.Handler()

	// Unauthenticated request must be rejected.
	reqUnauth := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18089/api/network/refresh", bytes.NewBufferString(`{"dns":["203.0.113.53"]}`))
	reqUnauth.RemoteAddr = "127.0.0.1:54321"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	body := `{"dns":["198.18.0.2","203.0.113.53"],"interface":"rmnet_data3","transport":"cellular"}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18089/api/network/refresh", bytes.NewBufferString(body))
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Aether-Token", "test-mobile-token-123456")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		OK         bool     `json:"ok"`
		DNSServers []string `json:"dns_servers"`
		Interface  string   `json:"interface"`
		Transport  string   `json:"transport"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !resp.OK || resp.Interface != "rmnet_data3" || resp.Transport != "cellular" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if gotIf := transport.PreferredPhysicalInterface(); gotIf != "rmnet_data3" {
		t.Fatalf("expected preferred physical interface rmnet_data3, got %q", gotIf)
	}
	for _, s := range resp.DNSServers {
		if s == "198.18.0.2:53" {
			t.Fatalf("Fake-IP DNS 198.18.0.2 should have been filtered out")
		}
	}
}

type handoverPipeConn struct {
	mu      sync.Mutex
	paused  atomic.Bool
	resumeC chan struct{}
	pr      *io.PipeReader
	pw      *io.PipeWriter
	closed  atomic.Bool
}

func newHandoverPipeConn() *handoverPipeConn {
	pr, pw := io.Pipe()
	return &handoverPipeConn{
		resumeC: make(chan struct{}),
		pr:      pr,
		pw:      pw,
	}
}

func (c *handoverPipeConn) Pause() {
	c.mu.Lock()
	if !c.paused.Load() {
		c.resumeC = make(chan struct{})
		c.paused.Store(true)
	}
	c.mu.Unlock()
}

func (c *handoverPipeConn) Resume() {
	c.mu.Lock()
	if c.paused.Swap(false) {
		close(c.resumeC)
	}
	c.mu.Unlock()
}

func (c *handoverPipeConn) waitIfPaused() {
	if !c.paused.Load() {
		return
	}
	c.mu.Lock()
	ch := c.resumeC
	c.mu.Unlock()
	if c.paused.Load() {
		<-ch
	}
}

func (c *handoverPipeConn) Read(p []byte) (int, error) {
	c.waitIfPaused()
	return c.pr.Read(p)
}

func (c *handoverPipeConn) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	go func() {
		c.waitIfPaused()
		if !c.closed.Load() {
			_, _ = c.pw.Write(cp)
		}
	}()
	return len(p), nil
}

func (c *handoverPipeConn) Close() error {
	c.closed.Store(true)
	c.Resume()
	_ = c.pw.Close()
	return c.pr.Close()
}

func TestUserspaceTUNRouterHandoverPreservesFlow(t *testing.T) {
	eng := NewEngine(t.TempDir(), "handover-tun-token")
	defer eng.Close()
	defer transport.SetPreferredPhysicalInterface("")

	stub := &stubPeerResolver{
		nodeID: "xiaomi-5g",
		vip:    "10.24.5.10",
		peers: []mesh.PeerInfo{
			{NodeID: "vps-us", VirtualIP: "10.24.9.42", Transport: "visiontcp", Direct: true},
		},
	}
	router := NewUserspaceTUNRouter(stub, "global", "vps-us", "10.24.5.10")
	pipeConn := newHandoverPipeConn()
	router.mu.Lock()
	router.dialMeshTCP = func(ctx context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error) {
		return pipeConn, nil
	}
	router.mu.Unlock()

	eng.mu.Lock()
	eng.vpnRouter = router
	eng.mu.Unlock()

	clientIP := net.IPv4(10, 24, 5, 10).To4()
	remoteIP := net.IPv4(93, 184, 216, 34).To4()
	var clientPort uint16 = 45123
	var remotePort uint16 = 443
	var clientSeq uint32 = 1000

	// 1. 3-way TCP handshake through UserspaceTUNRouter.
	syn := buildTestTCPPacket(clientIP, remoteIP, clientPort, remotePort, clientSeq, 0, tcpFlagSYN, nil)
	router.PushPacket(syn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	synAck, err := router.PopPacket(ctx)
	if err != nil {
		t.Fatalf("PopPacket SYN-ACK failed: %v", err)
	}
	flags := synAck[20+13]
	if flags&(tcpFlagSYN|tcpFlagACK) != (tcpFlagSYN | tcpFlagACK) {
		t.Fatalf("expected SYN+ACK, got flags=%#x", flags)
	}
	srvSeq := binary.BigEndian.Uint32(synAck[20+4 : 20+8])
	clientSeq++
	srvAck := srvSeq + 1
	router.PushPacket(buildTestTCPPacket(clientIP, remoteIP, clientPort, remotePort, clientSeq, srvAck, tcpFlagACK, nil))

	// 2. Send first payload before handover and verify echo.
	msg1 := []byte("before-handover-payload-")
	router.PushPacket(buildTestTCPPacket(clientIP, remoteIP, clientPort, remotePort, clientSeq, srvAck, tcpFlagPSH|tcpFlagACK, msg1))
	clientSeq += uint32(len(msg1))

	var recv bytes.Buffer
	drainUntil := func(wantBytes int) {
		deadline := time.Now().Add(4 * time.Second)
		for recv.Len() < wantBytes && time.Now().Before(deadline) {
			pCtx, pCancel := context.WithTimeout(context.Background(), 2*time.Second)
			pkt, perr := router.PopPacket(pCtx)
			pCancel()
			if perr != nil {
				t.Fatalf("PopPacket during flow drain failed (got %d/%d bytes): %v", recv.Len(), wantBytes, perr)
			}
			if pkt[9] != 6 {
				continue
			}
			f := pkt[20+13]
			if f&tcpFlagRST != 0 {
				t.Fatalf("unexpected TCP RST emitted during handover!")
			}
			ihl := int(pkt[0]&0x0f) * 4
			doff := int(pkt[ihl+12]>>4) * 4
			data := pkt[ihl+doff:]
			if len(data) > 0 {
				recv.Write(data)
				srvAck += uint32(len(data))
				router.PushPacket(buildTestTCPPacket(clientIP, remoteIP, clientPort, remotePort, clientSeq, srvAck, tcpFlagACK, nil))
			}
		}
		if recv.Len() < wantBytes {
			t.Fatalf("timed out draining TCP payload: got %d/%d bytes", recv.Len(), wantBytes)
		}
	}
	drainUntil(len(msg1))

	// 3. Pause underlying tunnel for 700ms AND invoke /api/network/refresh (simulating Wi-Fi -> 5G switch).
	pipeConn.Pause()
	msg2 := []byte("during-5g-handover-zero-rst-payload")
	router.PushPacket(buildTestTCPPacket(clientIP, remoteIP, clientPort, remotePort, clientSeq, srvAck, tcpFlagPSH|tcpFlagACK, msg2))
	clientSeq += uint32(len(msg2))

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18089/api/network/refresh",
		bytes.NewBufferString(`{"dns":["203.0.113.53"],"interface":"rmnet_data3","transport":"cellular"}`))
	req.RemoteAddr = "127.0.0.1:54322"
	req.Header.Set("X-Aether-Token", "handover-tun-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	eng.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from /api/network/refresh, got %d", rec.Code)
	}

	// Verify router was NOT reset and upstreamDNS was updated in place.
	eng.mu.Lock()
	stillSameRouter := eng.vpnRouter == router
	eng.mu.Unlock()
	if !stillSameRouter {
		t.Fatalf("expected /api/network/refresh to preserve existing UserspaceTUNRouter instance")
	}
	router.mu.RLock()
	gotDNS := append([]string(nil), router.upstreamDNS...)
	router.mu.RUnlock()
	foundCarrierDNS := false
	for _, s := range gotDNS {
		if s == "203.0.113.53:53" {
			foundCarrierDNS = true
		}
	}
	if !foundCarrierDNS {
		t.Fatalf("expected UserspaceTUNRouter upstreamDNS updated with 203.0.113.53:53, got %v", gotDNS)
	}

	time.Sleep(700 * time.Millisecond)
	pipeConn.Resume()

	// 4. Verify second payload completes cleanly with 0 RSTs and exact byte match.
	wantAll := append(append([]byte(nil), msg1...), msg2...)
	drainUntil(len(wantAll))
	if !bytes.Equal(recv.Bytes(), wantAll) {
		t.Fatalf("TUN flow byte mismatch after handover: got=%q want=%q", recv.String(), string(wantAll))
	}
}

func TestEngineNetRefreshFileIPC(t *testing.T) {
	dir := t.TempDir()
	eng := NewEngine(dir, "file-ipc-token")
	defer eng.Close()
	defer transport.SetPreferredPhysicalInterface("")

	transport.SetPreferredPhysicalInterface("wlan0")
	ipcPath := filepath.Join(dir, "net_refresh.json")
	payload := []byte(`{"dns":["203.0.113.53","198.18.0.2"],"interface":"rmnet_data3","transport":"cellular"}`)
	if err := os.WriteFile(ipcPath, payload, 0o600); err != nil {
		t.Fatalf("write net_refresh.json: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if transport.PreferredPhysicalInterface() == "rmnet_data3" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("expected file IPC to update preferred physical interface to rmnet_data3, got %q", transport.PreferredPhysicalInterface())
}
