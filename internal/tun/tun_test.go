package tun

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/mesh"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

type fakeTUNDevice struct {
	name      string
	mtu       int
	batchSize int
	events    chan wgtun.Event
	readCh    chan [][]byte

	mu        sync.Mutex
	written   [][]byte
	closed    bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newFakeTUNDevice(batchSize int) *fakeTUNDevice {
	if batchSize < 1 {
		batchSize = 1
	}
	return &fakeTUNDevice{
		name:      "utun99",
		mtu:       DefaultMTU,
		batchSize: batchSize,
		events:    make(chan wgtun.Event, 4),
		readCh:    make(chan [][]byte, 32),
		doneCh:    make(chan struct{}),
	}
}

func (f *fakeTUNDevice) File() *os.File             { return nil }
func (f *fakeTUNDevice) MTU() (int, error)          { return f.mtu, nil }
func (f *fakeTUNDevice) Name() (string, error)      { return f.name, nil }
func (f *fakeTUNDevice) Events() <-chan wgtun.Event { return f.events }
func (f *fakeTUNDevice) BatchSize() int             { return f.batchSize }

func (f *fakeTUNDevice) injectBatch(pkts ...[]byte) {
	cp := make([][]byte, len(pkts))
	for i, p := range pkts {
		cp[i] = append([]byte(nil), p...)
	}
	f.readCh <- cp
}

func (f *fakeTUNDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-f.doneCh:
		return 0, io.EOF
	case batch := <-f.readCh:
		if len(batch) > len(bufs) {
			return 0, io.ErrShortBuffer
		}
		for i, pkt := range batch {
			n := copy(bufs[i][offset:], pkt)
			sizes[i] = n
		}
		return len(batch), nil
	}
}

func (f *fakeTUNDevice) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, os.ErrClosed
	}
	for _, b := range bufs {
		if offset > len(b) {
			return 0, io.ErrShortBuffer
		}
		cp := append([]byte(nil), b[offset:]...)
		f.written = append(f.written, cp)
	}
	return len(bufs), nil
}

func (f *fakeTUNDevice) writtenPackets() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.written))
	for i, p := range f.written {
		out[i] = append([]byte(nil), p...)
	}
	return out
}

func (f *fakeTUNDevice) Close() error {
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		close(f.doneCh)
		close(f.events)
	})
	return nil
}

type sentOverlayPkt struct {
	dstNode string
	pkt     []byte
}

type fakeMeshOverlayNode struct {
	nodeID    string
	virtualIP string

	mu        sync.RWMutex
	peers     []mesh.PeerInfo
	ipHandler func(srcNode string, pkt []byte)
	sent      []sentOverlayPkt
	sentCh    chan sentOverlayPkt
}

func newFakeMeshNode(nodeID, vip string, peers []mesh.PeerInfo) *fakeMeshOverlayNode {
	return &fakeMeshOverlayNode{
		nodeID:    nodeID,
		virtualIP: vip,
		peers:     peers,
		sentCh:    make(chan sentOverlayPkt, 32),
	}
}

func (n *fakeMeshOverlayNode) NodeID() string    { return n.nodeID }
func (n *fakeMeshOverlayNode) VirtualIP() string { return n.virtualIP }

func (n *fakeMeshOverlayNode) Peers() []mesh.PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]mesh.PeerInfo, len(n.peers))
	copy(out, n.peers)
	return out
}

func (n *fakeMeshOverlayNode) setPeers(peers []mesh.PeerInfo) {
	n.mu.Lock()
	n.peers = append([]mesh.PeerInfo(nil), peers...)
	n.mu.Unlock()
}

func (n *fakeMeshOverlayNode) SetIPHandler(fn func(srcNode string, pkt []byte)) {
	n.mu.Lock()
	n.ipHandler = fn
	n.mu.Unlock()
}

func (n *fakeMeshOverlayNode) emitInbound(srcNode string, pkt []byte) {
	n.mu.RLock()
	fn := n.ipHandler
	n.mu.RUnlock()
	if fn != nil {
		fn(srcNode, pkt)
	}
}

func (n *fakeMeshOverlayNode) SendIPPacket(_ context.Context, dstNodeID string, rawIPv4 []byte) error {
	cp := append([]byte(nil), rawIPv4...)
	item := sentOverlayPkt{dstNode: dstNodeID, pkt: cp}
	n.mu.Lock()
	n.sent = append(n.sent, item)
	n.mu.Unlock()
	select {
	case n.sentCh <- item:
	default:
	}
	return nil
}

func makeIPv4Packet(srcIP, dstIP string, payload []byte) []byte {
	s := net.ParseIP(srcIP).To4()
	d := net.ParseIP(dstIP).To4()
	pkt := make([]byte, 20+len(payload))
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	copy(pkt[12:16], s)
	copy(pkt[16:20], d)
	copy(pkt[20:], payload)
	return pkt
}

func TestValidateOverlayAndInterfaceParams(t *testing.T) {
	validIPs := []string{"10.24.0.1", "10.24.12.34", "10.24.254.254"}
	for _, ip := range validIPs {
		if _, err := validateOverlayIPv4(ip); err != nil {
			t.Fatalf("expected %s to be valid overlay IP, got %v", ip, err)
		}
	}

	invalidIPs := []string{
		"",
		"not-an-ip",
		"10.24.0.0",
		"10.24.255.255",
		"192.168.1.10",
		"198.18.0.2",
		"127.0.0.1",
		"2001:db8::1",
	}
	for _, ip := range invalidIPs {
		if _, err := validateOverlayIPv4(ip); err == nil {
			t.Fatalf("expected %q to fail overlay IP validation", ip)
		}
	}

	if err := validateInterfaceParams("AetherMesh 2", "10.24.1.2", DefaultMTU); err != nil {
		t.Fatalf("expected valid Windows interface name with space, got %v", err)
	}
	for _, badName := range []string{"", "utun0;rm -rf /", "utun\n0", `utun"0`, "utun|0"} {
		if err := validateInterfaceParams(badName, "10.24.1.2", DefaultMTU); err == nil {
			t.Fatalf("expected unsafe interface name %q to fail", badName)
		}
	}
	for _, badMTU := range []int{0, 500, 70000} {
		if err := validateInterfaceParams("utun7", "10.24.1.2", badMTU); err == nil {
			t.Fatalf("expected invalid MTU %d to fail", badMTU)
		}
	}
	if err := configureInterface("", "10.24.1.2", DefaultMTU); err == nil {
		t.Fatal("expected configureInterface to reject empty interface name before running privileged commands")
	}
	if _, err := Start(context.Background(), nil); err == nil {
		t.Fatal("expected Start(nil) to fail")
	}
}

func TestHostsSyncSanitizationDeterminismAndCleanup(t *testing.T) {
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	orig := "127.0.0.1 localhost\r\n::1 localhost\r\n"
	if err := os.WriteFile(hostsFile, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify malicious NodeID / VIP injection attempts are strictly rejected.
	for _, bad := range []struct {
		vip  string
		node string
	}{
		{"10.24.1.2", "ok\n127.0.0.1 bank.example.com"},
		{"10.24.1.2", "bad space"},
		{"10.24.1.2", "sub.domain"},
		{"10.24.1.2", "-leading-dash"},
		{"10.24.1.2", "trailing-dash-"},
		{"192.168.1.5", "peer-a"},
		{"10.24.255.255", "bcast"},
	} {
		if entry, ok := formatSafeMeshHostEntry(bad.vip, bad.node); ok {
			t.Fatalf("expected (%q, %q) to be rejected, got %q", bad.vip, bad.node, entry)
		}
	}

	e1, ok := formatSafeMeshHostEntry("10.24.1.10", "mac_studio-1")
	if !ok || e1 != "10.24.1.10 mac_studio-1.mesh" {
		t.Fatalf("unexpected entry: %q (%v)", e1, ok)
	}

	syncManagedHostsAt(hostsFile, []string{
		e1,
		"10.24.1.11 win-box.mesh",
		"127.0.0.1 evil.com\n10.24.1.99 injected.mesh",
		"192.168.1.1 rogue.mesh",
	})

	gotBytes, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, "127.0.0.1 localhost") ||
		!strings.Contains(got, "10.24.1.10 mac_studio-1.mesh") ||
		!strings.Contains(got, "10.24.1.11 win-box.mesh") {
		t.Fatalf("missing expected hosts lines in:\n%s", got)
	}
	if strings.Contains(got, "evil.com") || strings.Contains(got, "rogue.mesh") || strings.Contains(got, "injected.mesh") {
		t.Fatalf("hosts injection was not blocked:\n%s", got)
	}

	clearManagedHostsAt(hostsFile)
	afterBytes, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if strings.Contains(after, hostsBegin) || strings.Contains(after, ".mesh") {
		t.Fatalf("managed block was not removed:\n%s", after)
	}
	if !strings.Contains(after, "127.0.0.1 localhost") {
		t.Fatalf("original hosts content lost:\n%s", after)
	}
}

func TestMeshTUNRoutingBroadcastAntiSpoofAndCleanClose(t *testing.T) {
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dev := newFakeTUNDevice(8) // BatchSize > 1 exercises Linux GSO batch path
	node := newFakeMeshNode("node-self", "10.24.1.1", []mesh.PeerInfo{
		{NodeID: "peer-b", VirtualIP: "10.24.1.2"},
		{NodeID: "peer-a", VirtualIP: "10.24.1.3"},
		{NodeID: "friend-chat", VirtualIP: "10.24.1.4", Friend: true},
		{NodeID: "evil\n127.0.0.1 spoof", VirtualIP: "10.24.1.5"},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mt, err := startWithDevice(ctx, node, dev, "utun99", hostsFile, 40*time.Millisecond)
	if err != nil {
		t.Fatalf("startWithDevice: %v", err)
	}
	if mt.IfaceName() != "utun99" || mt.LocalIP() != "10.24.1.1" {
		t.Fatalf("unexpected metadata: iface=%q ip=%q", mt.IfaceName(), mt.LocalIP())
	}

	// Reversed peer slice order on refresh must produce identical hash without rewriting hosts file.
	info1, err := os.Stat(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	hBefore := mt.lastHostHash
	node.setPeers([]mesh.PeerInfo{
		{NodeID: "peer-a", VirtualIP: "10.24.1.3"},
		{NodeID: "peer-b", VirtualIP: "10.24.1.2"},
	})
	mt.refreshPeers()
	if mt.lastHostHash != hBefore {
		t.Fatalf("peer map reordering changed managed hosts hash")
	}
	_ = info1

	// 1. Outbound batch: unicast to peer-b, invalid short/IPv6/bad-IHL, unknown VIP, friend VIP, and overlay broadcast.
	shortPkt := []byte{0x45, 0, 0, 10}
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60
	badIHLPkt := make([]byte, 24)
	badIHLPkt[0] = 0x42 // IHL=8 (< 20)
	unicastB := makeIPv4Packet("10.24.1.1", "10.24.1.2", []byte("HELLO-B"))
	unknownVIP := makeIPv4Packet("10.24.1.1", "10.24.9.9", []byte("DROP"))
	friendVIP := makeIPv4Packet("10.24.1.1", "10.24.1.4", []byte("DROP-FRIEND"))
	bcastPkt := makeIPv4Packet("10.24.1.1", "10.24.255.255", []byte("BCAST"))

	dev.injectBatch(shortPkt, ipv6Pkt, badIHLPkt, unicastB, unknownVIP, friendVIP, bcastPkt)

	var got []sentOverlayPkt
	for i := 0; i < 3; i++ {
		select {
		case item := <-node.sentCh:
			got = append(got, item)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for outbound packet %d (got %d)", i, len(got))
		}
	}
	if got[0].dstNode != "peer-b" || !bytes.HasSuffix(got[0].pkt, []byte("HELLO-B")) {
		t.Fatalf("unexpected unicast packet: %+v", got[0])
	}
	if got[1].dstNode != "peer-a" || got[2].dstNode != "peer-b" {
		t.Fatalf("expected sorted broadcast targets [peer-a, peer-b], got [%s, %s]", got[1].dstNode, got[2].dstNode)
	}

	// 2. Inbound anti-spoofing + concurrent multi-link writes (Windows Wintun thread-safety).
	spoofSrc := makeIPv4Packet("8.8.8.8", "10.24.1.1", []byte("SPOOF-SRC"))
	spoofDst := makeIPv4Packet("10.24.1.2", "192.168.1.1", []byte("SPOOF-DST"))
	node.emitInbound("peer-b", spoofSrc)
	node.emitInbound("peer-b", spoofDst)
	node.emitInbound("peer-b", ipv6Pkt)
	if len(dev.writtenPackets()) != 0 {
		t.Fatalf("spoofed or non-IPv4 packets must be dropped before TUN write, got %d", len(dev.writtenPackets()))
	}

	var wg sync.WaitGroup
	var validSent atomic.Int32
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := makeIPv4Packet("10.24.1.2", "10.24.1.1", []byte("INBOUND-OK"))
			node.emitInbound("peer-b", pkt)
			validSent.Add(1)
		}()
	}
	wg.Wait()
	if gotN := len(dev.writtenPackets()); gotN != int(validSent.Load()) {
		t.Fatalf("expected %d inbound packets written to TUN, got %d", validSent.Load(), gotN)
	}

	// 3. Close must wait for syncLoop/readLoop before clearing managed hosts (idempotent Close).
	if err := mt.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := mt.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	hostsAfter, err := os.ReadFile(hostsFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hostsAfter), hostsBegin) {
		t.Fatalf("expected managed hosts block cleared after Close(), got:\n%s", string(hostsAfter))
	}
}
