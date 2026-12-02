package mobileengine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/mesh"
)

const (
	DefaultTunnelMTU   = 1360
	DefaultGatewayIP   = "10.24.0.1"
	DefaultFallbackVIP = "10.24.0.2"

	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10

	tcpMaxSegment   = 1240
	tcpMaxInflight  = 65536
	tcpMaxOOOBuffer = 16
	tcpIdleTimeout  = 90 * time.Second
)

// TunnelStats captures live userspace L3 tunnel telemetry.
type TunnelStats struct {
	TxBytes     uint64 `json:"tx_bytes"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxPackets   uint64 `json:"tx_packets"`
	RxPackets   uint64 `json:"rx_packets"`
	ActiveFlows int64  `json:"active_flows"`
}

// PeerResolver abstracts peer lookup for UserspaceTUNRouter so both live
// mesh.Node instances and deterministic unit tests can drive routing.
type PeerResolver interface {
	NodeID() string
	VirtualIP() string
	Peers() []mesh.PeerInfo
	SendIPPacket(ctx context.Context, dstNodeID string, pkt []byte) error
	SetIPHandler(fn func(from string, pkt []byte))
	DialTCP(ctx context.Context, dstNodeID, targetAddr string) (io.ReadWriteCloser, error)
}

type tcpFlowKey struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
}

type tcpUnackedSeg struct {
	seq      uint32
	flags    byte
	payload  []byte
	sentAt   time.Time
	rto      time.Duration
	retries  int
}

type tcpFlowState int

const (
	tcpStateDialing tcpFlowState = iota
	tcpStateEstablished
	tcpStateClosing
	tcpStateClosed
)

type userspaceTCPFlow struct {
	key        tcpFlowKey
	router     *UserspaceTUNRouter
	targetPeer string
	targetAddr string

	mu          sync.Mutex
	state       tcpFlowState
	remote      io.ReadWriteCloser
	iss         uint32
	sndUna      uint32
	sndNxt      uint32
	rcvNxt      uint32
	remoteFin   bool
	localFin    bool
	lastActive  time.Time
	ooo          map[uint32][]byte
	unacked      []*tcpUnackedSeg
	winCond      chan struct{}
	uplinkCh     chan []byte
	uplinkClosed bool
	doneCh       chan struct{}
	closedOnce   sync.Once
}

// UserspaceTUNRouter translates raw IPv4 packets from Android VpnService or
// iOS NEPacketTunnelProvider into AetherMesh encrypted streams, virtual DNS,
// and direct 10.24.0.0/16 overlay frames.
type UserspaceTUNRouter struct {
	mu           sync.RWMutex
	node         PeerResolver
	mode         string // "global" or "split"
	exitPeer     string // explicit peer id or "auto"
	localVIP     string
	gatewayIP    string
	upstreamDNS  []string
	dialMeshTCP  func(ctx context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error)
	closed       bool

	ctx    context.Context
	cancel context.CancelFunc

	rxCh    chan []byte
	flowsMu sync.Mutex
	flows   map[tcpFlowKey]*userspaceTCPFlow

	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
	txPackets   atomic.Uint64
	rxPackets   atomic.Uint64
	activeFlows atomic.Int64
	ipIDCounter atomic.Uint32
}

// NewUserspaceTUNRouter creates a ready-to-use userspace L3 IPv4 tunnel router.
func NewUserspaceTUNRouter(node PeerResolver, mode, exitPeer, localVIP string) *UserspaceTUNRouter {
	ctx, cancel := context.WithCancel(context.Background())
	if mode != "split" {
		mode = "global"
	}
	if strings.TrimSpace(exitPeer) == "" {
		exitPeer = "auto"
	}
	if strings.TrimSpace(localVIP) == "" && node != nil {
		localVIP = strings.TrimSpace(node.VirtualIP())
	}
	if localVIP == "" {
		localVIP = DefaultFallbackVIP
	}

	r := &UserspaceTUNRouter{
		node:        node,
		mode:        mode,
		exitPeer:    exitPeer,
		localVIP:    localVIP,
		gatewayIP:   DefaultGatewayIP,
		upstreamDNS: []string{"223.5.5.5:53", "1.1.1.1:53", "8.8.8.8:53"},
		ctx:         ctx,
		cancel:      cancel,
		rxCh:        make(chan []byte, 1024),
		flows:       make(map[tcpFlowKey]*userspaceTCPFlow),
	}
	if node != nil {
		r.dialMeshTCP = node.DialTCP
		node.SetIPHandler(func(_ string, pkt []byte) {
			if len(pkt) < 20 || (pkt[0]>>4) != 4 {
				return
			}
			cp := append([]byte(nil), pkt...)
			r.enqueueDownlink(cp)
		})
	}
	go r.reaperLoop()
	return r
}

// UpdateConfig dynamically updates mode, exit peer, and active Mesh resolver.
func (r *UserspaceTUNRouter) UpdateConfig(node PeerResolver, mode, exitPeer, localVIP string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if mode == "global" || mode == "split" {
		r.mode = mode
	}
	if strings.TrimSpace(exitPeer) != "" {
		r.exitPeer = strings.TrimSpace(exitPeer)
	}
	if strings.TrimSpace(localVIP) != "" {
		r.localVIP = strings.TrimSpace(localVIP)
	}
	if node != nil && node != r.node {
		if r.node != nil {
			r.node.SetIPHandler(nil)
		}
		r.node = node
		r.dialMeshTCP = node.DialTCP
		if vip := strings.TrimSpace(node.VirtualIP()); vip != "" {
			r.localVIP = vip
		}
		node.SetIPHandler(func(_ string, pkt []byte) {
			if len(pkt) < 20 || (pkt[0]>>4) != 4 {
				return
			}
			cp := append([]byte(nil), pkt...)
			r.enqueueDownlink(cp)
		})
	}
}

// SetUpstreamDNS dynamically refreshes the upstream DNS resolver list without
// disturbing any active TCP flows or the TUN packet pipeline.
func (r *UserspaceTUNRouter) SetUpstreamDNS(servers []string) {
	var clean []string
	seen := make(map[string]struct{}, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		clean = []string{"223.5.5.5:53", "1.1.1.1:53", "8.8.8.8:53"}
	}
	r.mu.Lock()
	r.upstreamDNS = clean
	r.mu.Unlock()
}

// SetDialFunc overrides the Mesh TCP dialer (used by tests).
func (r *UserspaceTUNRouter) SetDialFunc(fn func(ctx context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error)) {
	r.mu.Lock()
	r.dialMeshTCP = fn
	r.mu.Unlock()
}

// Stats returns a snapshot of tunnel traffic counters.
func (r *UserspaceTUNRouter) Stats() TunnelStats {
	return TunnelStats{
		TxBytes:     r.txBytes.Load(),
		RxBytes:     r.rxBytes.Load(),
		TxPackets:   r.txPackets.Load(),
		RxPackets:   r.rxPackets.Load(),
		ActiveFlows: r.activeFlows.Load(),
	}
}

// LocalVIP returns the router's assigned 10.24.x.y IPv4 address.
func (r *UserspaceTUNRouter) LocalVIP() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.node != nil {
		if vip := strings.TrimSpace(r.node.VirtualIP()); vip != "" {
			return vip
		}
	}
	return r.localVIP
}

// ResolvedExitPeer returns the currently selected online Mesh exit device, if any.
func (r *UserspaceTUNRouter) ResolvedExitPeer() string {
	r.mu.RLock()
	node := r.node
	preferred := r.exitPeer
	r.mu.RUnlock()
	if node == nil {
		return ""
	}
	peers := node.Peers()
	if len(peers) == 0 {
		return ""
	}
	if preferred != "" && !strings.EqualFold(preferred, "auto") {
		for _, p := range peers {
			if p.NodeID == preferred {
				return p.NodeID
			}
		}
	}
	// Prefer non-friend direct VisionTCP / TCP devices first.
	for _, wantProto := range []string{"visiontcp", "tcp", "webrtc", ""} {
		for _, p := range peers {
			if p.Friend {
				continue
			}
			if wantProto == "" || strings.EqualFold(p.Transport, wantProto) {
				return p.NodeID
			}
		}
	}
	return ""
}

// Close shuts down the router, all active TCP flows, and detaches from mesh.Node.
func (r *UserspaceTUNRouter) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	node := r.node
	r.mu.Unlock()

	if node != nil {
		node.SetIPHandler(nil)
	}
	r.cancel()

	r.flowsMu.Lock()
	flows := make([]*userspaceTCPFlow, 0, len(r.flows))
	for _, f := range r.flows {
		flows = append(flows, f)
	}
	r.flows = make(map[tcpFlowKey]*userspaceTCPFlow)
	r.flowsMu.Unlock()

	for _, f := range flows {
		f.closeFlow(false)
	}
	return nil
}

// PopPacket blocks until an outbound packet for the OS TUN device is available
// or ctx is canceled.
func (r *UserspaceTUNRouter) PopPacket(ctx context.Context) ([]byte, error) {
	select {
	case pkt := <-r.rxCh:
		return pkt, nil
	case <-r.ctx.Done():
		return nil, io.EOF
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *UserspaceTUNRouter) enqueueDownlink(pkt []byte) {
	if len(pkt) < 20 {
		return
	}
	r.rxPackets.Add(1)
	r.rxBytes.Add(uint64(len(pkt)))
	select {
	case r.rxCh <- pkt:
	default:
		// Drop oldest packet under backpressure to keep latency low.
		select {
		case <-r.rxCh:
		default:
		}
		select {
		case r.rxCh <- pkt:
		default:
		}
	}
}

// PushPacket ingests one raw IPv4 packet read from Android VpnService or iOS NEPacketTunnelFlow.
func (r *UserspaceTUNRouter) PushPacket(pkt []byte) {
	if len(pkt) < 20 {
		return
	}
	if (pkt[0] >> 4) != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen >= ihl && totalLen <= len(pkt) {
		pkt = pkt[:totalLen]
	}

	r.txPackets.Add(1)
	r.txBytes.Add(uint64(len(pkt)))

	dstIP := net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19]).To4()
	if dstIP == nil {
		return
	}
	// Ignore IPv4 multicast (224.0.0.0/4) and global broadcast.
	if dstIP[0] >= 224 || (dstIP[0] == 255 && dstIP[1] == 255 && dstIP[2] == 255 && dstIP[3] == 255) {
		return
	}

	proto := pkt[9]
	switch proto {
	case 1: // ICMPv4
		r.handleICMP(pkt, ihl)
	case 17: // UDP
		r.handleUDP(pkt, ihl)
	case 6: // TCP
		r.handleTCP(pkt, ihl)
	default:
		if dstIP[0] == 10 && dstIP[1] == 24 {
			r.forwardMeshIP(dstIP.String(), pkt)
		}
	}
}

func (r *UserspaceTUNRouter) lookupPeerByVIP(vip string) string {
	r.mu.RLock()
	node := r.node
	r.mu.RUnlock()
	if node == nil {
		return ""
	}
	for _, p := range node.Peers() {
		if !p.Friend && p.VirtualIP == vip {
			return p.NodeID
		}
	}
	return ""
}

func (r *UserspaceTUNRouter) lookupVIPByMeshName(name string) net.IP {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !strings.HasSuffix(clean, ".mesh") {
		return nil
	}
	label := strings.TrimSuffix(clean, ".mesh")
	if label == "" {
		return nil
	}
	if label == "gateway" || label == "gw" || label == "dns" {
		return net.ParseIP(r.gatewayIP).To4()
	}
	r.mu.RLock()
	node := r.node
	localVIP := r.localVIP
	r.mu.RUnlock()
	if label == "self" || label == "local" {
		return net.ParseIP(localVIP).To4()
	}
	if node != nil {
		if strings.EqualFold(node.NodeID(), label) {
			if vip := strings.TrimSpace(node.VirtualIP()); vip != "" {
				return net.ParseIP(vip).To4()
			}
			return net.ParseIP(localVIP).To4()
		}
		for _, p := range node.Peers() {
			if !p.Friend && strings.EqualFold(p.NodeID, label) && p.VirtualIP != "" {
				return net.ParseIP(p.VirtualIP).To4()
			}
		}
	}
	return nil
}

func (r *UserspaceTUNRouter) forwardMeshIP(dstIP string, pkt []byte) {
	peerID := r.lookupPeerByVIP(dstIP)
	if peerID == "" {
		return
	}
	r.mu.RLock()
	node := r.node
	r.mu.RUnlock()
	if node == nil {
		return
	}
	cp := append([]byte(nil), pkt...)
	go func() {
		_ = node.SendIPPacket(r.ctx, peerID, cp)
	}()
}

func (r *UserspaceTUNRouter) handleICMP(pkt []byte, ihl int) {
	if len(pkt) < ihl+8 {
		return
	}
	dstStr := net.IP(pkt[16:20]).String()
	icmpType := pkt[ihl]
	if icmpType == 8 { // Echo Request
		isLocalTarget := dstStr == r.gatewayIP || dstStr == r.LocalVIP()
		peerID := ""
		if !isLocalTarget && pkt[16] == 10 && pkt[17] == 24 {
			peerID = r.lookupPeerByVIP(dstStr)
		}
		if isLocalTarget || peerID != "" {
			reply := buildICMPEchoReply(pkt, ihl)
			r.enqueueDownlink(reply)
			if peerID != "" {
				r.forwardMeshIP(dstStr, pkt)
			}
			return
		}
	}
	if pkt[16] == 10 && pkt[17] == 24 {
		r.forwardMeshIP(dstStr, pkt)
	}
}

func buildICMPEchoReply(req []byte, ihl int) []byte {
	icmpPayload := req[ihl:]
	out := make([]byte, 20+len(icmpPayload))
	out[0] = 0x45
	out[1] = 0
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(req[4:6])+1)
	out[6] = 0x40 // DF
	out[8] = 64   // TTL
	out[9] = 1    // ICMP
	copy(out[12:16], req[16:20])
	copy(out[16:20], req[12:16])
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))

	copy(out[20:], icmpPayload)
	out[20] = 0 // Echo Reply
	out[22] = 0
	out[23] = 0
	binary.BigEndian.PutUint16(out[22:24], ipv4Checksum(out[20:]))
	return out
}

// ProbeGateway injects a synthetic ICMPv4 Echo Request toward 10.24.0.1 and
// confirms the router generates a valid ICMP Echo Reply with updated stats.
func (r *UserspaceTUNRouter) ProbeGateway(ctx context.Context) (time.Duration, error) {
	srcIP := net.ParseIP(r.LocalVIP()).To4()
	if srcIP == nil {
		srcIP = net.IPv4(10, 24, 0, 2).To4()
	}
	dstIP := net.ParseIP(r.gatewayIP).To4()
	pkt := make([]byte, 20+16)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(r.ipIDCounter.Add(1)))
	pkt[8] = 64
	pkt[9] = 1
	copy(pkt[12:16], srcIP)
	copy(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	pkt[20] = 8 // Echo Request
	pkt[21] = 0
	binary.BigEndian.PutUint16(pkt[24:26], 0xAE01)
	binary.BigEndian.PutUint16(pkt[26:28], 1)
	copy(pkt[28:], []byte("aether!!"))
	binary.BigEndian.PutUint16(pkt[22:24], ipv4Checksum(pkt[20:]))

	beforeRx := r.rxPackets.Load()
	start := time.Now()
	r.PushPacket(pkt)
	deadline := time.NewTimer(500 * time.Millisecond)
	defer deadline.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if r.rxPackets.Load() > beforeRx {
			return time.Since(start), nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-deadline.C:
			return 0, errors.New("gateway echo probe timeout")
		case <-ticker.C:
		}
	}
}

func (r *UserspaceTUNRouter) handleUDP(pkt []byte, ihl int) {
	if len(pkt) < ihl+8 {
		return
	}
	srcIP := append([]byte(nil), pkt[12:16]...)
	dstIP := append([]byte(nil), pkt[16:20]...)
	srcPort := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	dstPort := binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	udpLen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if udpLen < 8 || ihl+udpLen > len(pkt) {
		return
	}
	payload := append([]byte(nil), pkt[ihl+8:ihl+udpLen]...)

	if dstPort == 53 {
		r.mu.RLock()
		mode := r.mode
		r.mu.RUnlock()
		if net.IP(dstIP).String() == r.gatewayIP || mode == "global" {
			go r.serveDNSQuery(srcIP, dstIP, srcPort, dstPort, payload)
			return
		}
	}
	if dstIP[0] == 10 && dstIP[1] == 24 {
		r.forwardMeshIP(net.IP(dstIP).String(), pkt)
	}
}

func (r *UserspaceTUNRouter) serveDNSQuery(clientIP, serverIP []byte, clientPort, serverPort uint16, query []byte) {
	qname, qtype, qend, ok := parseDNSQuestion(query)
	if !ok {
		return
	}

	// 1. Virtual *.mesh domain resolution.
	lower := strings.ToLower(strings.TrimSuffix(qname, "."))
	if strings.HasSuffix(lower, ".mesh") {
		ip := r.lookupVIPByMeshName(lower)
		var dnsResp []byte
		if ip == nil {
			dnsResp = buildDNSErrorResponse(query, qend, 3) // NXDOMAIN
		} else if qtype == 1 { // A
			dnsResp = buildDNSAResponse(query, qend, ip, 15)
		} else {
			// NOERROR with 0 answers (e.g. AAAA) prevents dual-stack stalls.
			dnsResp = buildDNSErrorResponse(query, qend, 0)
		}
		if len(dnsResp) > 0 {
			r.enqueueDownlink(buildIPv4UDP(serverIP, clientIP, serverPort, clientPort, dnsResp, uint16(r.ipIDCounter.Add(1))))
		}
		return
	}

	// 2. Leak-free DNS-over-TCP via Mesh exit device in global mode.
	r.mu.RLock()
	mode := r.mode
	dialFn := r.dialMeshTCP
	upstreams := append([]string(nil), r.upstreamDNS...)
	r.mu.RUnlock()

	if mode == "global" && dialFn != nil {
		exitPeer := r.ResolvedExitPeer()
		if exitPeer != "" {
			for _, dnsTarget := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
				ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
				resp, err := exchangeDNSOverMeshTCP(ctx, dialFn, exitPeer, dnsTarget, query)
				cancel()
				if err == nil && len(resp) >= 12 {
					r.enqueueDownlink(buildIPv4UDP(serverIP, clientIP, serverPort, clientPort, resp, uint16(r.ipIDCounter.Add(1))))
					return
				}
			}
		}
	}

	// 3. Direct upstream UDP fallback (split mode or before exit device comes online).
	for _, srv := range upstreams {
		resp, err := exchangeUDPDirect(r.ctx, srv, query)
		if err == nil && len(resp) >= 12 {
			r.enqueueDownlink(buildIPv4UDP(serverIP, clientIP, serverPort, clientPort, resp, uint16(r.ipIDCounter.Add(1))))
			return
		}
	}
}

func exchangeDNSOverMeshTCP(
	ctx context.Context,
	dialFn func(ctx context.Context, dstPeer, targetAddr string) (io.ReadWriteCloser, error),
	exitPeer, dnsTarget string,
	query []byte,
) ([]byte, error) {
	conn, err := dialFn(ctx, exitPeer, dnsTarget)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(hdr[:]))
	if respLen < 12 || respLen > 4096 {
		return nil, fmt.Errorf("invalid dns tcp length %d", respLen)
	}
	out := make([]byte, respLen)
	if _, err := io.ReadFull(conn, out); err != nil {
		return nil, err
	}
	return out, nil
}

func exchangeUDPDirect(ctx context.Context, serverAddr string, query []byte) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "udp4", serverAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func parseDNSQuestion(msg []byte) (qname string, qtype uint16, qend int, ok bool) {
	if len(msg) < 12 {
		return "", 0, 0, false
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return "", 0, 0, false
	}
	var labels []string
	idx := 12
	for idx < len(msg) {
		l := int(msg[idx])
		idx++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || idx+l > len(msg) {
			return "", 0, 0, false
		}
		labels = append(labels, string(msg[idx:idx+l]))
		idx += l
	}
	if idx+4 > len(msg) {
		return "", 0, 0, false
	}
	qtype = binary.BigEndian.Uint16(msg[idx : idx+2])
	qend = idx + 4
	return strings.Join(labels, "."), qtype, qend, true
}

func buildDNSErrorResponse(query []byte, qend int, rcode byte) []byte {
	if qend > len(query) || qend < 12 {
		return nil
	}
	out := make([]byte, qend)
	copy(out, query[:qend])
	out[2] = 0x85 | (query[2] & 0x01) // QR=1, AA=1, preserve RD
	out[3] = 0x80 | (rcode & 0x0F)    // RA=1 + rcode
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

func buildDNSAResponse(query []byte, qend int, ip4 net.IP, ttl uint32) []byte {
	ip4 = ip4.To4()
	if ip4 == nil || qend > len(query) || qend < 12 {
		return nil
	}
	out := make([]byte, qend+16)
	copy(out[:qend], query[:qend])
	out[2] = 0x85 | (query[2] & 0x01) // QR=1, AA=1, preserve RD
	out[3] = 0x80                     // RA=1, NOERROR
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 1)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)

	off := qend
	out[off] = 0xC0 // pointer to QNAME at offset 12
	out[off+1] = 0x0C
	binary.BigEndian.PutUint16(out[off+2:off+4], 1)  // TYPE A
	binary.BigEndian.PutUint16(out[off+4:off+6], 1)  // CLASS IN
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], 4)
	copy(out[off+12:off+16], ip4)
	return out
}

func (r *UserspaceTUNRouter) handleTCP(pkt []byte, ihl int) {
	if len(pkt) < ihl+20 {
		return
	}
	tcpHdr := pkt[ihl:]
	dataOff := int(tcpHdr[12]>>4) * 4
	if dataOff < 20 || len(tcpHdr) < dataOff {
		return
	}
	var key tcpFlowKey
	copy(key.srcIP[:], pkt[12:16])
	copy(key.dstIP[:], pkt[16:20])
	key.srcPort = binary.BigEndian.Uint16(tcpHdr[0:2])
	key.dstPort = binary.BigEndian.Uint16(tcpHdr[2:4])
	seqNum := binary.BigEndian.Uint32(tcpHdr[4:8])
	ackNum := binary.BigEndian.Uint32(tcpHdr[8:12])
	flags := tcpHdr[13]
	payload := tcpHdr[dataOff:]

	r.flowsMu.Lock()
	flow := r.flows[key]
	r.flowsMu.Unlock()

	if (flags & tcpFlagRST) != 0 {
		if flow != nil {
			flow.closeFlow(false)
		}
		return
	}

	if (flags&tcpFlagSYN) != 0 && (flags&tcpFlagACK) == 0 {
		if flow != nil {
			// Duplicate SYN while dialing or established: resend SYN|ACK if already established.
			flow.mu.Lock()
			st := flow.state
			iss := flow.iss
			rcv := flow.rcvNxt
			flow.mu.Unlock()
			if st == tcpStateEstablished {
				r.sendTCPPacket(key, iss, rcv, tcpFlagSYN|tcpFlagACK, nil, true)
			}
			return
		}
		targetPeer, targetAddr := r.resolveTCPTarget(key.dstIP, key.dstPort)
		if targetPeer == "" {
			r.sendTCPPacket(key, 0, seqNum+1, tcpFlagRST|tcpFlagACK, nil, false)
			return
		}
		r.startTCPFlow(key, targetPeer, targetAddr, seqNum)
		return
	}

	if flow == nil {
		if (flags & tcpFlagRST) == 0 {
			rstSeq := ackNum
			r.sendTCPPacket(key, rstSeq, seqNum+uint32(len(payload)), tcpFlagRST|tcpFlagACK, nil, false)
		}
		return
	}

	flow.onClientSegment(seqNum, ackNum, flags, payload)
}

func (r *UserspaceTUNRouter) resolveTCPTarget(dstIP [4]byte, dstPort uint16) (string, string) {
	ipStr := net.IPv4(dstIP[0], dstIP[1], dstIP[2], dstIP[3]).String()
	if dstIP[0] == 10 && dstIP[1] == 24 {
		peer := r.lookupPeerByVIP(ipStr)
		if peer == "" {
			return "", ""
		}
		return peer, fmt.Sprintf("127.0.0.1:%d", dstPort)
	}
	r.mu.RLock()
	mode := r.mode
	r.mu.RUnlock()
	if mode != "global" {
		return "", ""
	}
	exitPeer := r.ResolvedExitPeer()
	if exitPeer == "" {
		return "", ""
	}
	return exitPeer, fmt.Sprintf("%s:%d", ipStr, dstPort)
}

func (r *UserspaceTUNRouter) startTCPFlow(key tcpFlowKey, targetPeer, targetAddr string, clientISN uint32) {
	var issBuf [4]byte
	_, _ = rand.Read(issBuf[:])
	iss := binary.BigEndian.Uint32(issBuf[:])

	flow := &userspaceTCPFlow{
		key:        key,
		router:     r,
		targetPeer: targetPeer,
		targetAddr: targetAddr,
		state:      tcpStateDialing,
		iss:        iss,
		sndUna:     iss,
		sndNxt:     iss + 1,
		rcvNxt:     clientISN + 1,
		lastActive: time.Now(),
		ooo:        make(map[uint32][]byte),
		winCond:    make(chan struct{}, 1),
		uplinkCh:   make(chan []byte, 512),
		doneCh:     make(chan struct{}),
	}

	r.flowsMu.Lock()
	r.flows[key] = flow
	r.flowsMu.Unlock()
	r.activeFlows.Add(1)

	go func() {
		r.mu.RLock()
		dialFn := r.dialMeshTCP
		r.mu.RUnlock()
		if dialFn == nil {
			r.sendTCPPacket(key, 0, clientISN+1, tcpFlagRST|tcpFlagACK, nil, false)
			flow.closeFlow(false)
			return
		}
		ctx, cancel := context.WithTimeout(r.ctx, 12*time.Second)
		conn, err := dialFn(ctx, targetPeer, targetAddr)
		cancel()
		if err != nil {
			r.sendTCPPacket(key, 0, clientISN+1, tcpFlagRST|tcpFlagACK, nil, false)
			flow.closeFlow(false)
			return
		}

		flow.mu.Lock()
		if flow.state == tcpStateClosed {
			flow.mu.Unlock()
			_ = conn.Close()
			return
		}
		flow.remote = conn
		flow.state = tcpStateEstablished
		flow.lastActive = time.Now()
		synSeg := &tcpUnackedSeg{
			seq:    iss,
			flags:  tcpFlagSYN | tcpFlagACK,
			sentAt: time.Now(),
			rto:    300 * time.Millisecond,
		}
		flow.unacked = append(flow.unacked, synSeg)
		rcv := flow.rcvNxt
		flow.mu.Unlock()

		r.sendTCPPacket(key, iss, rcv, tcpFlagSYN|tcpFlagACK, nil, true)
		go flow.retransmitLoop()
		go flow.uplinkLoop(conn)
		go flow.downlinkLoop(conn)
	}()
}

func (f *userspaceTCPFlow) closeUplinkLocked() {
	if !f.uplinkClosed {
		f.uplinkClosed = true
		close(f.uplinkCh)
	}
}

func (f *userspaceTCPFlow) uplinkLoop(remote io.ReadWriteCloser) {
	const coalesceLimit = 10 * 1024
	batch := make([]byte, 0, coalesceLimit)
	for {
		select {
		case <-f.doneCh:
			return
		case <-f.router.ctx.Done():
			return
		case chunk, ok := <-f.uplinkCh:
			if !ok {
				// Client FIN drained all queued uplink bytes cleanly.
				return
			}
			if len(chunk) == 0 {
				continue
			}
			batch = append(batch[:0], chunk...)
			// Coalesce consecutive queued segments (up to 10KB) so we emit fewer, larger
			// encrypted MeshPackets and avoid inflating TCP reorder sequence counts.
			closedAfter := false
			for len(batch) < coalesceLimit {
				select {
				case next, nok := <-f.uplinkCh:
					if !nok {
						closedAfter = true
						goto flushBatch
					}
					if len(next) > 0 {
						batch = append(batch, next...)
					}
				default:
					goto flushBatch
				}
			}
		flushBatch:
			if _, err := remote.Write(batch); err != nil {
				f.closeFlow(true)
				return
			}
			if closedAfter {
				return
			}
		}
	}
}

func seqBefore(a, b uint32) bool {
	return int32(a-b) < 0
}

func seqBeforeOrEqual(a, b uint32) bool {
	return int32(a-b) <= 0
}

func (f *userspaceTCPFlow) onClientSegment(seqNum, ackNum uint32, flags byte, payload []byte) {
	var toWrite [][]byte
	needAck := false
	sendFinAck := false
	var ackVal, seqVal uint32

	f.mu.Lock()
	if f.state == tcpStateClosed {
		f.mu.Unlock()
		return
	}
	f.lastActive = time.Now()

	if (flags & tcpFlagACK) != 0 {
		if seqBefore(f.sndUna, ackNum) && seqBeforeOrEqual(ackNum, f.sndNxt) {
			f.sndUna = ackNum
			kept := f.unacked[:0]
			for _, seg := range f.unacked {
				segEnd := seg.seq + uint32(len(seg.payload))
				if (seg.flags & (tcpFlagSYN | tcpFlagFIN)) != 0 {
					segEnd++
				}
				if !seqBeforeOrEqual(segEnd, ackNum) {
					kept = append(kept, seg)
				}
			}
			f.unacked = kept
			select {
			case f.winCond <- struct{}{}:
			default:
			}
			if f.localFin && f.remoteFin && len(f.unacked) == 0 {
				f.mu.Unlock()
				f.closeFlow(false)
				return
			}
		}
	}

	if len(payload) > 0 {
		// Apply non-blocking backpressure when the async uplink queue is saturated so
		// PushPacket NEVER stalls on remote.Write (keeping downlink TCP ACKs flowing!).
		if len(f.uplinkCh) >= cap(f.uplinkCh)-4 {
			needAck = true
		} else {
			segSeq := seqNum
			segData := payload
			if seqBefore(segSeq, f.rcvNxt) {
				trim := int(f.rcvNxt - segSeq)
				if trim >= len(segData) {
					segData = nil
					needAck = true
				} else {
					segData = segData[trim:]
					segSeq = f.rcvNxt
				}
			}
			if len(segData) > 0 {
				if segSeq == f.rcvNxt {
					cp := append([]byte(nil), segData...)
					toWrite = append(toWrite, cp)
					f.rcvNxt += uint32(len(cp))
					needAck = true
					for {
						nextChunk, ok := f.ooo[f.rcvNxt]
						if !ok {
							break
						}
						delete(f.ooo, f.rcvNxt)
						toWrite = append(toWrite, nextChunk)
						f.rcvNxt += uint32(len(nextChunk))
					}
				} else if len(f.ooo) < tcpMaxOOOBuffer {
					if _, exists := f.ooo[segSeq]; !exists {
						f.ooo[segSeq] = append([]byte(nil), segData...)
					}
					needAck = true
				}
			}
		}
	}

	if (flags & tcpFlagFIN) != 0 {
		finSeq := seqNum + uint32(len(payload))
		if finSeq == f.rcvNxt && !f.remoteFin {
			f.rcvNxt++
			f.remoteFin = true
			needAck = true
			if !f.localFin {
				f.localFin = true
				sendFinAck = true
			}
		}
	}

	ackVal = f.rcvNxt
	seqVal = f.sndNxt
	if sendFinAck {
		f.sndNxt++
		f.unacked = append(f.unacked, &tcpUnackedSeg{
			seq:    seqVal,
			flags:  tcpFlagFIN | tcpFlagACK,
			sentAt: time.Now(),
			rto:    300 * time.Millisecond,
		})
	}
	if !f.uplinkClosed {
		for _, chunk := range toWrite {
			select {
			case f.uplinkCh <- chunk:
			default:
			}
		}
	}
	if sendFinAck {
		f.closeUplinkLocked()
	}
	f.mu.Unlock()

	if sendFinAck {
		f.router.sendTCPPacket(f.key, seqVal, ackVal, tcpFlagFIN|tcpFlagACK, nil, false)
		return
	}
	if needAck {
		f.router.sendTCPPacket(f.key, seqVal, ackVal, tcpFlagACK, nil, false)
	}
}

func (f *userspaceTCPFlow) downlinkLoop(remote io.ReadWriteCloser) {
	buf := make([]byte, tcpMaxSegment)
	for {
		n, err := remote.Read(buf)
		if n > 0 {
			chunk := append([]byte(nil), buf[:n]...)
			if !f.sendDownlinkChunk(chunk) {
				return
			}
		}
		if err != nil {
			f.sendDownlinkFIN()
			return
		}
	}
}

func (f *userspaceTCPFlow) sendDownlinkChunk(chunk []byte) bool {
	for {
		f.mu.Lock()
		if f.state == tcpStateClosed || f.localFin {
			f.mu.Unlock()
			return false
		}
		inflight := f.sndNxt - f.sndUna
		if inflight < tcpMaxInflight {
			seq := f.sndNxt
			f.sndNxt += uint32(len(chunk))
			ack := f.rcvNxt
			f.lastActive = time.Now()
			f.unacked = append(f.unacked, &tcpUnackedSeg{
				seq:     seq,
				flags:   tcpFlagPSH | tcpFlagACK,
				payload: chunk,
				sentAt:  time.Now(),
				rto:     250 * time.Millisecond,
			})
			f.mu.Unlock()
			f.router.sendTCPPacket(f.key, seq, ack, tcpFlagPSH|tcpFlagACK, chunk, false)
			return true
		}
		f.mu.Unlock()

		select {
		case <-f.winCond:
		case <-f.doneCh:
			return false
		case <-f.router.ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (f *userspaceTCPFlow) sendDownlinkFIN() {
	f.mu.Lock()
	if f.state == tcpStateClosed || f.localFin {
		f.mu.Unlock()
		return
	}
	f.localFin = true
	f.state = tcpStateClosing
	seq := f.sndNxt
	f.sndNxt++
	ack := f.rcvNxt
	f.unacked = append(f.unacked, &tcpUnackedSeg{
		seq:    seq,
		flags:  tcpFlagFIN | tcpFlagACK,
		sentAt: time.Now(),
		rto:    300 * time.Millisecond,
	})
	f.mu.Unlock()
	f.router.sendTCPPacket(f.key, seq, ack, tcpFlagFIN|tcpFlagACK, nil, false)
}

func (f *userspaceTCPFlow) retransmitLoop() {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-f.doneCh:
			return
		case <-f.router.ctx.Done():
			return
		case now := <-ticker.C:
			var resend *tcpUnackedSeg
			var ack uint32
			tooMany := false

			f.mu.Lock()
			if f.state == tcpStateClosed {
				f.mu.Unlock()
				return
			}
			if len(f.unacked) > 0 {
				seg := f.unacked[0]
				if now.Sub(seg.sentAt) >= seg.rto {
					seg.retries++
					if seg.retries > 18 {
						tooMany = true
					} else {
						seg.sentAt = now
						seg.rto = min(seg.rto*2, 2*time.Second)
						resend = seg
						ack = f.rcvNxt
					}
				}
			}
			f.mu.Unlock()

			if tooMany {
				f.closeFlow(true)
				return
			}
			if resend != nil {
				f.router.sendTCPPacket(f.key, resend.seq, ack, resend.flags, resend.payload, (resend.flags&tcpFlagSYN) != 0)
			}
		}
	}
}

func (f *userspaceTCPFlow) closeFlow(sendRST bool) {
	f.closedOnce.Do(func() {
		f.mu.Lock()
		f.state = tcpStateClosed
		remote := f.remote
		f.remote = nil
		seq := f.sndNxt
		ack := f.rcvNxt
		f.mu.Unlock()

		close(f.doneCh)
		if remote != nil {
			_ = remote.Close()
		}
		if sendRST {
			f.router.sendTCPPacket(f.key, seq, ack, tcpFlagRST|tcpFlagACK, nil, false)
		}

		f.router.flowsMu.Lock()
		if cur, ok := f.router.flows[f.key]; ok && cur == f {
			delete(f.router.flows, f.key)
			f.router.activeFlows.Add(-1)
		}
		f.router.flowsMu.Unlock()
	})
}

func (r *UserspaceTUNRouter) reaperLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case now := <-ticker.C:
			var stale []*userspaceTCPFlow
			r.flowsMu.Lock()
			for _, f := range r.flows {
				f.mu.Lock()
				idle := now.Sub(f.lastActive) > tcpIdleTimeout
				f.mu.Unlock()
				if idle {
					stale = append(stale, f)
				}
			}
			r.flowsMu.Unlock()
			for _, f := range stale {
				f.closeFlow(false)
			}
		}
	}
}

func (r *UserspaceTUNRouter) sendTCPPacket(key tcpFlowKey, seq, ack uint32, flags byte, payload []byte, withMSS bool) {
	optLen := 0
	if withMSS {
		optLen = 4
	}
	tcpLen := 20 + optLen + len(payload)
	pkt := make([]byte, 20+tcpLen)

	// IPv4 Header (server/remote -> client)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], uint16(r.ipIDCounter.Add(1)))
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 6 // TCP
	copy(pkt[12:16], key.dstIP[:])
	copy(pkt[16:20], key.srcIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	// TCP Header
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], key.dstPort)
	binary.BigEndian.PutUint16(tcp[2:4], key.srcPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(((20 + optLen) / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535) // Window
	if withMSS {
		tcp[20] = 2 // MSS kind
		tcp[21] = 4 // MSS len
		binary.BigEndian.PutUint16(tcp[22:24], 1280)
	}
	copy(tcp[20+optLen:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], transportChecksum(pkt[12:16], pkt[16:20], 6, tcp))

	r.enqueueDownlink(pkt)
}

func buildIPv4UDP(srcIP, dstIP []byte, srcPort, dstPort uint16, payload []byte, ipID uint16) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 20+udpLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], ipID)
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:4])
	copy(pkt[16:20], dstIP[:4])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	csum := transportChecksum(pkt[12:16], pkt[16:20], 17, udp)
	if csum == 0 {
		csum = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return pkt
}

func ipv4Checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func transportChecksum(srcIP, dstIP []byte, proto byte, segment []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(proto)
	sum += uint32(len(segment))
	for i := 0; i+1 < len(segment); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(segment[i : i+2]))
	}
	if len(segment)%2 == 1 {
		sum += uint32(segment[len(segment)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
