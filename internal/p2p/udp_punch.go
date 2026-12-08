package p2p

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/transport"
	"golang.org/x/crypto/hkdf"
)

const (
	udpPunchProtoVer = 2
	udpPunchPktLen   = 4 + 1 + 8 + 8 // magic(4) + kind(1) + senderToken(8) + hmac8(8) = 21 bytes

	udpPunchKindProbe     byte = 1
	udpPunchKindProbeAck  byte = 2
	udpPunchKindKeepalive byte = 3
	udpPunchKindClose     byte = 4
	udpPunchKindUse       byte = 5

	udpPeerRxQueueCap   = 512
	udpKeepalivePeriod  = 15 * time.Second
	udpPunchProbePeriod = 150 * time.Millisecond
)

var udpPunchMagic = [4]byte{'A', 'E', 'P', '2'}

// p2pSessionDesc is the compact JSON session description carried inside
// signal.Message.SDP (replacing verbose WebRTC SDP completely).
type p2pSessionDesc struct {
	Version   int      `json:"v"`
	PubKey    string   `json:"pub"`
	Token     string   `json:"tok"`
	UDP       []string `json:"udp,omitempty"`
	VisionTCP []string `json:"vtcp,omitempty"`
	TCP       []string `json:"tcp,omitempty"`
}

func encodeSessionDesc(d p2pSessionDesc) string {
	b, _ := json.Marshal(d)
	return string(b)
}

func decodeSessionDesc(raw string) (p2pSessionDesc, error) {
	var d p2pSessionDesc
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &d); err != nil {
		return p2pSessionDesc{}, fmt.Errorf("invalid p2p session desc: %w", err)
	}
	if d.Version != udpPunchProtoVer || d.PubKey == "" || len(d.Token) != 16 {
		return p2pSessionDesc{}, errors.New("unsupported or incomplete p2p session desc")
	}
	return d, nil
}

// deriveP2PSessionKeys performs X25519 ECDH + HKDF-SHA256 to derive forward-secret
// data-plane (sessionKey) and punch-authentication (punchKey) keys.
func deriveP2PSessionKeys(myPriv *ecdh.PrivateKey, peerPubB64, sessionID string) (sessionKey, punchKey []byte, err error) {
	pubBytes, err := base64.StdEncoding.DecodeString(peerPubB64)
	if err != nil {
		return nil, nil, fmt.Errorf("decode peer x25519 pubkey: %w", err)
	}
	peerPub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse peer x25519 pubkey: %w", err)
	}
	shared, err := myPriv.ECDH(peerPub)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	salt := sha256.Sum256([]byte("aethermesh-p2p-v2:" + sessionID))
	r := hkdf.New(sha256.New, shared, salt[:], []byte("aethermesh-p2p-v2-keys"))
	keys := make([]byte, 64)
	if _, err := io.ReadFull(r, keys); err != nil {
		return nil, nil, err
	}
	return keys[:32], keys[32:64], nil
}

func buildUDPPunchPacket(kind byte, token [8]byte, punchKey []byte) [udpPunchPktLen]byte {
	var pkt [udpPunchPktLen]byte
	copy(pkt[0:4], udpPunchMagic[:])
	pkt[4] = kind
	copy(pkt[5:13], token[:])
	mac := hmac.New(sha256.New, punchKey)
	mac.Write(pkt[0:13])
	copy(pkt[13:21], mac.Sum(nil)[:8])
	return pkt
}

func verifyUDPPunchPacket(raw []byte, punchKey []byte, expectedToken [8]byte) (kind byte, ok bool) {
	if len(raw) != udpPunchPktLen || !bytes.Equal(raw[0:4], udpPunchMagic[:]) {
		return 0, false
	}
	if !bytes.Equal(raw[5:13], expectedToken[:]) {
		return 0, false
	}
	mac := hmac.New(sha256.New, punchKey)
	mac.Write(raw[0:13])
	if !hmac.Equal(raw[13:21], mac.Sum(nil)[:8]) {
		return 0, false
	}
	return raw[4], true
}

// udpPuncher owns a single bound UDP socket used simultaneously for RFC 5389 STUN
// discovery, authenticated multi-candidate NAT hole punching, peer-reflexive learning,
// and data-plane datagram demultiplexing once a peer path wins.
type udpPuncher struct {
	conn       *net.UDPConn
	localPort  int
	localCands []string
	myToken    [8]byte

	onNewReflexive func(cand string)

	mu            sync.Mutex
	punchKey      []byte
	peerToken     [8]byte
	authReady     bool
	remoteCands   []*net.UDPAddr
	remoteSeen    map[string]struct{}
	stunTxIDs     map[[12]byte]struct{}
	reflexiveSeen map[string]struct{}
	winner        *udpPeerConn
	established   bool
	closed        bool
	detached      bool

	wakeCh chan struct{}
	winCh  chan *udpPeerConn
	doneCh chan struct{}
}

func newUDPPuncher(onReflexive func(cand string)) (*udpPuncher, error) {
	// Bind UDP on IPv4 wildcard first; works everywhere including OpenWrt/macOS/Windows/iOS/Android.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("listen udp4 punch socket: %w", err)
	}
	_ = conn.SetReadBuffer(512 * 1024)
	_ = conn.SetWriteBuffer(512 * 1024)
	la := conn.LocalAddr().(*net.UDPAddr)

	p := &udpPuncher{
		conn:           conn,
		localPort:      la.Port,
		localCands:     collectLocalUDPCandidates(la.Port),
		onNewReflexive: onReflexive,
		remoteSeen:     make(map[string]struct{}),
		stunTxIDs:      make(map[[12]byte]struct{}),
		reflexiveSeen:  make(map[string]struct{}),
		wakeCh:         make(chan struct{}, 1),
		winCh:          make(chan *udpPeerConn, 1),
		doneCh:         make(chan struct{}),
	}
	_, _ = rand.Read(p.myToken[:])
	go p.readLoop()
	return p, nil
}

func (p *udpPuncher) LocalCandidates() []string {
	out := make([]string, len(p.localCands))
	copy(out, p.localCands)
	return out
}

func (p *udpPuncher) TokenHex() string {
	return hex.EncodeToString(p.myToken[:])
}

func (p *udpPuncher) SetPeerAuth(punchKey []byte, peerTokenHex string) error {
	tb, err := hex.DecodeString(peerTokenHex)
	if err != nil || len(tb) != 8 {
		return errors.New("invalid peer udp punch token")
	}
	p.mu.Lock()
	p.punchKey = append([]byte(nil), punchKey...)
	copy(p.peerToken[:], tb)
	p.authReady = true
	p.mu.Unlock()
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

func isDisallowedPunchIPv4(v4 net.IP) bool {
	if v4 == nil || v4.IsUnspecified() || v4.IsMulticast() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() {
		return true
	}
	if v4[0] == 0 || v4[0] >= 240 {
		return true
	}
	// Reject Mesh VIP overlay (10.24.0.0/16) and VPN Fake-IP (198.18.0.0/15).
	if (v4[0] == 10 && v4[1] == 24) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
		return true
	}
	return false
}

func (p *udpPuncher) AddRemoteCandidate(addrStr string) {
	addrStr = strings.TrimSpace(addrStr)
	if addrStr == "" {
		return
	}
	host, portStr, err := net.SplitHostPort(addrStr)
	if err != nil {
		return
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return
	}
	v4 := ip.To4()
	if isDisallowedPunchIPv4(v4) {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return
	}
	ua := &net.UDPAddr{IP: append(net.IP(nil), v4...), Port: port}
	key := ua.String()
	p.mu.Lock()
	if p.closed || len(p.remoteCands) >= 128 {
		p.mu.Unlock()
		return
	}
	if _, ok := p.remoteSeen[key]; ok {
		p.mu.Unlock()
		return
	}
	p.remoteSeen[key] = struct{}{}
	p.remoteCands = append(p.remoteCands, ua)
	p.mu.Unlock()
	select {
	case p.wakeCh <- struct{}{}:
	default:
	}
}

// StartSTUNDiscovery fires asynchronous RFC 5389 STUN Binding Requests over the
// exact same UDP socket so discovered public mappings match subsequent hole punching.
func (p *udpPuncher) StartSTUNDiscovery(ctx context.Context, ice ICEOptions) {
	hosts := ice.effectiveSTUNHosts()
	if len(hosts) == 0 {
		return
	}
	go func() {
		for _, host := range hosts {
			if ctx.Err() != nil {
				return
			}
			rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ips, err := net.DefaultResolver.LookupIP(rctx, "ip4", stripPort(host))
			cancel()
			if err != nil || len(ips) == 0 {
				continue
			}
			var targetIP net.IP
			for _, cand := range ips {
				if v4 := cand.To4(); !isDisallowedPunchIPv4(v4) {
					targetIP = v4
					break
				}
			}
			if targetIP == nil {
				continue
			}
			_, portStr, _ := net.SplitHostPort(host)
			port, _ := strconv.Atoi(portStr)
			if port <= 0 {
				port = 3478
			}
			dst := &net.UDPAddr{IP: targetIP, Port: port}
			req, txID := buildSTUNBindingRequest()
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				return
			}
			p.stunTxIDs[txID] = struct{}{}
			p.mu.Unlock()
			_, _ = p.conn.WriteToUDP(req[:], dst)
		}
	}()
}

func stripPort(hostPort string) string {
	h, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort
	}
	return h
}

func (p *udpPuncher) readLoop() {
	buf := make([]byte, transport.VisionTCPMaxDatagram+256)
	for {
		n, src, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n <= 0 || src == nil {
			continue
		}
		pkt := buf[:n]

		// 1. Check STUN Binding Response.
		if txID, ip, port, ok := parseSTUNBindingResponse(pkt); ok {
			p.mu.Lock()
			_, ours := p.stunTxIDs[txID]
			if ours {
				delete(p.stunTxIDs, txID)
			}
			cand := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
			already := false
			if _, exists := p.reflexiveSeen[cand]; exists {
				already = true
			} else if ours {
				p.reflexiveSeen[cand] = struct{}{}
			}
			cb := p.onNewReflexive
			p.mu.Unlock()
			if ours && !already && cb != nil {
				cb(cand)
			}
			continue
		}

		// 2. Check authenticated AEP2 punch / keepalive packet.
		p.mu.Lock()
		authReady := p.authReady
		punchKey := p.punchKey
		peerTok := p.peerToken
		winner := p.winner
		p.mu.Unlock()

		if authReady && len(pkt) == udpPunchPktLen && bytes.Equal(pkt[0:4], udpPunchMagic[:]) {
			kind, valid := verifyUDPPunchPacket(pkt, punchKey, peerTok)
			if !valid {
				continue
			}
			if kind == udpPunchKindKeepalive {
				if winner != nil {
					winner.touchRecv()
				}
				continue
			}
			if kind == udpPunchKindClose {
				if winner != nil {
					go winner.closeLocal()
				}
				continue
			}
			// Peer-reflexive learning: immediately reply ACK to the exact observed NAT source addr.
			if kind == udpPunchKindProbe {
				ackPkt := buildUDPPunchPacket(udpPunchKindProbeAck, p.myToken, punchKey)
				_, _ = p.conn.WriteToUDP(ackPkt[:], src)
				p.AddRemoteCandidate(src.String())
			}
			if kind == udpPunchKindUse {
				// Peer nominated this exact symmetric path (ICE USE-CANDIDATE equivalent).
				if winner != nil {
					winner.setRemote(src)
				} else {
					p.promoteWinner(src, punchKey)
				}
				continue
			}
			if kind == udpPunchKindProbeAck {
				p.promoteWinner(src, punchKey)
			}
			continue
		}

		// 3. Deliver non-control data payload to the winning peer connection.
		// Upper XChaCha20-Poly1305 AEAD authenticates every datagram, so multi-homed
		// peers never deadlock on asymmetric LAN vs loopback source IP selection.
		if winner != nil {
			winner.deliver(pkt)
		}
	}
}

func (p *udpPuncher) promoteWinner(remote *net.UDPAddr, punchKey []byte) {
	p.mu.Lock()
	if p.established || p.closed {
		p.mu.Unlock()
		return
	}
	p.established = true
	p.detached = true
	w := newUDPPeerConn(p, remote, punchKey)
	p.winner = w
	p.mu.Unlock()

	// Send ACK + USE nomination so peer converges symmetrically onto this exact path.
	ackPkt := buildUDPPunchPacket(udpPunchKindProbeAck, p.myToken, punchKey)
	usePkt := buildUDPPunchPacket(udpPunchKindUse, p.myToken, punchKey)
	_, _ = p.conn.WriteToUDP(ackPkt[:], remote)
	_, _ = p.conn.WriteToUDP(usePkt[:], remote)

	select {
	case p.winCh <- w:
	default:
	}
}

// Punch actively sends authenticated UDP probes to all remote candidates until
// bidirectional reachability is confirmed or ctx expires.
func (p *udpPuncher) Punch(ctx context.Context) (*udpPeerConn, error) {
	ticker := time.NewTicker(udpPunchProbePeriod)
	defer ticker.Stop()

	sendProbes := func() {
		p.mu.Lock()
		if !p.authReady || p.closed || p.established {
			p.mu.Unlock()
			return
		}
		key := p.punchKey
		cands := append([]*net.UDPAddr(nil), p.remoteCands...)
		p.mu.Unlock()
		if len(cands) == 0 {
			return
		}
		probe := buildUDPPunchPacket(udpPunchKindProbe, p.myToken, key)
		for _, dst := range cands {
			_, _ = p.conn.WriteToUDP(probe[:], dst)
		}
	}

	sendProbes()
	for {
		select {
		case w := <-p.winCh:
			go w.keepaliveLoop()
			return w, nil
		case <-p.wakeCh:
			sendProbes()
		case <-ticker.C:
			sendProbes()
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-p.doneCh:
			return nil, net.ErrClosed
		}
	}
}

func (p *udpPuncher) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	detached := p.detached
	p.mu.Unlock()
	if detached {
		return nil
	}
	close(p.doneCh)
	return p.conn.Close()
}

func (p *udpPuncher) forceCloseSocket() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.doneCh)
	}
	p.mu.Unlock()
	return p.conn.Close()
}

var _ net.Conn = (*udpPeerConn)(nil)

// udpPeerConn presents the punched UDP path as a discrete datagram net.Conn
// suitable for WrapEncryptedDatagramConn + VisionARQ.
type udpPeerConn struct {
	puncher  *udpPuncher
	remoteMu sync.RWMutex
	remote   *net.UDPAddr
	punchKey []byte

	rxCh               chan []byte
	deadlineMu         sync.Mutex
	readDeadline       time.Time
	writeDeadline      time.Time
	readDeadlineNotify chan struct{}
	lastRecvMu         sync.Mutex
	lastRecv           time.Time

	doneCh    chan struct{}
	closeOnce sync.Once
}

func newUDPPeerConn(puncher *udpPuncher, remote *net.UDPAddr, punchKey []byte) *udpPeerConn {
	cp := &net.UDPAddr{
		IP:   append(net.IP(nil), remote.IP...),
		Port: remote.Port,
		Zone: remote.Zone,
	}
	return &udpPeerConn{
		puncher:            puncher,
		remote:             cp,
		punchKey:           append([]byte(nil), punchKey...),
		rxCh:               make(chan []byte, udpPeerRxQueueCap),
		readDeadlineNotify: make(chan struct{}),
		lastRecv:           time.Now(),
		doneCh:             make(chan struct{}),
	}
}

func (c *udpPeerConn) getRemote() *net.UDPAddr {
	c.remoteMu.RLock()
	r := c.remote
	c.remoteMu.RUnlock()
	return r
}

func (c *udpPeerConn) setRemote(src *net.UDPAddr) {
	if src == nil {
		return
	}
	cp := &net.UDPAddr{
		IP:   append(net.IP(nil), src.IP...),
		Port: src.Port,
		Zone: src.Zone,
	}
	c.remoteMu.Lock()
	c.remote = cp
	c.remoteMu.Unlock()
}

func (c *udpPeerConn) matchesRemote(src *net.UDPAddr) bool {
	r := c.getRemote()
	return src != nil && r != nil && src.Port == r.Port && src.IP.Equal(r.IP)
}

func (c *udpPeerConn) touchRecv() {
	c.lastRecvMu.Lock()
	c.lastRecv = time.Now()
	c.lastRecvMu.Unlock()
}

func (c *udpPeerConn) deliver(pkt []byte) {
	c.touchRecv()
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case c.rxCh <- cp:
	default:
		// Tail drop under overload; BBR/SACK VisionARQ recovers.
	}
}

func (c *udpPeerConn) keepaliveLoop() {
	t := time.NewTicker(udpKeepalivePeriod)
	defer t.Stop()
	ka := buildUDPPunchPacket(udpPunchKindKeepalive, c.puncher.myToken, c.punchKey)
	for {
		select {
		case <-c.doneCh:
			return
		case <-t.C:
			_, _ = c.puncher.conn.WriteToUDP(ka[:], c.getRemote())
		}
	}
}

func (c *udpPeerConn) Read(b []byte) (int, error) {
	select {
	case pkt := <-c.rxCh:
		return copyUDPDgram(b, pkt)
	default:
	}
	for {
		c.deadlineMu.Lock()
		rd := c.readDeadline
		notify := c.readDeadlineNotify
		c.deadlineMu.Unlock()

		if !rd.IsZero() {
			rem := time.Until(rd)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case pkt := <-c.rxCh:
				timer.Stop()
				return copyUDPDgram(b, pkt)
			case <-c.doneCh:
				timer.Stop()
				return 0, io.EOF
			case <-notify:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		}

		select {
		case pkt := <-c.rxCh:
			return copyUDPDgram(b, pkt)
		case <-c.doneCh:
			return 0, io.EOF
		case <-notify:
			continue
		}
	}
}

func copyUDPDgram(dst, src []byte) (int, error) {
	n := copy(dst, src)
	if len(dst) < len(src) {
		return n, io.ErrShortBuffer
	}
	return n, nil
}

func (c *udpPeerConn) Write(b []byte) (int, error) {
	c.deadlineMu.Lock()
	wd := c.writeDeadline
	c.deadlineMu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}
	select {
	case <-c.doneCh:
		return 0, net.ErrClosed
	default:
	}
	return c.puncher.conn.WriteToUDP(b, c.getRemote())
}

func (c *udpPeerConn) closeLocal() {
	c.closeOnce.Do(func() {
		close(c.doneCh)
		_ = c.puncher.forceCloseSocket()
	})
}

func (c *udpPeerConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// Notify peer immediately (2x for UDP loss tolerance) so failover removes dead neighbors in milliseconds.
		cls := buildUDPPunchPacket(udpPunchKindClose, c.puncher.myToken, c.punchKey)
		r := c.getRemote()
		_, _ = c.puncher.conn.WriteToUDP(cls[:], r)
		_, _ = c.puncher.conn.WriteToUDP(cls[:], r)
		close(c.doneCh)
		err = c.puncher.forceCloseSocket()
	})
	return err
}

func (c *udpPeerConn) LocalAddr() net.Addr  { return c.puncher.conn.LocalAddr() }
func (c *udpPeerConn) RemoteAddr() net.Addr { return c.getRemote() }

func (c *udpPeerConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *udpPeerConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	old := c.readDeadlineNotify
	c.readDeadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	close(old)
	return nil
}

func (c *udpPeerConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}
