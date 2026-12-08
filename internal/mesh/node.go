package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/desktop"
	"aethermesh/internal/executor"
	"aethermesh/internal/nat"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
	"aethermesh/internal/tunnel"
	"github.com/google/uuid"
)

const (
	meshTCPReadBufBytes = 64 * 1024
)

var (
	meshTCPReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, meshTCPReadBufBytes)
			return &b
		},
	}
	binaryPlainPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, meshTCPReadBufBytes+512)
			return &b
		},
	}
)

type neighborLink struct {
	nodeID          string
	tunnel          *p2p.Tunnel   // primary tunnel (pool[0] when len(pool) > 0)
	pool            []*p2p.Tunnel // up to maxTCPPoolSize active underlay tunnels
	poolEpoch       uint64
	remoteHost      string
	localHost       string
	outboundTCPAddr string
	binaryDataV1    bool
	rttMS           int // EWMA direct link RTT in ms (0 = unmeasured)
	rttSamples      int
	rttUpdatedAt    time.Time
}

func (l *neighborLink) activeTunnels() []*p2p.Tunnel {
	if l == nil {
		return nil
	}
	if len(l.pool) > 0 {
		return l.pool
	}
	if l.tunnel != nil {
		return []*p2p.Tunnel{l.tunnel}
	}
	return nil
}

type peerRecord struct {
	nodeID          string
	os              string
	arch            string
	isAdmin         bool
	canRelay        bool
	hidden          bool
	friend          bool
	scope           string
	sessionKey      []byte
	identityPub     ed25519.PublicKey
	encMeta         string
	directAddrs     []string
	visionTCPPort   int
	neighbors       []string
	neighborRTTs    map[string]int
	lastSeen        time.Time
	directUpdatedAt time.Time
	binaryDataV1    bool
	maxTCPPool      int
}

type rpcDedupEntry struct {
	done      chan struct{}
	resp      protocol.Envelope
	createdAt time.Time
}

type pendingCall struct {
	dstRouteID string
	ch         chan Packet
}

// Node is a full peer in the AetherMesh Mesh network.
// Every Node can act simultaneously as:
//   - Controller (invoking RPC / PTY on any other Mesh node),
//   - Host (executing commands / files / ConPTY for authorized peers), and
//   - Relay (forwarding MeshPackets between peers that cannot directly hole-punch).
type Node struct {
	cfg        Config
	realNodeID string
	identity   *DeviceIdentity
	e2eKey     []byte
	trustMu    sync.RWMutex
	trustedE2E []trustedKeyEntry
	ice        p2p.ICEOptions
	engine     *executor.Engine

	ctx        context.Context
	cancel     context.CancelFunc
	sigCh      signal.Channel
	signalDone chan struct{}

	mu            sync.RWMutex
	neighbors     map[string]*neighborLink
	peers         map[string]*peerRecord
	realToRoute   map[string]string
	routeToReal   map[string]string
	dialing       map[string]chan struct{}
	pendingSess   map[string]*p2p.HostSession
	pendingCand   map[string][]string
	seenOffers    map[string]time.Time
	lastEcho      map[string]time.Time
	reverseDialAt map[string]time.Time

	callMu           sync.Mutex
	calls            map[string]pendingCall
	dedupMu          sync.Mutex
	rpcDedup         map[string]*rpcDedupEntry
	eventMu          sync.RWMutex
	evSub            map[string]func(Packet)
	ptySup           *executor.PTYSupervisor
	desktopMgr       *desktop.Manager
	desktopMu        sync.Mutex
	desktopSubs      map[string]string // subscriber routeID -> active desktop sessionID
	tcpMu            sync.Mutex
	tcpMgrs          map[string]*meshTCPManager // keyed by remote Src NodeID
	clientStreams    map[string]*meshTCPStream  // keyed by streamID
	tcpReplayMu      sync.Mutex
	tcpReplaying     map[string]bool
	tcpReplayPending map[string]bool
	tcpResolver      *net.Resolver // optional test resolver for DNS rebinding tests
	routeMu          sync.Mutex
	routeNotifyCh    chan struct{}
	peerGen          map[string]uint64
	relayCh          chan Packet
	ownRelayCh       chan Packet
	chatMu           sync.Mutex
	chatMsgs         []protocol.ChatMessage

	// Dedicated client-side dial waiters keyed by SessionID.
	offerWaitMu sync.Mutex
	offerWaiter map[string]chan signal.Message

	inBandMu           sync.Mutex
	inBandSeen         map[string]time.Time
	relaySeenMu        sync.Mutex
	relaySeen          map[string]time.Time
	relayQuota         *relayQuotaManager
	pfs                *pfsManager
	pfsWaitMu          sync.Mutex
	pfsWaiter          map[string]chan struct{}
	ota                *otaManager
	directSrv          *transport.Server
	natMgr             *nat.Manager
	natMu              sync.RWMutex
	natDirectAddrs     []string
	transportMode      transport.Mode
	ipHandlerMu        sync.RWMutex
	ipHandler          func(srcNode string, pkt []byte)
	bootID             string
	bootAt             time.Time
	pktSeq             atomic.Uint64
	pingSeq            atomic.Uint64
	disableBinaryData  atomic.Bool
	poolExpandMu       sync.Mutex
	poolExpanding      map[string]bool
	nextPoolEpoch      uint64
	outboundTCPTargets map[*p2p.Tunnel]string
	routeCache         map[string]forwardPlan
	routeCacheAt       time.Time
}

// NewNode creates a Mesh node ready to join the network.
func NewNode(cfg Config, ice p2p.ICEOptions) *Node {
	if cfg.RelayOnly {
		cfg.CanRelay = true
	}
	if cfg.HideRelay {
		cfg.CanRelay = true
		cfg.RelayOnly = true
		if cfg.RelayMaxStreams <= 0 {
			cfg.RelayMaxStreams = 64
		}
		if strings.TrimSpace(cfg.NodeID) == "" && strings.TrimSpace(cfg.UserKey) == "" {
			cfg.NodeID = "r-" + uuid.NewString()[:8]
		}
	}
	cfg.NodeID = sanitizeNodeID(cfg.NodeID)
	if cfg.NodeID == "" {
		h, _ := os.Hostname()
		cfg.NodeID = sanitizeNodeID(strings.ToLower(h))
	}
	if cfg.NodeID == "" {
		cfg.NodeID = "node-" + uuid.NewString()[:6]
	}
	realID := cfg.NodeID

	var (
		id  *DeviceIdentity
		err error
	)
	if cfg.Identity != nil && len(cfg.Identity.Priv) == ed25519.PrivateKeySize {
		id = cfg.Identity
	} else if testing.Testing() {
		id, err = GenerateDeviceIdentity()
	} else {
		id, err = LoadOrCreateDeviceIdentity("")
	}
	if err != nil {
		log.Printf("[mesh] device identity init warning: %v", err)
		id, _ = GenerateDeviceIdentity()
	}

	var e2eKey []byte
	if strings.TrimSpace(cfg.UserKey) != "" {
		if cfg.PrivateOnly && (cfg.Room == "" || cfg.Room == config.DefaultGlobalMeshRoom) {
			cfg.Room, cfg.Token = config.DerivePrivateSignalRoom(cfg.UserKey)
		}
		e2eKey = DeriveE2EKey(cfg.UserKey)
		cfg.NodeID = DeriveRouteID(cfg.UserKey, realID)
	} else if tok := strings.TrimSpace(cfg.Token); tok != "" && tok != config.DefaultGlobalMeshToken {
		// In --code-only mode (UserKey == ""), derive an Argon2id E2E payload key from the room/token
		// while still blocking privileged exec/files/desktop/PTY operations.
		e2eKey = DeriveCodeE2EKey(cfg.Room, tok)
	}

	trusted, err := buildTrustedKeyEntries(cfg.UserKey, e2eKey, id, cfg.TrustedKeys)
	if err != nil {
		log.Printf("[mesh] invalid trust configuration warning: %v", err)
		trusted = nil
	}
	if len(cfg.GuardPeers) > 0 {
		cleaned := make([]string, 0, len(cfg.GuardPeers))
		for _, g := range cfg.GuardPeers {
			if g = strings.TrimSpace(g); g != "" {
				cleaned = append(cleaned, g)
			}
		}
		cfg.GuardPeers = cleaned
	}
	var bootBytes [4]byte
	_, _ = rand.Read(bootBytes[:])
	n := &Node{
		cfg:                cfg,
		realNodeID:         realID,
		identity:           id,
		e2eKey:             e2eKey,
		trustedE2E:         trusted,
		ice:                ice,
		engine:             executor.NewEngine(),
		neighbors:          make(map[string]*neighborLink),
		peers:              make(map[string]*peerRecord),
		realToRoute:        make(map[string]string),
		routeToReal:        make(map[string]string),
		dialing:            make(map[string]chan struct{}),
		pendingSess:        make(map[string]*p2p.HostSession),
		pendingCand:        make(map[string][]string),
		seenOffers:         make(map[string]time.Time),
		lastEcho:           make(map[string]time.Time),
		reverseDialAt:      make(map[string]time.Time),
		calls:              make(map[string]pendingCall),
		evSub:              make(map[string]func(Packet)),
		desktopSubs:        make(map[string]string),
		tcpMgrs:            make(map[string]*meshTCPManager),
		clientStreams:      make(map[string]*meshTCPStream),
		tcpReplaying:       make(map[string]bool),
		tcpReplayPending:   make(map[string]bool),
		routeNotifyCh:      make(chan struct{}),
		peerGen:            make(map[string]uint64),
		relayCh:            make(chan Packet, meshRelayChCap),
		ownRelayCh:         make(chan Packet, meshRelayChCap),
		offerWaiter:        make(map[string]chan signal.Message),
		inBandSeen:         make(map[string]time.Time),
		relaySeen:          make(map[string]time.Time),
		relayQuota:         newRelayQuotaManager(cfg.RelayMaxStreams, cfg.RelayMaxKBps, cfg.RelayTotalKBps),
		pfs:                newPFSManager(cfg.NodeID, id),
		transportMode:      transport.NormalizeMode(cfg.TransportMode),
		pfsWaiter:          make(map[string]chan struct{}),
		bootID:             hex.EncodeToString(bootBytes[:]),
		bootAt:             time.Now(),
		poolExpanding:      make(map[string]bool),
		outboundTCPTargets: make(map[*p2p.Tunnel]string),
	}
	n.ota = newOTAManager(n, cfg.OTACacheDir, cfg.OTAMaxCacheBytes, cfg.OTAAutoApply)
	n.ptySup = executor.NewPTYSupervisor(
		func(subscribers []string, ptyID, dataB64 string) {
			ev := protocol.PTYDataEvent{PTYID: ptyID, DataBase64: dataB64}
			for _, sub := range subscribers {
				_ = n.SendEvent(n.ctx, sub, protocol.EventPTYOutput, ev)
			}
		},
		func(subscribers []string, ptyID string, exitCode int, errMsg string) {
			ev := protocol.PTYExitEvent{PTYID: ptyID, ExitCode: exitCode, Error: errMsg}
			for _, sub := range subscribers {
				_ = n.SendEvent(n.ctx, sub, protocol.EventPTYExit, ev)
			}
		},
	)
	n.desktopMgr = desktop.NewManager(func(subscribers []string, frame protocol.DesktopFrameEvent) {
		for _, sub := range subscribers {
			_ = n.SendEvent(n.ctx, sub, protocol.EventDesktopFrame, frame)
		}
	})
	return n
}

func (n *Node) trustedEntries() []trustedKeyEntry {
	n.trustMu.RLock()
	if len(n.trustedE2E) == 0 {
		n.trustMu.RUnlock()
		return nil
	}
	out := make([]trustedKeyEntry, len(n.trustedE2E))
	copy(out, n.trustedE2E)
	n.trustMu.RUnlock()
	return out
}

func (n *Node) doneCh() <-chan struct{} {
	if n == nil || n.ctx == nil {
		return nil
	}
	return n.ctx.Done()
}

func (n *Node) hasE2E() bool {
	if len(n.e2eKey) > 0 {
		return true
	}
	n.trustMu.RLock()
	defer n.trustMu.RUnlock()
	for _, tk := range n.trustedE2E {
		if tk.isPublicKey && len(tk.peerE2E) > 0 {
			return true
		}
	}
	return false
}

func deriveStealthLinkKeyFromSecret(secret []byte) []byte {
	if len(secret) == 0 {
		return nil
	}
	h := sha256.New()
	h.Write([]byte("aethermesh-link-v2:"))
	h.Write(secret)
	return h.Sum(nil)
}

func (n *Node) collectStealthLinkKeys() [][]byte {
	if !n.hasE2E() {
		return nil
	}
	var keys [][]byte
	seen := make(map[string]struct{})
	pushSecret := func(secret []byte) {
		k := deriveStealthLinkKeyFromSecret(secret)
		if len(k) == 0 {
			return
		}
		ks := string(k)
		if _, ok := seen[ks]; ok {
			return
		}
		seen[ks] = struct{}{}
		keys = append(keys, k)
	}
	pushSecret(n.e2eKey)
	for _, t := range n.trustedEntries() {
		pushSecret(t.sessionKey)
		pushSecret(t.peerE2E)
	}
	return keys
}

func (n *Node) stealthLinkKeyForPeer(routeID string) []byte {
	if !n.hasE2E() {
		return nil
	}
	if sessKey, _ := n.sessionKeyForPeer(routeID); len(sessKey) > 0 {
		return deriveStealthLinkKeyFromSecret(sessKey)
	}
	return deriveStealthLinkKeyFromSecret(n.e2eKey)
}

// IdentityPublicKey returns this node's canonical aepk-<base64url> Ed25519 public key.
func (n *Node) IdentityPublicKey() string {
	if n.identity == nil {
		return ""
	}
	return n.identity.PublicKeyString()
}

// SessionAccountID returns this node's 66-hex Session-style "05..." Account ID.
func (n *Node) SessionAccountID() string {
	if n.identity == nil {
		return ""
	}
	return n.identity.SessionAccountID()
}

// AddTrustedKey registers an additional trust entry (aepk-<base64url>:<scope> or legacy key) before Start.
func (n *Node) AddTrustedKey(rawKey, scope string) error {
	entries, err := buildTrustedKeyEntries(n.cfg.UserKey, n.e2eKey, n.identity, map[string]string{rawKey: scope})
	if err != nil {
		return err
	}
	n.trustMu.Lock()
	n.trustedE2E = append(n.trustedE2E, entries...)
	n.trustMu.Unlock()
	n.mu.RLock()
	srv := n.directSrv
	n.mu.RUnlock()
	if srv != nil {
		if keys := n.collectStealthLinkKeys(); len(keys) > 0 {
			srv.SetLinkKeys(keys)
		}
	}
	return nil
}

func sanitizeNodeID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 6 && strings.EqualFold(s[len(s)-6:], ".local") {
		s = s[:len(s)-6]
	}
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteByte(c)
			lastDash = false
		} else if c == '-' || c == ' ' || c == '.' {
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 63 {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

func isValidNodeID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// NodeID returns this node's display identifier (real name when UserKey is set).
func (n *Node) NodeID() string { return n.realNodeID }

// RouteID returns this node's Mesh overlay routing identifier (blinded when UserKey is set).
func (n *Node) RouteID() string { return n.cfg.NodeID }

// RelayedPackets returns the total number of packets forwarded by this node as a Mesh relay.
func (n *Node) RelayedPackets() int64 { return n.relayQuota.RelayedPackets() }

// VirtualIP returns this node's deterministic 10.99.x.y virtual IPv4 address.
func (n *Node) VirtualIP() string { return VirtualIPString(n.cfg.UserKey, n.realNodeID) }

// SetIPHandler registers the Layer-3 TUN receiver callback for incoming IPv4 packets.
func (n *Node) SetIPHandler(fn func(srcNode string, pkt []byte)) {
	n.ipHandlerMu.Lock()
	n.ipHandler = fn
	n.ipHandlerMu.Unlock()
}

// SetTCPResolverForTest overrides the DNS resolver used by TCPManager dials (for testing).
func (n *Node) SetTCPResolverForTest(r *net.Resolver) {
	n.tcpMu.Lock()
	n.tcpResolver = r
	for _, tm := range n.tcpMgrs {
		tm.resolver = r
	}
	n.tcpMu.Unlock()
}

// SetPTYSupervisorForTest overrides the PTY supervisor metadata dir and daemon binary (for testing).
func (n *Node) SetPTYSupervisorForTest(metaDir, daemonBin string) {
	if n.ptySup != nil {
		n.ptySup.DetachAll()
	}
	n.ptySup = executor.NewPTYSupervisorWithDir(
		metaDir,
		daemonBin,
		func(subscribers []string, ptyID, dataB64 string) {
			ev := protocol.PTYDataEvent{PTYID: ptyID, DataBase64: dataB64}
			for _, sub := range subscribers {
				_ = n.SendEvent(n.ctx, sub, protocol.EventPTYOutput, ev)
			}
		},
		func(subscribers []string, ptyID string, exitCode int, errMsg string) {
			ev := protocol.PTYExitEvent{PTYID: ptyID, ExitCode: exitCode, Error: errMsg}
			for _, sub := range subscribers {
				_ = n.SendEvent(n.ctx, sub, protocol.EventPTYExit, ev)
			}
		},
	)
}

// SendIPPacket sends a raw IPv4 packet over the encrypted Mesh overlay to dstNodeID.
func (n *Node) SendIPPacket(ctx context.Context, dstNodeID string, rawIPv4 []byte) error {
	dstRouteID := n.resolveTargetRouteID(dstNodeID)
	if n.canSendBinaryPath(dstRouteID) {
		return n.sendBinaryDataPlane(ctx, dstRouteID, "", 0, protocol.BinarySubMeshIP, 0, rawIPv4, "")
	}
	return n.SendEvent(ctx, dstNodeID, protocol.EventMeshIP, protocol.IPPacketEvent{
		DataBase64: base64.StdEncoding.EncodeToString(rawIPv4),
	})
}

func (n *Node) isOwnPeer(routeID string) bool {
	if len(n.e2eKey) == 0 {
		return false
	}
	n.mu.RLock()
	rec, ok := n.peers[routeID]
	own := ok && rec != nil && !rec.friend && rec.scope == "all"
	n.mu.RUnlock()
	return own
}

// Start connects to all configured signaling channels, announces presence,
// and begins serving incoming Mesh P2P links and relay traffic.
func (n *Node) Start(ctx context.Context) error {
	n.ctx, n.cancel = context.WithCancel(ctx)

	if !n.cfg.HideRelay && n.transportMode != transport.ModeWebRTC && strings.TrimSpace(n.cfg.DirectListenAddr) != "" {
		if n.transportMode == transport.ModeAuto || n.transportMode == transport.ModeVisionTCP {
			if hint := transport.VisionTCPPrivilegeHint(); hint != "" {
				log.Printf("[mesh:%s] %s", n.cfg.NodeID, hint)
			}
		}
		srv, serr := transport.Listen(n.cfg.DirectListenAddr, "", n.cfg.NodeID, n.transportMode, n.handleInboundTransportLink)
		if serr != nil {
			log.Printf("[mesh:%s] direct transport listen (%s) failed: %v", n.cfg.NodeID, n.cfg.DirectListenAddr, serr)
		} else {
			if keys := n.collectStealthLinkKeys(); len(keys) > 0 {
				srv.SetLinkKeys(keys)
			}
			n.directSrv = srv
			log.Printf("[mesh:%s] direct transport listening (mode=%s tcp=:%d)",
				n.cfg.NodeID, n.transportMode, srv.TCPPort())
			if srv.TCPPort() > 0 && !n.ice.DisableSTUN && !isAllMemorySignalURLs(n.cfg.SignalURLs) && !isLoopbackDirectListen(n.cfg.DirectListenAddr) {
				n.natMgr = nat.StartManager(n.ctx, nat.ManagerConfig{
					LocalTCPPort: srv.TCPPort(),
					OnUpdate: func(publicAddrs []string) {
						n.natMu.Lock()
						n.natDirectAddrs = append([]string(nil), publicAddrs...)
						n.natMu.Unlock()
						if len(publicAddrs) > 0 {
							log.Printf("[mesh:%s] NAT exposed public direct addrs: %v", n.cfg.NodeID, publicAddrs)
						}
						if n.sigCh != nil && n.ctx != nil && n.ctx.Err() == nil {
							go n.broadcastAnnounce()
						}
					},
				})
			}
		}
	}

	sigCh, err := signal.ConnectMulti(n.ctx, signal.MultiOptions{
		URLs:          n.cfg.SignalURLs,
		Room:          n.cfg.Room,
		Token:         n.cfg.Token,
		AutoReconnect: true,
	})
	if err != nil {
		return fmt.Errorf("mesh signaling connect: %w", err)
	}
	n.sigCh = sigCh

	cachedSeeds := n.preloadPeerCache()
	allSeeds := append([]string(nil), n.cfg.BootstrapAddrs...)
	allSeeds = append(allSeeds, cachedSeeds...)
	if len(allSeeds) > 0 {
		n.dialSeedAddresses(allSeeds)
	}

	n.signalDone = make(chan struct{})
	go n.signalLoop()
	go n.announceLoop()
	go n.relayLoop()
	go n.ownRelayLoop()
	n.broadcastAnnounce()
	return nil
}

// Close shuts down all neighbor tunnels, PTYs, and signaling channels.
func (n *Node) Close() error {
	if n.cancel != nil {
		n.cancel()
	}
	dialTrackers.Delete(n)
	n.mu.Lock()
	links := make([]*neighborLink, 0, len(n.neighbors))
	for id, l := range n.neighbors {
		links = append(links, l)
		delete(n.neighbors, id)
	}
	clear(n.outboundTCPTargets)
	n.invalidateRouteCacheLocked()
	n.mu.Unlock()

	for _, l := range links {
		for _, tun := range l.activeTunnels() {
			_ = tun.Close()
		}
	}
	if n.ptySup != nil {
		n.ptySup.DetachAll()
	}
	if n.desktopMgr != nil {
		n.desktopMgr.Close()
	}
	n.tcpMu.Lock()
	for id, tm := range n.tcpMgrs {
		tm.CloseAll()
		delete(n.tcpMgrs, id)
	}
	clientStreams := make([]*meshTCPStream, 0, len(n.clientStreams))
	for id, cs := range n.clientStreams {
		clientStreams = append(clientStreams, cs)
		delete(n.clientStreams, id)
	}
	n.tcpMu.Unlock()
	for _, cs := range clientStreams {
		if cs.ackTracker != nil {
			cs.ackTracker.Stop()
		}
		if cs.txWin != nil {
			cs.txWin.ClearAndClose()
		}
		cs.markClosed("EOF")
	}
	n.notifyRouteChange("")

	if n.pfs != nil {
		n.pfs.WipeAll()
	}
	if n.identity != nil {
		n.identity.Wipe()
	}
	if n.natMgr != nil {
		_ = n.natMgr.Close()
	}
	if n.directSrv != nil {
		_ = n.directSrv.Close()
	}
	var sigErr error
	if n.sigCh != nil {
		sigErr = n.sigCh.Close()
	}
	if n.signalDone != nil {
		select {
		case <-n.signalDone:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return sigErr
}

func randomAnnounceInterval() time.Duration {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 12 * time.Second
	}
	ms := 10000 + int(binary.BigEndian.Uint16(b[:]))%5001
	return time.Duration(ms) * time.Millisecond
}

func (n *Node) announceLoop() {
	timer := time.NewTimer(randomAnnounceInterval())
	defer timer.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-timer.C:
			n.probeAllNeighborRTTs()
			n.broadcastAnnounce()
			n.broadcastTopologyToNeighbors()
			n.probeRelayedPeersForDirectUpgrade()
			n.topUpDirectTCPPools()
			n.mu.RLock()
			noNeighbors := len(n.neighbors) == 0
			n.mu.RUnlock()
			if noNeighbors {
				if seeds := n.collectSeedAddresses(); len(seeds) > 0 {
					n.dialSeedAddresses(seeds)
				}
			}
			timer.Reset(randomAnnounceInterval())
		}
	}
}

func (n *Node) probeRelayedPeersForDirectUpgrade() {
	n.runRelayedDirectUpgradeProbe()
}

func (n *Node) broadcastAnnounce() {
	if n.sigCh == nil {
		return
	}
	n.mu.RLock()
	nbrs := make([]string, 0, len(n.neighbors))
	for id := range n.neighbors {
		nbrs = append(nbrs, id)
	}
	n.mu.RUnlock()
	sort.Strings(nbrs)

	directAddrs, visionTCPPort := n.collectAdvertisedDirectAddrs()
	msg := signal.Message{
		Role:      "mesh",
		FromNode:  n.cfg.NodeID,
		Type:      "announce",
		Neighbors: nbrs,
		CanRelay:  n.cfg.CanRelay,
		Hidden:    n.cfg.HideRelay,
	}
	if n.hasE2E() {
		meta := leaseSetMeta{
			RealNodeID:   n.realNodeID,
			Hidden:       n.cfg.HideRelay,
			BinaryDataV1: !n.disableBinaryData.Load(),
		}
		if !n.cfg.HideRelay {
			meta.OS = runtime.GOOS
			meta.Arch = runtime.GOARCH
			meta.IsAdmin = executor.IsAdmin()
			meta.DirectAddrs = directAddrs
			meta.VisionTCPPort = visionTCPPort
		}
		msg.EncMeta = n.sealLeaseSet(meta)
	} else if !n.cfg.HideRelay {
		msg.OS = runtime.GOOS
		msg.Arch = runtime.GOARCH
		msg.IsAdmin = executor.IsAdmin()
		msg.DirectAddrs = directAddrs
		msg.VisionTCPPort = visionTCPPort
	}
	_ = n.sendSignal(n.ctx, msg)
}

func (n *Node) broadcastTopologyToNeighbors() {
	binaryEnabled := !n.disableBinaryData.Load()
	n.mu.RLock()
	nbrs := make([]string, 0, len(n.neighbors))
	links := make([]*neighborLink, 0, len(n.neighbors))
	neighborRTTs := make(map[string]int, len(n.neighbors))
	for id, l := range n.neighbors {
		nbrs = append(nbrs, id)
		links = append(links, l)
		if l != nil && l.rttMS > 0 {
			neighborRTTs[id] = l.rttMS
		}
	}
	adj := n.buildAdjacencyLocked()
	liveSet := make(map[string]struct{}, len(n.neighbors)+4)
	for id := range n.neighbors {
		liveSet[id] = struct{}{}
	}
	now := time.Now()
	for id, rec := range n.peers {
		if id == "" || id == n.cfg.NodeID || rec == nil {
			continue
		}
		if _, direct := n.neighbors[id]; direct {
			liveSet[id] = struct{}{}
			continue
		}
		if !rec.lastSeen.IsZero() && now.Sub(rec.lastSeen) <= 75*time.Second && len(bfsRoute(adj, n.cfg.NodeID, id)) >= 2 {
			liveSet[id] = struct{}{}
		}
	}

	known := make(map[string][]string, len(liveSet))
	knownRTTs := make(map[string]map[string]int, len(liveSet))
	knownMeta := make(map[string]string, len(liveSet))
	knownBinary := make(map[string]bool, len(liveSet)+1)
	if binaryEnabled {
		knownBinary[n.cfg.NodeID] = true
	}
	for id := range liveSet {
		rec := n.peers[id]
		if rec == nil {
			continue
		}
		if len(rec.neighbors) > 0 {
			known[id] = append([]string(nil), rec.neighbors...)
		}
		if len(rec.neighborRTTs) > 0 {
			cp := make(map[string]int, len(rec.neighborRTTs))
			for nb, ms := range rec.neighborRTTs {
				if ms > 0 {
					cp[nb] = ms
				}
			}
			if len(cp) > 0 {
				knownRTTs[id] = cp
			}
		}
		if rec.encMeta != "" {
			knownMeta[id] = rec.encMeta
		}
		if rec.binaryDataV1 {
			knownBinary[id] = true
		}
	}
	n.mu.RUnlock()
	sort.Strings(nbrs)

	upd := TopologyUpdate{
		FromNode:      n.cfg.NodeID,
		Neighbors:     nbrs,
		CanRelay:      n.cfg.CanRelay,
		Hidden:        n.cfg.HideRelay,
		BinaryDataV1:  binaryEnabled,
		MaxTCPPool:    maxTCPPoolSize,
		NeighborRTTs:  neighborRTTs,
		Known:         known,
		KnownRTTs:     knownRTTs,
		KnownMeta:     knownMeta,
		KnownBinaryV1: knownBinary,
	}
	if n.hasE2E() {
		directAddrs, visionTCPPort := n.collectAdvertisedDirectAddrs()
		meta := leaseSetMeta{
			RealNodeID:   n.realNodeID,
			Hidden:       n.cfg.HideRelay,
			BinaryDataV1: binaryEnabled,
		}
		if !n.cfg.HideRelay {
			meta.OS = runtime.GOOS
			meta.Arch = runtime.GOARCH
			meta.IsAdmin = executor.IsAdmin()
			meta.DirectAddrs = directAddrs
			meta.VisionTCPPort = visionTCPPort
		}
		upd.EncMeta = n.sealLeaseSet(meta)
	} else if !n.cfg.HideRelay {
		upd.OS = runtime.GOOS
		upd.Arch = runtime.GOARCH
		upd.IsAdmin = executor.IsAdmin()
	}
	for _, l := range links {
		if l.tunnel != nil && l.tunnel.RPC != nil {
			go func(link *neighborLink) {
				_ = link.tunnel.RPC.SendEvent(protocol.EventMeshTopology, upd)
			}(l)
		}
	}
}

func (n *Node) markInBandSeen(msg signal.Message) bool {
	if msg.Timestamp == 0 {
		msg.Timestamp = time.Now().Unix()
	}
	var detail string
	if len(msg.Candidates) > 0 {
		sum := sha256.Sum256([]byte(strings.Join(msg.Candidates, "\n")))
		detail = fmt.Sprintf("%x", sum[:8])
	} else if msg.SDP != "" {
		sum := sha256.Sum256([]byte(msg.SDP))
		detail = fmt.Sprintf("%x", sum[:8])
	}
	key := fmt.Sprintf("%s|%s|%s|%s|%d|%s", msg.FromNode, msg.ToNode, msg.Type, msg.SessionID, msg.Timestamp, detail)
	now := time.Now()
	n.inBandMu.Lock()
	defer n.inBandMu.Unlock()
	if len(n.inBandSeen) > 512 {
		for k, ts := range n.inBandSeen {
			if now.Sub(ts) > 60*time.Second {
				delete(n.inBandSeen, k)
			}
		}
	}
	if ts, ok := n.inBandSeen[key]; ok && now.Sub(ts) < 60*time.Second {
		return false
	}
	n.inBandSeen[key] = now
	return true
}

func (n *Node) floodInBandSignal(msg signal.Message, ttl int, excludeNeighbor string) {
	if ttl <= 0 {
		return
	}
	env := InBandSignalEnvelope{
		Msg:    msg,
		TTL:    ttl,
		Origin: n.cfg.NodeID,
	}
	n.mu.RLock()
	links := make([]*neighborLink, 0, len(n.neighbors))
	for id, l := range n.neighbors {
		if id != excludeNeighbor && l.tunnel != nil && l.tunnel.RPC != nil {
			links = append(links, l)
		}
	}
	n.mu.RUnlock()
	for _, l := range links {
		go func(link *neighborLink) {
			_ = link.tunnel.RPC.SendEvent(protocol.EventMeshSignal, env)
		}(l)
	}
}

func (n *Node) sendSignal(ctx context.Context, msg signal.Message) error {
	if msg.Timestamp == 0 {
		msg.Timestamp = time.Now().Unix()
	}
	n.markInBandSeen(msg)
	n.floodInBandSignal(msg, DefaultTTL, "")
	if n.sigCh != nil {
		return n.sigCh.Send(ctx, msg)
	}
	return nil
}

func (n *Node) signalLoop() {
	if n.signalDone != nil {
		defer close(n.signalDone)
	}
	for {
		select {
		case <-n.ctx.Done():
			return
		case msg, ok := <-n.sigCh.Receive():
			if !ok {
				return
			}
			if msg.Type != "announce" && !n.markInBandSeen(msg) {
				continue
			}
			n.handleSignalMessage(msg)
		}
	}
}

func (n *Node) handleSignalMessage(msg signal.Message) {
	if msg.Role != "mesh" || !isValidNodeID(msg.FromNode) || msg.FromNode == n.cfg.NodeID {
		return
	}

	switch msg.Type {
	case "announce":
		n.handleAnnounce(msg)
	case "offer":
		if msg.ToNode == n.cfg.NodeID {
			go n.handleIncomingOffer(msg)
		}
	case "answer", "candidates":
		if msg.ToNode == n.cfg.NodeID {
			// Deliver to either an outgoing dial waiter or an incoming HostSession.
			n.offerWaitMu.Lock()
			w, isDialer := n.offerWaiter[msg.SessionID]
			n.offerWaitMu.Unlock()
			if isDialer {
				select {
				case w <- msg:
				default:
				}
				return
			}
			if msg.Type == "candidates" {
				n.mu.Lock()
				hs, ok := n.pendingSess[msg.SessionID]
				if !ok {
					n.pendingCand[msg.SessionID] = append(n.pendingCand[msg.SessionID], msg.Candidates...)
				}
				n.mu.Unlock()
				if ok {
					hs.AddRemoteCandidates(msg.Candidates)
				}
			}
		}
	}
}

func (n *Node) recordPeerMetaLocked(routeID, osName, archName string, isAdmin, canRelay bool, encMeta string, neighbors []string) {
	n.recordPeerMetaWithHiddenLocked(routeID, osName, archName, isAdmin, canRelay, false, encMeta, neighbors)
}

func (n *Node) recordPeerMetaWithHiddenLocked(routeID, osName, archName string, isAdmin, canRelay, hidden bool, encMeta string, neighbors []string) {
	if !isValidNodeID(routeID) {
		return
	}
	rec, exists := n.peers[routeID]
	if !exists {
		rec = &peerRecord{nodeID: routeID}
		n.peers[routeID] = rec
	}
	if rec.canRelay != canRelay || neighbors != nil {
		n.invalidateRouteCacheLocked()
	}
	rec.canRelay = canRelay
	if hidden {
		rec.hidden = true
	}
	if neighbors != nil {
		rec.neighbors = append([]string(nil), neighbors...)
	}
	if encMeta != "" {
		rec.encMeta = encMeta
	}
	rec.lastSeen = time.Now()

	if n.hasE2E() {
		if meta, sessKey, isFriend, scope, ok := n.tryOpenLeaseSet(routeID, rec.encMeta); ok {
			safeRealID := sanitizeNodeID(meta.RealNodeID)
			if safeRealID == "" {
				return
			}
			var peerEdPub ed25519.PublicKey
			if meta.IdentityPub != "" {
				parsedPub, err := ParseIdentityPublicKey(meta.IdentityPub)
				if err != nil {
					return
				}
				if len(rec.identityPub) > 0 && !bytes.Equal(rec.identityPub, parsedPub) {
					return
				}
				peerEdPub = parsedPub
			}
			if meta.Hidden || hidden {
				rec.hidden = true
			}
			if meta.BinaryDataV1 {
				rec.binaryDataV1 = true
			}
			rec.friend = isFriend
			rec.scope = scope
			rec.sessionKey = sessKey
			if rec.hidden {
				rec.os = ""
				rec.arch = ""
				rec.isAdmin = false
				rec.directAddrs = nil
				rec.visionTCPPort = 0
			} else {
				rec.os = meta.OS
				rec.arch = meta.Arch
				rec.isAdmin = meta.IsAdmin
				if len(meta.DirectAddrs) > 0 {
					rec.directAddrs = append([]string(nil), meta.DirectAddrs...)
					if !isFriend && len(filterPublicDirectAddrs(meta.DirectAddrs)) > 0 {
						go n.savePeerCacheSnapshot()
					}
				}
				if meta.VisionTCPPort > 0 {
					rec.visionTCPPort = meta.VisionTCPPort
				}
			}
			if len(peerEdPub) > 0 {
				rec.identityPub = peerEdPub
			}
			if prevRoute, hasPrev := n.realToRoute[safeRealID]; !hasPrev || prevRoute == routeID {
				n.realToRoute[safeRealID] = routeID
			} else if prevRec := n.peers[prevRoute]; prevRec == nil || (prevRec.friend && !isFriend) {
				n.realToRoute[safeRealID] = routeID
			}
			n.routeToReal[routeID] = safeRealID
		}
	} else {
		if rec.hidden {
			rec.os = ""
			rec.arch = ""
			rec.isAdmin = false
			rec.directAddrs = nil
			rec.visionTCPPort = 0
		} else {
			if osName != "" {
				rec.os = osName
			}
			if archName != "" {
				rec.arch = archName
			}
			rec.isAdmin = isAdmin
		}
	}
}

var reverseDirectFallbackDelay = 1500 * time.Millisecond

func (n *Node) handleAnnounce(msg signal.Message) {
	if n.cfg.PrivateOnly && n.hasE2E() {
		if _, _, _, _, ok := n.tryOpenLeaseSet(msg.FromNode, msg.EncMeta); !ok {
			return
		}
	}
	n.mu.Lock()
	n.recordPeerMetaWithHiddenLocked(msg.FromNode, msg.OS, msg.Arch, msg.IsAdmin, msg.CanRelay, msg.Hidden, msg.EncMeta, msg.Neighbors)
	if rec, ok := n.peers[msg.FromNode]; ok {
		rec.directUpdatedAt = time.Now()
		if !n.hasE2E() && !rec.hidden {
			if len(msg.DirectAddrs) > 0 {
				rec.directAddrs = append([]string(nil), msg.DirectAddrs...)
			}
			if msg.VisionTCPPort > 0 {
				rec.visionTCPPort = msg.VisionTCPPort
			}
		}
	}
	_, alreadyConnected := n.neighbors[msg.FromNode]
	canDial := n.canDirectPeerLocked(msg.FromNode)
	shouldEcho := !alreadyConnected && canDial && (msg.FromNode < n.cfg.NodeID || n.cfg.PrivateOnly)
	if shouldEcho {
		if time.Since(n.lastEcho[msg.FromNode]) < 3*time.Second {
			shouldEcho = false
		} else {
			n.lastEcho[msg.FromNode] = time.Now()
		}
	}
	hasDirectAddrs := false
	if rec, ok := n.peers[msg.FromNode]; ok && len(rec.directAddrs) > 0 {
		hasDirectAddrs = true
	}
	shouldReverseDial := !alreadyConnected && n.cfg.NodeID > msg.FromNode && canDial && hasDirectAddrs
	if shouldReverseDial {
		if time.Since(n.reverseDialAt[msg.FromNode]) < 8*time.Second {
			shouldReverseDial = false
		} else {
			n.reverseDialAt[msg.FromNode] = time.Now()
		}
	}
	n.mu.Unlock()

	if shouldEcho {
		if n.cfg.NodeID < msg.FromNode {
			n.broadcastAnnounce()
		} else {
			go n.broadcastAnnounce()
		}
	}

	// Deterministic tie-breaker: lexicographically smaller NodeID initiates direct link
	// so two peers do not race duplicate offers simultaneously.
	if !alreadyConnected && n.cfg.NodeID < msg.FromNode && canDial {
		go func(target string) {
			ctx, cancel := context.WithTimeout(n.ctx, 12*time.Second)
			defer cancel()
			if err := n.DialNeighbor(ctx, target); err != nil {
				log.Printf("[mesh:%s] dial neighbor %s failed: %v", n.cfg.NodeID, target, err)
			}
		}(msg.FromNode)
	} else if shouldReverseDial {
		baseCtx := n.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		if baseCtx.Err() != nil {
			return
		}
		delay := reverseDirectFallbackDelay
		go func(target string, waitDelay time.Duration) {
			select {
			case <-baseCtx.Done():
				return
			case <-time.After(waitDelay):
			}
			n.mu.RLock()
			_, connected := n.neighbors[target]
			n.mu.RUnlock()
			if connected {
				return
			}
			ctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
			defer cancel()
			tun, err := n.dialDirectNeighbor(ctx, target)
			if err != nil {
				log.Printf("[mesh:%s] reverse fallback direct dial %s failed: %v", n.cfg.NodeID, target, err)
				return
			}
			n.registerNeighbor(target, tun)
			log.Printf("[mesh:%s] reverse fallback direct neighbor UP: %s", n.cfg.NodeID, target)
		}(msg.FromNode, delay)
	}
}

func (n *Node) isAuthorizedPeerLocked(routeID string) bool {
	if !n.hasE2E() {
		return true
	}
	rec, ok := n.peers[routeID]
	_, hasReal := n.routeToReal[routeID]
	return ok && (hasReal || len(rec.sessionKey) > 0)
}

func (n *Node) isAuthorizedPeer(routeID string) bool {
	if !n.hasE2E() {
		return true
	}
	n.mu.RLock()
	ok := n.isAuthorizedPeerLocked(routeID)
	n.mu.RUnlock()
	return ok
}

func (n *Node) isAllowedByGuardPeersLocked(remote string) bool {
	if len(n.cfg.GuardPeers) == 0 {
		return true
	}
	for _, g := range n.cfg.GuardPeers {
		if g == remote {
			return true
		}
		if route, ok := n.realToRoute[g]; ok && route == remote {
			return true
		}
	}
	return false
}

func (n *Node) canDirectPeerLocked(remote string) bool {
	if n.cfg.PrivateOnly && n.hasE2E() && !n.isAuthorizedPeerLocked(remote) {
		return false
	}
	if !n.isAllowedByGuardPeersLocked(remote) {
		return false
	}
	if n.cfg.AllowDirectPeer != nil {
		return n.cfg.AllowDirectPeer(remote)
	}
	return true
}

func (n *Node) canDirectPeer(remote string) bool {
	n.mu.RLock()
	allowed := (!n.cfg.PrivateOnly || !n.hasE2E() || n.isAuthorizedPeerLocked(remote)) && n.isAllowedByGuardPeersLocked(remote)
	n.mu.RUnlock()
	if !allowed {
		return false
	}
	if n.cfg.AllowDirectPeer != nil {
		return n.cfg.AllowDirectPeer(remote)
	}
	return true
}

// DialNeighbor establishes a direct WebRTC P2P link to a specific Mesh peer.
func (n *Node) DialNeighbor(ctx context.Context, targetNodeID string) error {
	if targetNodeID == "" || targetNodeID == n.cfg.NodeID {
		return errors.New("invalid neighbor target")
	}
	if !n.canDirectPeer(targetNodeID) {
		return fmt.Errorf("direct connection to %s blocked by policy/NAT", targetNodeID)
	}

	n.mu.Lock()
	if _, ok := n.neighbors[targetNodeID]; ok {
		n.mu.Unlock()
		return nil
	}
	if waitCh, busy := n.dialing[targetNodeID]; busy {
		n.mu.Unlock()
		select {
		case <-waitCh:
			n.mu.RLock()
			_, ok := n.neighbors[targetNodeID]
			n.mu.RUnlock()
			if ok {
				return nil
			}
			return fmt.Errorf("concurrent dial to %s did not establish link", targetNodeID)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	doneCh := make(chan struct{})
	n.dialing[targetNodeID] = doneCh
	n.mu.Unlock()

	defer func() {
		n.mu.Lock()
		delete(n.dialing, targetNodeID)
		n.mu.Unlock()
		close(doneCh)
	}()

	if n.transportMode != transport.ModeWebRTC {
		if tunnel, derr := n.dialDirectNeighbor(ctx, targetNodeID); derr == nil && tunnel != nil {
			n.registerNeighbor(targetNodeID, tunnel)
			return nil
		} else if n.transportMode == transport.ModeTCP || n.transportMode == transport.ModeVisionTCP {
			if derr != nil {
				return fmt.Errorf("direct transport dial %s (%s): %w", targetNodeID, n.transportMode, derr)
			}
		}
	}

	sessionID := uuid.NewString()
	waitCh := make(chan signal.Message, 32)
	n.offerWaitMu.Lock()
	n.offerWaiter[sessionID] = waitCh
	n.offerWaitMu.Unlock()
	defer func() {
		n.offerWaitMu.Lock()
		delete(n.offerWaiter, sessionID)
		n.offerWaitMu.Unlock()
	}()

	adapter := &targetedSignal{
		node:     n,
		fromNode: n.cfg.NodeID,
		toNode:   targetNodeID,
		recvCh:   waitCh,
	}

	tunnel, err := p2p.DialWithChannel(ctx, adapter, sessionID, n.ice)
	if err != nil {
		return fmt.Errorf("dial mesh neighbor %s: %w", targetNodeID, err)
	}
	n.registerNeighbor(targetNodeID, tunnel)
	return nil
}

func isMeshOverlayIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 10 && v4[1] == 24
}

func filterAdvertisedInterfaceIPs(ifAddrs []net.Addr, tcpPort int) []string {
	if tcpPort <= 0 {
		return nil
	}
	var pubV4, pubV6, lanV4, ulaV6 []string
	seen := make(map[string]struct{})
	push := func(dst *[]string, ip net.IP) {
		addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", tcpPort))
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		*dst = append(*dst, addr)
	}

	for _, ia := range ifAddrs {
		var ip net.IP
		switch v := ia.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if isMeshOverlayIP(ip) {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				continue
			}
			if isPublicRoutableIP(v4) {
				push(&pubV4, v4)
			} else {
				push(&lanV4, v4)
			}
			continue
		}
		if len(ip) == net.IPv6len && ip.IsGlobalUnicast() && !isDeprecatedSiteLocalIPv6(ip) {
			if ip.IsPrivate() {
				push(&ulaV6, ip)
			} else {
				push(&pubV6, ip)
			}
		}
	}

	out := make([]string, 0, len(pubV4)+len(pubV6)+len(lanV4)+len(ulaV6))
	out = append(out, pubV4...)
	out = append(out, pubV6...)
	out = append(out, lanV4...)
	out = append(out, ulaV6...)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func isVirtualTunnelInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "lo" ||
		strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "meta") ||
		strings.HasPrefix(lower, "wg") ||
		strings.HasPrefix(lower, "tailscale") ||
		strings.HasPrefix(lower, "ppp") ||
		strings.HasPrefix(lower, "docker") ||
		strings.HasPrefix(lower, "veth") ||
		strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "virbr") ||
		strings.HasPrefix(lower, "cni") ||
		strings.HasPrefix(lower, "flannel") ||
		strings.HasPrefix(lower, "dummy")
}

func collectNonVirtualInterfaceAddrs() ([]net.Addr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return net.InterfaceAddrs()
	}
	var out []net.Addr
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualTunnelInterfaceName(ifc.Name) {
			continue
		}
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		out = append(out, addrs...)
	}
	if len(out) == 0 {
		return net.InterfaceAddrs()
	}
	return out, nil
}

func (n *Node) collectAdvertisedDirectAddrs() ([]string, int) {
	if n.cfg.HideRelay {
		return nil, 0
	}
	var addrs []string
	seen := make(map[string]struct{})
	addAddr := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" {
			return
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			addrs = append(addrs, a)
		}
	}
	for _, a := range n.cfg.DirectAddrs {
		addAddr(a)
	}
	fakePort := 0
	if n.directSrv != nil {
		fakePort = n.directSrv.VisionTCPPort()
		tcpPort := n.directSrv.TCPPort()
		if tcpPort > 0 && len(addrs) == 0 {
			host, _, _ := net.SplitHostPort(strings.TrimSpace(n.cfg.DirectListenAddr))
			if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
				addAddr(net.JoinHostPort(ip.String(), fmt.Sprintf("%d", tcpPort)))
			} else if ifAddrs, err := collectNonVirtualInterfaceAddrs(); err == nil {
				for _, a := range filterAdvertisedInterfaceIPs(ifAddrs, tcpPort) {
					addAddr(a)
				}
			}
			if len(addrs) == 0 {
				// Fallback for Android API 30+ where netlink InterfaceAddrs is restricted.
				if c, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
					if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
						if v4 := ua.IP.To4(); v4 != nil && !v4.IsLoopback() && !isMeshOverlayIP(v4) {
							addAddr(net.JoinHostPort(v4.String(), fmt.Sprintf("%d", tcpPort)))
						}
					}
					_ = c.Close()
				}
			}
		}
	}
	n.natMu.RLock()
	for _, a := range n.natDirectAddrs {
		addAddr(a)
	}
	n.natMu.RUnlock()
	return sanitizeAdvertisedDirectAddrs(addrs), fakePort
}

func isAllMemorySignalURLs(urls []string) bool {
	if len(urls) == 0 {
		return false
	}
	for _, u := range urls {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "mem://") {
			return false
		}
	}
	return true
}

func isLoopbackDirectListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func hostOfAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return hostOfAddrStr(addr.String())
}

func hostOfAddrStr(raw string) string {
	if raw == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(raw, "[]")
}

// samePeerEgressCluster reports whether two remote hosts are identical or share the same
// IPv4 /24 or IPv6 /64 egress cluster (common for CGNAT / multi-IP transparent proxies),
// preventing pool expansion connections from falsely evicting each other as a network handover.
func samePeerEgressCluster(a, b string) bool {
	if a == b {
		return true
	}
	ipA := net.ParseIP(strings.Trim(a, "[]"))
	ipB := net.ParseIP(strings.Trim(b, "[]"))
	if ipA == nil || ipB == nil {
		return false
	}
	if v4A, v4B := ipA.To4(), ipB.To4(); v4A != nil && v4B != nil {
		return v4A[0] == v4B[0] && v4A[1] == v4B[1] && v4A[2] == v4B[2]
	}
	v6A, v6B := ipA.To16(), ipB.To16()
	if v6A == nil || v6B == nil || ipA.To4() != nil || ipB.To4() != nil {
		return false
	}
	for i := 0; i < 8; i++ {
		if v6A[i] != v6B[i] {
			return false
		}
	}
	return true
}

func isStaleInterfaceIP(ipStr string) bool {
	pref := transport.PreferredPhysicalInterface()
	if pref == "" || ipStr == "" {
		return false
	}
	ip := net.ParseIP(strings.Trim(ipStr, "[]"))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	activeIPs := collectInterfaceIPSet(pref)
	if len(activeIPs) == 0 {
		return false
	}
	_, ok := activeIPs[ip.String()]
	return !ok
}

func (n *Node) newFrameConnTunnel(remoteID string, fc transport.FrameConn) (*p2p.Tunnel, *protocol.RPCChannel) {
	rpc := protocol.NewRPCChannel(func(frame []byte) error {
		return fc.WriteFrame(frame)
	}, nil)
	rpc.SetMaxDirectFrame(16 << 20)
	rpc.SetEventHandler(func(ev protocol.Envelope) {
		n.handleLinkEvent(remoteID, ev)
	})
	rpc.SetBinaryHandler(func(frame []byte) {
		n.handleBinaryFrame(remoteID, frame)
	})
	localStr := ""
	if fc.LocalAddr() != nil {
		localStr = fc.LocalAddr().String()
	}
	remoteStr := ""
	if fc.RemoteAddr() != nil {
		remoteStr = fc.RemoteAddr().String()
	}
	t := p2p.NewCustomTunnel(rpc, fc.Close, protocol.ConnInfo{
		Transport:       fc.TransportName(),
		ICEState:        "connected",
		LocalCandidate:  localStr,
		RemoteCandidate: remoteStr,
		DirectP2P:       true,
	})
	return t, rpc
}

func (n *Node) startFrameConnLoop(remoteID string, fc transport.FrameConn, t *p2p.Tunnel, rpc *protocol.RPCChannel) {
	go func() {
		defer func() {
			_ = t.Close()
			n.unregisterNeighbor(remoteID, t)
		}()
		for {
			frame, err := fc.ReadFrame()
			if err != nil {
				return
			}
			rpc.OnFrame(frame)
		}
	}()
}

func (n *Node) wrapFrameConnAsTunnel(remoteID string, fc transport.FrameConn) *p2p.Tunnel {
	t, rpc := n.newFrameConnTunnel(remoteID, fc)
	if fc.TransportName() == "tcp" && fc.RemoteAddr() != nil {
		remoteStr := fc.RemoteAddr().String()
		n.mu.Lock()
		n.outboundTCPTargets[t] = remoteStr
		n.mu.Unlock()
	}
	n.startFrameConnLoop(remoteID, fc, t, rpc)
	return t
}

func (n *Node) handleInboundTransportLink(remoteID string, fc transport.FrameConn) {
	if !isValidNodeID(remoteID) || remoteID == n.cfg.NodeID {
		_ = fc.Close()
		return
	}
	if n.cfg.AllowDirectPeer != nil && !n.cfg.AllowDirectPeer(remoteID) {
		_ = fc.Close()
		return
	}
	needsLeaseSetWatchdog := false
	if !n.canDirectPeer(remoteID) {
		// Allow direct LinkKey-authenticated bootstrap connections (e.g. cellular 5G clients
		// where UDP DHT is blocked by CGNAT) because transport.Server already verified the
		// shared LinkKey HMAC-SHA256 handshake. Enforce signed LeaseSet exchange within 6s.
		n.mu.RLock()
		guardOK := n.isAllowedByGuardPeersLocked(remoteID)
		n.mu.RUnlock()
		if len(n.collectStealthLinkKeys()) > 0 && n.cfg.PrivateOnly && n.hasE2E() && guardOK {
			needsLeaseSetWatchdog = true
		} else {
			_ = fc.Close()
			return
		}
	}

	newRemoteHost := hostOfAddr(fc.RemoteAddr())
	newLocalHost := hostOfAddr(fc.LocalAddr())
	isTCP := fc.TransportName() == "tcp"

	tunnel, rpc := n.newFrameConnTunnel(remoteID, fc)

	var (
		oldTunnels   []*p2p.Tunnel
		isNewPrimary bool
		isPoolAppend bool
	)

	n.mu.Lock()
	existing := n.neighbors[remoteID]
	rec := n.peers[remoteID]

	switch {
	case existing == nil || len(existing.activeTunnels()) == 0:
		isNewPrimary = true
	case existing.remoteHost != "" && newRemoteHost != "" && !samePeerEgressCluster(existing.remoteHost, newRemoteHost):
		// Remote IP changed outside the same /24 (IPv4) or /64 (IPv6) egress cluster
		// (e.g., Wi-Fi <-> 5G handover): immediately evict entire old-IP pool.
		oldTunnels = existing.activeTunnels()
		isNewPrimary = true
	case isTCP && existing.tunnel != nil && existing.tunnel.ConnInfo().Transport == "tcp":
		// Same remote IP over Real TCP: add to pool up to maxTCPPoolSize without kicking existing links.
		if len(existing.pool) < maxTCPPoolSize {
			isPoolAppend = true
		} else if rec == nil || rec.directUpdatedAt.IsZero() || time.Since(rec.directUpdatedAt) >= 500*time.Millisecond {
			oldTunnels = existing.activeTunnels()
			isNewPrimary = true
		} else {
			n.mu.Unlock()
			_ = fc.Close()
			return
		}
	default:
		// Guard against simultaneous Happy-Eyeballs parallel dial races (<500ms) from the same remote IP,
		// while always accepting genuine network handover reconnects (different IP or >500ms).
		recentDirect := rec != nil && !rec.directUpdatedAt.IsZero() && time.Since(rec.directUpdatedAt) < 500*time.Millisecond
		if recentDirect {
			n.mu.Unlock()
			_ = fc.Close()
			return
		}
		oldTunnels = existing.activeTunnels()
		isNewPrimary = true
	}

	now := time.Now()
	if rec != nil {
		rec.lastSeen = now
		rec.directUpdatedAt = now
	} else {
		n.peers[remoteID] = &peerRecord{nodeID: remoteID, canRelay: true, lastSeen: now, directUpdatedAt: now}
	}

	if isPoolAppend {
		nextPool := append(append([]*p2p.Tunnel(nil), existing.pool...), tunnel)
		updated := *existing
		updated.pool = nextPool
		updated.tunnel = nextPool[0]
		n.neighbors[remoteID] = &updated
	} else {
		n.nextPoolEpoch++
		epoch := n.nextPoolEpoch
		n.neighbors[remoteID] = &neighborLink{
			nodeID:     remoteID,
			tunnel:     tunnel,
			pool:       []*p2p.Tunnel{tunnel},
			poolEpoch:  epoch,
			remoteHost: newRemoteHost,
			localHost:  newLocalHost,
		}
	}
	n.invalidateRouteCacheLocked()
	n.mu.Unlock()

	if len(oldTunnels) > 0 {
		go func(prev []*p2p.Tunnel) {
			for _, pt := range prev {
				if pt != nil && pt != tunnel {
					_ = pt.Close()
				}
			}
		}(oldTunnels)
	}

	n.startFrameConnLoop(remoteID, fc, tunnel, rpc)
	if isNewPrimary {
		n.onPrimaryNeighborUp(remoteID, tunnel)
	} else {
		go func() {
			<-tunnel.Done()
			n.unregisterNeighbor(remoteID, tunnel)
		}()
	}

	if needsLeaseSetWatchdog {
		go func(rid string, t *p2p.Tunnel) {
			select {
			case <-t.Done():
				return
			case <-time.After(6 * time.Second):
				if !n.isAuthorizedPeer(rid) {
					log.Printf("[mesh:%s] closing unverified direct bootstrap link %s (no valid LeaseSet)", n.cfg.NodeID, rid)
					_ = t.Close()
				}
			}
		}(remoteID, tunnel)
	}
	if isPoolAppend {
		log.Printf("[mesh:%s] inbound direct %s pool link UP: %s (%s)", n.cfg.NodeID, fc.TransportName(), remoteID, fc.RemoteAddr())
	} else {
		log.Printf("[mesh:%s] inbound direct %s neighbor UP: %s (%s)", n.cfg.NodeID, fc.TransportName(), remoteID, fc.RemoteAddr())
	}
}

func localHasQEMUGuestSubnet() bool {
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range ifAddrs {
			var ip net.IP
			switch v := ia.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if v4 := ip.To4(); v4 != nil && v4[0] == 10 && v4[1] == 0 && v4[2] == 2 {
				return true
			}
		}
	}
	if c, err := net.Dial("udp4", "10.0.2.2:53"); err == nil {
		defer c.Close()
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
			if v4 := ua.IP.To4(); v4 != nil && v4[0] == 10 && v4[1] == 0 && v4[2] == 2 {
				return true
			}
		}
	}
	return false
}

func (n *Node) dialDirectNeighbor(ctx context.Context, targetNodeID string) (*p2p.Tunnel, error) {
	n.mu.RLock()
	rec := n.peers[targetNodeID]
	var rawAddrs []string
	var fakePort int
	if rec != nil {
		rawAddrs = append(rawAddrs, rec.directAddrs...)
		fakePort = rec.visionTCPPort
	}
	n.mu.RUnlock()

	if len(rawAddrs) == 0 {
		return nil, fmt.Errorf("no direct addresses advertised")
	}

	addrs := n.buildDirectDialCandidates(rawAddrs)
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no reachable direct addresses")
	}

	limit := len(addrs)
	if limit > 10 {
		limit = 10
	}
	candidates := addrs[:limit]
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type dialAttempt struct {
		fc      transport.FrameConn
		tcpAddr string
		err     error
	}
	resCh := make(chan dialAttempt, len(candidates))
	localID := n.cfg.NodeID
	linkKey := n.stealthLinkKeyForPeer(targetNodeID)
	mode := n.transportMode

	for idx, tcpAddr := range candidates {
		go func(order int, targetAddr string) {
			// Happy-Eyeballs stagger (500ms per candidate) so a fast reachable LAN/loopback/QEMU
			// candidate finishes handshake and cancels remaining dials before duplicate sockets open.
			if order > 0 {
				delay := time.Duration(order) * 500 * time.Millisecond
				select {
				case <-raceCtx.Done():
					resCh <- dialAttempt{err: raceCtx.Err()}
					return
				case <-time.After(delay):
				}
			}
			fakeAddr := ""
			if fakePort > 0 {
				if host, _, err := net.SplitHostPort(targetAddr); err == nil {
					fakeAddr = net.JoinHostPort(host, fmt.Sprintf("%d", fakePort))
				}
			}
			candTimeout := 4 * time.Second
			dCtx, cancel := context.WithTimeout(raceCtx, candTimeout)
			defer cancel()
			fc, remoteID, err := transport.DialAuto(dCtx, targetAddr, fakeAddr, transport.DialOptions{
				Mode:          mode,
				LocalRouteID:  localID,
				LinkKey:       linkKey,
				VisionTCPPort: fakePort,
				Timeout:       2 * time.Second,
			})
			if err != nil {
				resCh <- dialAttempt{err: err}
				return
			}
			if remoteID != targetNodeID {
				_ = fc.Close()
				resCh <- dialAttempt{err: fmt.Errorf("route id mismatch: got %q want %q", remoteID, targetNodeID)}
				return
			}
			resCh <- dialAttempt{fc: fc, tcpAddr: targetAddr}
		}(idx, tcpAddr)
	}

	var lastErr error
	for i := 0; i < len(candidates); i++ {
		res := <-resCh
		if res.err == nil && res.fc != nil {
			raceCancel()
			rem := len(candidates) - 1 - i
			if rem > 0 {
				go func(count int) {
					for j := 0; j < count; j++ {
						late := <-resCh
						if late.fc != nil {
							_ = late.fc.Close()
						}
					}
				}(rem)
			}
			log.Printf("[mesh:%s] outbound direct %s neighbor UP: %s (%s)", n.cfg.NodeID, res.fc.TransportName(), targetNodeID, res.tcpAddr)
			return n.wrapFrameConnAsTunnel(targetNodeID, res.fc), nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all direct candidates failed")
	}
	return nil, lastErr
}

func (n *Node) handleIncomingOffer(offer signal.Message) {
	if offer.SessionID == "" || !n.canDirectPeer(offer.FromNode) {
		return
	}
	now := time.Now()
	n.mu.Lock()
	if len(n.seenOffers) > 256 {
		for sid, ts := range n.seenOffers {
			if now.Sub(ts) > 60*time.Second {
				delete(n.seenOffers, sid)
			}
		}
	}
	if _, seen := n.seenOffers[offer.SessionID]; seen {
		n.mu.Unlock()
		return
	}
	n.seenOffers[offer.SessionID] = now
	n.mu.Unlock()

	adapter := &targetedSignal{
		node:     n,
		fromNode: n.cfg.NodeID,
		toNode:   offer.FromNode,
	}

	hs, err := p2p.AcceptOffer(
		n.ctx,
		offer,
		adapter,
		n.ice,
		func(t *p2p.Tunnel) protocol.RequestHandler {
			return func(_ context.Context, req protocol.Envelope) protocol.Envelope {
				return protocol.Envelope{Error: "use mesh_packet over mesh links"}
			}
		},
		func(t *p2p.Tunnel) {
			n.registerNeighbor(offer.FromNode, t)
		},
		func(t *p2p.Tunnel) {
			n.mu.Lock()
			delete(n.pendingSess, offer.SessionID)
			delete(n.pendingCand, offer.SessionID)
			n.mu.Unlock()
			n.unregisterNeighbor(offer.FromNode, t)
		},
	)
	if err != nil {
		log.Printf("[mesh:%s] accept offer from %s failed: %v", n.cfg.NodeID, offer.FromNode, err)
		return
	}

	n.mu.Lock()
	n.pendingSess[offer.SessionID] = hs
	queued := n.pendingCand[offer.SessionID]
	delete(n.pendingCand, offer.SessionID)
	n.mu.Unlock()
	if len(queued) > 0 {
		hs.AddRemoteCandidates(queued)
	}
}

func (n *Node) registerNeighbor(remoteID string, t *p2p.Tunnel) {
	if t.RPC != nil {
		t.RPC.SetEventHandler(func(ev protocol.Envelope) {
			n.handleLinkEvent(remoteID, ev)
		})
		t.RPC.SetBinaryHandler(func(frame []byte) {
			n.handleBinaryFrame(remoteID, frame)
		})
	}
	ci := t.ConnInfo()
	remoteHost := hostOfAddrStr(ci.RemoteCandidate)
	localHost := hostOfAddrStr(ci.LocalCandidate)

	n.mu.Lock()
	dialAddr := n.outboundTCPTargets[t]
	delete(n.outboundTCPTargets, t)
	old := n.neighbors[remoteID]
	n.nextPoolEpoch++
	epoch := n.nextPoolEpoch
	n.neighbors[remoteID] = &neighborLink{
		nodeID:          remoteID,
		tunnel:          t,
		pool:            []*p2p.Tunnel{t},
		poolEpoch:       epoch,
		remoteHost:      remoteHost,
		localHost:       localHost,
		outboundTCPAddr: dialAddr,
	}
	now := time.Now()
	if rec, ok := n.peers[remoteID]; ok {
		rec.lastSeen = now
		rec.directUpdatedAt = now
	} else {
		n.peers[remoteID] = &peerRecord{nodeID: remoteID, canRelay: true, lastSeen: now, directUpdatedAt: now}
	}
	n.invalidateRouteCacheLocked()
	n.mu.Unlock()

	if old != nil {
		go func(prev []*p2p.Tunnel) {
			for _, pt := range prev {
				if pt != nil && pt != t {
					_ = pt.Close()
				}
			}
		}(old.activeTunnels())
	}

	n.onPrimaryNeighborUp(remoteID, t)
}

func (n *Node) onPrimaryNeighborUp(remoteID string, t *p2p.Tunnel) {
	go func() {
		<-t.Done()
		n.unregisterNeighbor(remoteID, t)
	}()

	log.Printf("[mesh:%s] direct neighbor UP: %s", n.cfg.NodeID, remoteID)
	n.notifyRouteChange(remoteID)
	go n.replayActiveTCPStreamsForPeer(remoteID)
	go n.broadcastTopologyToNeighbors()
	go n.broadcastAnnounce()
	go func(rid string) {
		n.probeNeighborRTT(rid)
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
			n.probeNeighborRTT(rid)
		}
	}(remoteID)
	if n.hasE2E() && n.pfs != nil && !n.pfs.hasActiveSession(remoteID) {
		if key, _ := n.sessionKeyForPeer(remoteID); len(key) > 0 {
			go n.initiateRekey(remoteID, false)
		}
	}
	if n.ota != nil {
		go n.ota.MaybePushToPeer(remoteID)
	}
}

func (n *Node) unregisterNeighbor(remoteID string, t *p2p.Tunnel) {
	var (
		staleToClose    []*p2p.Tunnel
		removedLast     bool
		removedFromPool bool
	)

	n.mu.Lock()
	delete(n.outboundTCPTargets, t)
	cur, ok := n.neighbors[remoteID]
	if ok && cur != nil {
		tunnels := cur.activeTunnels()
		found := false
		remaining := make([]*p2p.Tunnel, 0, len(tunnels))
		for _, pt := range tunnels {
			if pt == t {
				found = true
				continue
			}
			remaining = append(remaining, pt)
		}
		if found {
			removedFromPool = true
			if cur.tunnel == t && len(remaining) > 0 {
				tLocal := hostOfAddrStr(t.ConnInfo().LocalCandidate)
				if isStaleInterfaceIP(tLocal) {
					kept := remaining[:0]
					for _, pt := range remaining {
						if hostOfAddrStr(pt.ConnInfo().LocalCandidate) == tLocal {
							staleToClose = append(staleToClose, pt)
						} else {
							kept = append(kept, pt)
						}
					}
					remaining = kept
				}
			}
			if len(remaining) > 0 {
				updated := *cur
				updated.pool = remaining
				updated.tunnel = remaining[0]
				n.neighbors[remoteID] = &updated
			} else {
				delete(n.neighbors, remoteID)
				removedLast = true
			}
			n.invalidateRouteCacheLocked()
		}
	}
	n.mu.Unlock()

	if len(staleToClose) > 0 {
		go func(list []*p2p.Tunnel) {
			for _, st := range list {
				_ = st.Close()
			}
		}(staleToClose)
	}

	if removedLast {
		n.broadcastTopologyToNeighbors()
		n.broadcastAnnounce()
	} else if removedFromPool {
		go n.replayActiveTCPStreamsForPeer(remoteID)
	}
}

func (n *Node) targetTCPPoolSizeLocked(remoteID string) int {
	target := maxTCPPoolSize
	if rec := n.peers[remoteID]; rec != nil && rec.maxTCPPool > 0 && rec.maxTCPPool < target {
		target = rec.maxTCPPool
	}
	return target
}

func (n *Node) topUpDirectTCPPools() {
	if n.ctx == nil || n.ctx.Err() != nil {
		return
	}
	n.mu.RLock()
	var targets []string
	for id, link := range n.neighbors {
		if link != nil && link.outboundTCPAddr != "" && link.tunnel != nil &&
			link.tunnel.ConnInfo().Transport == "tcp" && len(link.pool) < n.targetTCPPoolSizeLocked(id) {
			rec := n.peers[id]
			if link.binaryDataV1 || (rec != nil && rec.binaryDataV1) {
				targets = append(targets, id)
			}
		}
	}
	n.mu.RUnlock()
	for _, id := range targets {
		n.maybeExpandTCPPool(id)
	}
}

func (n *Node) maybeExpandTCPPool(remoteID string) {
	if remoteID == "" || n.ctx == nil || n.ctx.Err() != nil {
		return
	}
	n.mu.RLock()
	link := n.neighbors[remoteID]
	targetPool := n.targetTCPPoolSizeLocked(remoteID)
	if link == nil || link.outboundTCPAddr == "" || link.tunnel == nil ||
		link.tunnel.ConnInfo().Transport != "tcp" || len(link.pool) >= targetPool {
		n.mu.RUnlock()
		return
	}
	targetAddr := link.outboundTCPAddr
	expectedEpoch := link.poolEpoch
	expectedLocalHost := link.localHost
	need := targetPool - len(link.pool)
	n.mu.RUnlock()

	if need <= 0 {
		return
	}

	n.poolExpandMu.Lock()
	if n.poolExpanding[remoteID] {
		n.poolExpandMu.Unlock()
		return
	}
	n.poolExpanding[remoteID] = true
	n.poolExpandMu.Unlock()

	go func() {
		defer func() {
			n.poolExpandMu.Lock()
			delete(n.poolExpanding, remoteID)
			n.poolExpandMu.Unlock()
		}()

		linkKey := n.stealthLinkKeyForPeer(remoteID)
		localID := n.cfg.NodeID
		baseCtx := n.ctx
		if baseCtx == nil || baseCtx.Err() != nil {
			return
		}
		dialCtx, cancel := context.WithTimeout(baseCtx, 4*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		for i := 0; i < need; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				fc, gotID, err := transport.DialAuto(dialCtx, targetAddr, "", transport.DialOptions{
					Mode:         transport.ModeTCP,
					LocalRouteID: localID,
					LinkKey:      linkKey,
					Timeout:      5 * time.Second,
				})
				if err != nil {
					return
				}
				if gotID != remoteID {
					_ = fc.Close()
					return
				}
				tun, rpc := n.newFrameConnTunnel(remoteID, fc)
				newLocalHost := hostOfAddr(fc.LocalAddr())

				n.mu.Lock()
				cur := n.neighbors[remoteID]
				if cur == nil || cur.poolEpoch != expectedEpoch || cur.tunnel == nil ||
					cur.tunnel.ConnInfo().Transport != "tcp" || len(cur.pool) >= n.targetTCPPoolSizeLocked(remoteID) ||
					(expectedLocalHost != "" && newLocalHost != "" && cur.localHost != "" && newLocalHost != cur.localHost) {
					n.mu.Unlock()
					_ = tun.Close()
					return
				}
				nextPool := append(append([]*p2p.Tunnel(nil), cur.pool...), tun)
				updated := *cur
				updated.pool = nextPool
				updated.tunnel = nextPool[0]
				n.neighbors[remoteID] = &updated
				n.invalidateRouteCacheLocked()
				n.mu.Unlock()

				n.startFrameConnLoop(remoteID, fc, tun, rpc)
				go func() {
					<-tun.Done()
					n.unregisterNeighbor(remoteID, tun)
				}()
			}()
		}
		wg.Wait()
	}()
}

// Peers returns all known Mesh nodes and the shortest route (direct or multi-hop relay) to each.
// When UserKey is configured, only peers sharing the same UserKey (successfully decrypted LeaseSet)
// are returned; foreign relay hops remain anonymous blinded RouteIDs.
func (n *Node) Peers() []PeerInfo {
	n.mu.RLock()
	defer n.mu.RUnlock()

	adj := n.buildAdjacencyLocked()
	weights := n.buildEdgeWeightsLocked()
	nodeIDs := make(map[string]struct{})
	for id := range n.peers {
		if id != n.cfg.NodeID {
			nodeIDs[id] = struct{}{}
		}
	}
	for id := range n.neighbors {
		if id != n.cfg.NodeID {
			nodeIDs[id] = struct{}{}
		}
	}
	for id, nbrs := range adj {
		if id != n.cfg.NodeID {
			nodeIDs[id] = struct{}{}
		}
		for _, nb := range nbrs {
			if nb != n.cfg.NodeID {
				nodeIDs[nb] = struct{}{}
			}
		}
	}

	out := make([]PeerInfo, 0, len(nodeIDs))
	for id := range nodeIDs {
		rec := n.peers[id]
		if rec != nil && rec.hidden && rec.canRelay {
			// Hidden relays are filtered out from Peers() even if they share UserKey.
			continue
		}
		displayID := id
		if n.hasE2E() {
			realName, ok := n.routeToReal[id]
			if !ok {
				// Foreign node with different UserKey: invisible in Peers()!
				continue
			}
			displayID = realName
		}

		nbrLink, isDirect := n.neighbors[id]
		isLAN := false
		peerTransport := ""
		peerRemoteAddr := ""
		peerPoolSize := 0
		if isDirect && nbrLink != nil && nbrLink.tunnel != nil {
			ci := nbrLink.tunnel.ConnInfo()
			isLAN = isPrivateLANCandidate(ci.RemoteCandidate)
			peerTransport = ci.Transport
			peerRemoteAddr = ci.RemoteCandidate
			peerPoolSize = len(nbrLink.activeTunnels())
		}
		wr := FindShortestRouteWeighted(adj, weights, n.cfg.NodeID, id)
		rawRoute := wr.Path
		routeRTTMS := wr.EstRTTMS
		if isDirect && len(rawRoute) == 2 && nbrLink != nil && nbrLink.rttMS > 0 {
			routeRTTMS = nbrLink.rttMS
		}
		if len(rawRoute) >= 3 {
			if firstHop := n.neighbors[rawRoute[1]]; firstHop != nil && firstHop.tunnel != nil {
				peerTransport = firstHop.tunnel.ConnInfo().Transport
			}
		}
		if !isDirect {
			if rec == nil || rec.lastSeen.IsZero() {
				if len(rawRoute) == 0 {
					continue
				}
			} else {
				age := time.Since(rec.lastSeen)
				if age > 90*time.Second || (len(rawRoute) == 0 && age > 15*time.Second) {
					continue
				}
			}
		}
		displayRoute := make([]string, 0, len(rawRoute))
		for _, hop := range rawRoute {
			if hop == n.cfg.NodeID {
				displayRoute = append(displayRoute, n.realNodeID)
			} else if hopRec := n.peers[hop]; hopRec != nil && hopRec.hidden && hopRec.canRelay {
				displayRoute = append(displayRoute, "hidden-relay")
			} else if n.hasE2E() {
				if rn, ok := n.routeToReal[hop]; ok {
					displayRoute = append(displayRoute, rn)
				} else {
					displayRoute = append(displayRoute, hop)
				}
			} else {
				displayRoute = append(displayRoute, hop)
			}
		}

		info := PeerInfo{
			NodeID:     displayID,
			Direct:     isDirect,
			LAN:        isLAN,
			Transport:  peerTransport,
			PoolSize:   peerPoolSize,
			RemoteAddr: peerRemoteAddr,
			Route:      displayRoute,
			RTTMS:      routeRTTMS,
		}
		if rec == nil || !rec.friend {
			info.VirtualIP = VirtualIPString(n.cfg.UserKey, displayID)
		}
		if len(displayRoute) >= 2 {
			info.NextHop = displayRoute[1]
			info.Hops = len(displayRoute) - 1
		}
		if rec != nil {
			if len(rec.identityPub) == ed25519.PublicKeySize {
				info.AccountID = EncodeSessionAccountID(rec.identityPub)
			}
			info.OS = rec.os
			info.Arch = rec.arch
			info.IsAdmin = rec.isAdmin
			info.CanRelay = rec.canRelay
			info.Hidden = rec.hidden
			info.Friend = rec.friend
			info.Scope = rec.scope
			info.Neighbors = append([]string(nil), rec.neighbors...)
			dispSet := make(map[string]struct{}, len(rec.neighbors))
			dispNbrs := make([]string, 0, len(rec.neighbors))
			for _, nb := range rec.neighbors {
				var name string
				if nb == n.cfg.NodeID {
					name = n.realNodeID
				} else if nbRec := n.peers[nb]; nbRec != nil && nbRec.hidden && nbRec.canRelay {
					name = "hidden-relay"
				} else if n.hasE2E() {
					if rn, ok := n.routeToReal[nb]; ok {
						name = rn
					}
				} else {
					name = nb
				}
				if name != "" && name != displayID {
					if _, exists := dispSet[name]; !exists {
						dispSet[name] = struct{}{}
						dispNbrs = append(dispNbrs, name)
					}
				}
			}
			sort.Strings(dispNbrs)
			info.DisplayNeighbors = dispNbrs
			info.LastSeen = rec.lastSeen
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

func (n *Node) hasUserKey() bool {
	return strings.TrimSpace(n.cfg.UserKey) != ""
}

func validateDialAddressSyntax(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid dial address: %w", err)
	}
	host = strings.Trim(host, "[]")
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") || strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".mesh") {
		return fmt.Errorf("tcp friend cannot dial local hostnames (%s)", host)
	}
	return nil
}

func isPublicRoutableIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 {
			return false
		}
		// Reject CGNAT (100.64.0.0/10), benchmarking (198.18.0.0/15), and reserved (>=240.0.0.0).
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return false
		}
		if v4[0] >= 240 {
			return false
		}
	}
	return true
}

func publicOnlyDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid dialed address %q: %w", address, err)
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	ip := net.ParseIP(host)
	if !isPublicRoutableIP(ip) {
		return fmt.Errorf("tcp friend cannot dial private/loopback/metadata IP %s", host)
	}
	return nil
}

func isPrivateLANCandidate(cand string) bool {
	if cand == "" {
		return false
	}
	if idx := strings.IndexByte(cand, ' '); idx > 0 {
		cand = cand[:idx]
	}
	host := cand
	if h, _, err := net.SplitHostPort(cand); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Exclude our 10.24.0.0/16 overlay subnet.
		if v4[0] == 10 && v4[1] == 24 {
			return false
		}
		if v4[0] == 10 {
			return true
		}
		if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
			return true
		}
		if v4[0] == 192 && v4[1] == 168 {
			return true
		}
		return false
	}
	return ip.IsLinkLocalUnicast() || (len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc)
}

func (n *Node) resolveTargetRouteID(target string) string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	if r, ok := n.realToRoute[target]; ok {
		return r
	}
	return target
}

func (n *Node) buildAdjacencyLocked() map[string][]string {
	adj := make(map[string][]string)
	addDirected := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		for _, x := range adj[from] {
			if x == to {
				return
			}
		}
		adj[from] = append(adj[from], to)
	}

	// Local node can always send directly to its own live neighbors.
	for nbr := range n.neighbors {
		addDirected(n.cfg.NodeID, nbr)
	}
	// Remote peers may only forward to their OWN live neighbors, and only when
	// that peer explicitly advertises canRelay=true. Never infer a reverse edge
	// from another peer's possibly-stale neighbor list.
	for id, rec := range n.peers {
		if !rec.canRelay && id != n.cfg.NodeID {
			continue
		}
		if id != n.cfg.NodeID {
			if !rec.lastSeen.IsZero() && time.Since(rec.lastSeen) > 90*time.Second {
				continue
			}
		}
		for _, nbr := range rec.neighbors {
			addDirected(id, nbr)
		}
	}
	return adj
}

func (n *Node) invalidateRouteCacheLocked() {
	n.routeCache = nil
	n.routeCacheAt = time.Time{}
}

func (n *Node) buildEdgeWeightsLocked() map[string]map[string]int {
	weights := make(map[string]map[string]int)
	setWeight := func(from, to string, ms int) {
		ms = clampEdgeRTTMS(ms)
		if from == "" || to == "" || from == to || ms <= 0 {
			return
		}
		m := weights[from]
		if m == nil {
			m = make(map[string]int)
			weights[from] = m
		}
		m[to] = ms
	}
	for nbr, link := range n.neighbors {
		if link != nil && link.rttMS > 0 {
			setWeight(n.cfg.NodeID, nbr, link.rttMS)
		}
	}
	for id, rec := range n.peers {
		if id == "" || id == n.cfg.NodeID || rec == nil {
			continue
		}
		if !rec.lastSeen.IsZero() && time.Since(rec.lastSeen) > 90*time.Second {
			continue
		}
		for nbr, ms := range rec.neighborRTTs {
			setWeight(id, nbr, ms)
		}
	}
	return weights
}

func (n *Node) resolveForwardPlan(dstRouteID string) forwardPlan {
	n.mu.RLock()
	if n.routeCache != nil && time.Since(n.routeCacheAt) <= 5*time.Second {
		if plan, ok := n.routeCache[dstRouteID]; ok {
			n.mu.RUnlock()
			return plan
		}
	}
	n.mu.RUnlock()

	n.mu.Lock()
	if n.routeCache == nil || time.Since(n.routeCacheAt) > 5*time.Second {
		n.routeCache = make(map[string]forwardPlan)
		n.routeCacheAt = time.Now()
	}
	if plan, ok := n.routeCache[dstRouteID]; ok {
		n.mu.Unlock()
		return plan
	}
	adj := n.buildAdjacencyLocked()
	weights := n.buildEdgeWeightsLocked()
	plan := findDisjointNextHopsWeighted(adj, weights, n.neighbors, n.cfg.NodeID, dstRouteID, 4)
	n.routeCache[dstRouteID] = plan
	n.mu.Unlock()
	return plan
}

func (n *Node) probeNeighborRTT(remoteID string) {
	if n.ctx == nil || n.ctx.Err() != nil || remoteID == "" {
		return
	}
	n.mu.RLock()
	link := n.neighbors[remoteID]
	var rpc *protocol.RPCChannel
	if link != nil && link.tunnel != nil {
		rpc = link.tunnel.RPC
	}
	n.mu.RUnlock()
	if rpc == nil {
		return
	}
	payload := linkPingPayload{
		Seq:    n.pingSeq.Add(1),
		SentNS: time.Since(n.bootAt).Nanoseconds(),
	}
	_ = rpc.SendEvent(protocol.EventMeshPing, payload)
}

func (n *Node) probeAllNeighborRTTs() {
	if n.ctx == nil || n.ctx.Err() != nil {
		return
	}
	n.mu.RLock()
	ids := make([]string, 0, len(n.neighbors))
	for id := range n.neighbors {
		ids = append(ids, id)
	}
	n.mu.RUnlock()
	for _, id := range ids {
		go n.probeNeighborRTT(id)
	}
}

func (n *Node) recordNeighborRTT(remoteID string, rtt time.Duration) {
	if remoteID == "" || rtt < 0 || rtt > 30*time.Second {
		return
	}
	sampleMS := int((rtt + 500*time.Microsecond) / time.Millisecond)
	if sampleMS < 1 {
		sampleMS = 1
	}
	if sampleMS > maxEdgeRTTMS {
		sampleMS = maxEdgeRTTMS
	}

	shouldBroadcast := false
	n.mu.Lock()
	cur := n.neighbors[remoteID]
	if cur != nil {
		oldRTT := cur.rttMS
		var newRTT int
		if oldRTT <= 0 {
			newRTT = sampleMS
		} else {
			// Responsive EWMA (alpha = 0.25) dampens single-packet spikes while
			// tracking genuine route/congestion changes within 3-4 probes.
			newRTT = (oldRTT*3 + sampleMS + 2) / 4
			if newRTT < 1 {
				newRTT = 1
			}
		}
		updated := *cur
		updated.rttMS = newRTT
		updated.rttSamples++
		updated.rttUpdatedAt = time.Now()
		n.neighbors[remoteID] = &updated
		if newRTT != oldRTT {
			n.invalidateRouteCacheLocked()
			diff := newRTT - oldRTT
			if diff < 0 {
				diff = -diff
			}
			if oldRTT <= 0 || diff >= 15 || diff*3 >= oldRTT {
				shouldBroadcast = true
			}
		}
	}
	n.mu.Unlock()

	if shouldBroadcast {
		go n.broadcastTopologyToNeighbors()
	}
}

func bfsRoute(adj map[string][]string, start, target string) []string {
	if start == target {
		return []string{start}
	}
	visited := map[string]bool{start: true}
	queue := [][]string{{start}}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		last := path[len(path)-1]
		nbrs := append([]string(nil), adj[last]...)
		sort.Strings(nbrs)
		for _, next := range nbrs {
			if visited[next] {
				continue
			}
			newPath := append(append([]string(nil), path...), next)
			if next == target {
				return newPath
			}
			visited[next] = true
			queue = append(queue, newPath)
		}
	}
	return nil
}

func (n *Node) sessionKeyForPeer(routeID string) ([]byte, string) {
	if !n.hasE2E() {
		return nil, "all"
	}
	if routeID == n.cfg.NodeID {
		return n.e2eKey, "all"
	}
	n.mu.RLock()
	rec := n.peers[routeID]
	var key []byte
	var scope string
	if rec != nil && len(rec.sessionKey) > 0 {
		key = rec.sessionKey
		scope = rec.scope
	}
	n.mu.RUnlock()
	if len(key) > 0 {
		if scope == "" {
			scope = "chat"
		}
		return key, scope
	}
	return nil, ""
}

func (n *Node) peerIdentityPub(routeID string) ed25519.PublicKey {
	n.mu.RLock()
	rec := n.peers[routeID]
	var pub ed25519.PublicKey
	if rec != nil && len(rec.identityPub) > 0 {
		pub = rec.identityPub
	}
	n.mu.RUnlock()
	return pub
}

func (n *Node) notifyPFSReady(peerID string) {
	n.pfsWaitMu.Lock()
	if ch, ok := n.pfsWaiter[peerID]; ok {
		close(ch)
		delete(n.pfsWaiter, peerID)
	}
	n.pfsWaitMu.Unlock()
}

func (n *Node) ensurePFSSession(ctx context.Context, dstRouteID string) error {
	if !n.hasE2E() || dstRouteID == n.cfg.NodeID {
		return nil
	}
	key, _ := n.sessionKeyForPeer(dstRouteID)
	if len(key) == 0 {
		return fmt.Errorf("unknown or unauthorized peer %s", dstRouteID)
	}
	if n.pfs == nil {
		return errors.New("pfs not initialized")
	}
	if n.pfs.hasActiveSession(dstRouteID) {
		return nil
	}

	waitCtx := ctx
	if waitCtx == nil {
		waitCtx = n.ctx
	}
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	if _, hasDeadline := waitCtx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		waitCtx, cancel = context.WithTimeout(waitCtx, 8*time.Second)
		defer cancel()
	}

	var nodeDone <-chan struct{}
	if n.ctx != nil {
		nodeDone = n.ctx.Done()
	}

	for attempt := 0; ; attempt++ {
		if n.pfs.hasActiveSession(dstRouteID) {
			return nil
		}
		n.pfsWaitMu.Lock()
		ch, ok := n.pfsWaiter[dstRouteID]
		if !ok {
			ch = make(chan struct{})
			n.pfsWaiter[dstRouteID] = ch
		}
		n.pfsWaitMu.Unlock()

		sendErrCh := make(chan error, 1)
		go func(att int) {
			sendErrCh <- n.initiateRekeyOnStripe(dstRouteID, att > 0, uint64(att))
		}(attempt)

		retryWait := 1200 * time.Millisecond
		select {
		case err := <-sendErrCh:
			if err != nil {
				// Route/send failed before leaving node; retry sooner.
				retryWait = 400 * time.Millisecond
			}
		case <-ch:
			continue
		case <-waitCtx.Done():
			return fmt.Errorf("pfs handshake timeout for %s: %w", dstRouteID, waitCtx.Err())
		case <-nodeDone:
			return n.ctx.Err()
		}

		retryTimer := time.NewTimer(retryWait)
		select {
		case <-ch:
			retryTimer.Stop()
		case <-retryTimer.C:
		case <-waitCtx.Done():
			retryTimer.Stop()
			return fmt.Errorf("pfs handshake timeout for %s: %w", dstRouteID, waitCtx.Err())
		case <-nodeDone:
			retryTimer.Stop()
			return n.ctx.Err()
		}
	}
}

func (n *Node) buildStaticOutboundPacket(dstRouteID string, env protocol.Envelope) (Packet, error) {
	pkt := Packet{
		PacketID: uuid.NewString()[:12],
		Src:      n.cfg.NodeID,
		Dst:      dstRouteID,
		Via:      []string{n.cfg.NodeID},
		TTL:      DefaultTTL,
	}
	if n.hasE2E() {
		raw, err := json.Marshal(env)
		if err != nil {
			return pkt, err
		}
		key, _ := n.sessionKeyForPeer(dstRouteID)
		if len(key) == 0 {
			return pkt, fmt.Errorf("unknown or unauthorized peer %s", dstRouteID)
		}
		enc, err := sealE2E(key, n.cfg.NodeID+":"+dstRouteID, raw)
		if err != nil {
			return pkt, err
		}
		pkt.EncPayload = enc
	} else {
		pkt.Envelope = env
	}
	return pkt, nil
}

func (n *Node) buildOutboundPacket(dstRouteID string, env protocol.Envelope) (Packet, error) {
	pkt := Packet{
		PacketID: uuid.NewString()[:12],
		Src:      n.cfg.NodeID,
		Dst:      dstRouteID,
		Via:      []string{n.cfg.NodeID},
		TTL:      DefaultTTL,
	}
	if n.hasE2E() {
		raw, err := json.Marshal(env)
		if err != nil {
			return pkt, err
		}
		key, _ := n.sessionKeyForPeer(dstRouteID)
		if len(key) == 0 {
			return pkt, fmt.Errorf("unknown or unauthorized peer %s", dstRouteID)
		}
		aad := n.cfg.NodeID + ":" + dstRouteID
		if n.pfs != nil {
			if kid, enc, ok := n.pfs.seal(dstRouteID, aad, raw); ok {
				pkt.KeyID = kid
				pkt.EncPayload = enc
				if n.pfs.needsRekey(dstRouteID) {
					go n.initiateRekey(dstRouteID, false)
				}
				return pkt, nil
			}
			if n.pfs.needsRekey(dstRouteID) {
				go n.initiateRekey(dstRouteID, false)
			}
		}
		return pkt, fmt.Errorf("pfs session not established for %s", dstRouteID)
	} else {
		pkt.Envelope = env
	}
	return pkt, nil
}

// OTAStageAndPush stages a signed release locally and broadcasts it to all own-UserKey peers.
func (n *Node) OTAStageAndPush(version string, artifacts map[string][]byte) (protocol.OTAManifest, error) {
	if n.ota == nil {
		return protocol.OTAManifest{}, errors.New("ota not initialized")
	}
	m, err := n.ota.StageLocalRelease(version, artifacts)
	if err != nil {
		return m, err
	}
	n.ota.BroadcastManifest()
	return m, nil
}

// OTAStatus returns the local node's OTA version and cache status.
func (n *Node) OTAStatus() protocol.OTAStatusResponse {
	if n.ota == nil {
		return protocol.OTAStatusResponse{CurrentVersion: BuildVersion}
	}
	return n.ota.Status()
}

// PFSKeyID returns the active PFS KeyID for the target peer (or empty if not yet established).
func (n *Node) PFSKeyID(targetNodeID string) string {
	if n.pfs == nil {
		return ""
	}
	return n.pfs.currentKeyID(n.resolveTargetRouteID(targetNodeID))
}

// ForceRekey initiates an immediate X25519 PFS rekey handshake with targetNodeID.
func (n *Node) ForceRekey(targetNodeID string) {
	if !n.hasE2E() || n.pfs == nil {
		return
	}
	n.initiateRekey(n.resolveTargetRouteID(targetNodeID), true)
}

func (n *Node) initiateRekey(dstRouteID string, force bool) {
	_ = n.initiateRekeyErr(dstRouteID, force)
}

func (n *Node) initiateRekeyErr(dstRouteID string, force bool) error {
	return n.initiateRekeyOnStripe(dstRouteID, force, 0)
}

func (n *Node) initiateRekeyOnStripe(dstRouteID string, force bool, stripeIdx uint64) error {
	if !n.hasE2E() || n.pfs == nil || n.ctx == nil || n.ctx.Err() != nil {
		return nil
	}
	rp, started, err := n.pfs.startInit(dstRouteID, force)
	if err != nil {
		return err
	}
	if !started {
		return nil
	}
	return n.sendRekeyPayloadOnStripe(dstRouteID, rp, stripeIdx)
}

func (n *Node) sendRekeyPayload(dstRouteID string, rp rekeyPayload) error {
	return n.sendRekeyPayloadOnStripe(dstRouteID, rp, 0)
}

func (n *Node) sendRekeyPayloadOnStripe(dstRouteID string, rp rekeyPayload, stripeIdx uint64) error {
	if n.ctx == nil || n.ctx.Err() != nil {
		return context.Canceled
	}
	raw, err := json.Marshal(rp)
	if err != nil {
		return err
	}
	env := protocol.Envelope{
		ID:     uuid.NewString()[:8],
		Type:   "event",
		Method: protocol.EventMeshRekey,
		Params: raw,
	}
	pkt, err := n.buildStaticOutboundPacket(dstRouteID, env)
	if err != nil {
		return err
	}
	if stripeIdx > 0 {
		if ferr := n.tryForwardAlternateRelay(pkt, stripeIdx); ferr == nil {
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
	defer cancel()
	return n.forwardPacket(ctx, pkt)
}

// Call invokes an RPC method on any Mesh peer (dstNodeID), automatically using a
// direct P2P link if available or routing transparently through any intermediate Mesh relay node.
func (n *Node) Call(ctx context.Context, dstNodeID, method string, params any, out any) ([]string, error) {
	if dstNodeID == "" {
		return nil, errors.New("target node_id is required")
	}
	dstRouteID := n.resolveTargetRouteID(dstNodeID)

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}

	reqID := uuid.NewString()
	respCh := make(chan Packet, 1)
	n.callMu.Lock()
	n.calls[reqID] = pendingCall{dstRouteID: dstRouteID, ch: respCh}
	n.callMu.Unlock()
	defer func() {
		n.callMu.Lock()
		delete(n.calls, reqID)
		n.callMu.Unlock()
	}()

	if err := n.ensurePFSSession(ctx, dstRouteID); err != nil {
		return nil, err
	}

	pkt, err := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
		ID:     reqID,
		Type:   "req",
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return nil, err
	}
	origKID := pkt.KeyID
	origGen := n.peerLinkGen(dstRouteID)
	routeCh := n.routeWaitCh()

	if err := n.forwardPacket(ctx, pkt); err != nil {
		return nil, err
	}

	var retryTick *time.Ticker
	var retryCh <-chan time.Time
	if origKID != "" && n.pfs != nil {
		retryTick = time.NewTicker(300 * time.Millisecond)
		retryCh = retryTick.C
		defer retryTick.Stop()
	}
	retried := false
	handoverRetries := 0
	fanoutAttempts := 0
	fanoutTimer := time.NewTimer(1200 * time.Millisecond)
	defer fanoutTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-fanoutTimer.C:
			if fanoutAttempts < 5 {
				fanoutAttempts++
				retryPkt, rerr := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
					ID:     reqID,
					Type:   "req",
					Method: method,
					Params: rawParams,
				})
				if rerr == nil {
					if ferr := n.tryForwardAlternateRelay(retryPkt, uint64(fanoutAttempts)); ferr != nil {
						_ = n.forwardPacket(ctx, retryPkt)
					}
				}
				fanoutTimer.Reset(1800 * time.Millisecond)
			}
		case <-routeCh:
			routeCh = n.routeWaitCh()
			curGen := n.peerLinkGen(dstRouteID)
			if curGen != origGen && handoverRetries < 2 {
				origGen = curGen
				handoverRetries++
				retryPkt, rerr := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
					ID:     reqID,
					Type:   "req",
					Method: method,
					Params: rawParams,
				})
				if rerr == nil {
					_ = n.forwardPacket(ctx, retryPkt)
				}
			}
		case <-retryCh:
			if retried {
				continue
			}
			curKID := n.pfs.currentKeyID(dstRouteID)
			if curKID != "" && curKID != origKID {
				retried = true
				retryTick.Stop()
				retryCh = nil
				retryPkt, rerr := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
					ID:     reqID,
					Type:   "req",
					Method: method,
					Params: rawParams,
				})
				if rerr != nil {
					return nil, rerr
				}
				if ferr := n.forwardPacket(ctx, retryPkt); ferr != nil {
					return nil, ferr
				}
			}
		case respPkt := <-respCh:
			if respPkt.Envelope.Error != "" {
				return respPkt.Via, errors.New(respPkt.Envelope.Error)
			}
			if out != nil && len(respPkt.Envelope.Result) > 0 {
				if err := json.Unmarshal(respPkt.Envelope.Result, out); err != nil {
					return respPkt.Via, fmt.Errorf("unmarshal mesh rpc result: %w", err)
				}
			}
			return respPkt.Via, nil
		}
	}
}

// SendEvent sends a one-way event (e.g. PTY input/resize or TCP data) to any Mesh peer across 1..N hops.
func (n *Node) SendEvent(ctx context.Context, dstNodeID, method string, params any) error {
	return n.SendEventStriped(ctx, dstNodeID, method, params, 0)
}

// SendEventStriped distributes chunks of a stream across up to K disjoint Mesh relay paths
// using stripeIdx, automatically failing over to healthy alternate relays if a link fails.
func (n *Node) SendEventStriped(ctx context.Context, dstNodeID, method string, params any, stripeIdx uint64) error {
	dstRouteID := n.resolveTargetRouteID(dstNodeID)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	if err := n.ensurePFSSession(ctx, dstRouteID); err != nil {
		return err
	}
	pkt, err := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
		Type:   "event",
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return err
	}
	if pkt.Dst == n.cfg.NodeID {
		n.deliverLocal(pkt)
		return nil
	}

	plan := n.resolveForwardPlan(pkt.Dst)
	if plan.stripeCount > 1 {
		fast := plan.links[:plan.stripeCount]
		start := int(stripeIdx % uint64(len(fast)))
		for off := 0; off < len(fast); off++ {
			cand := fast[(start+off)%len(fast)]
			if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
				return nil
			}
		}
		for _, cand := range plan.links[plan.stripeCount:] {
			if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
				return nil
			}
		}
	}
	return n.forwardPacket(ctx, pkt)
}

// SubscribeEvents registers a callback for incoming Mesh overlay events from a peer.
func (n *Node) SubscribeEvents(key string, fn func(Packet)) func() {
	n.eventMu.Lock()
	n.evSub[key] = fn
	n.eventMu.Unlock()
	return func() {
		n.eventMu.Lock()
		delete(n.evSub, key)
		n.eventMu.Unlock()
	}
}

func (n *Node) notifyRouteChange(remoteID string) {
	n.routeMu.Lock()
	if remoteID != "" {
		n.peerGen[remoteID]++
	}
	close(n.routeNotifyCh)
	n.routeNotifyCh = make(chan struct{})
	n.routeMu.Unlock()
}

func (n *Node) routeWaitCh() <-chan struct{} {
	n.routeMu.Lock()
	ch := n.routeNotifyCh
	n.routeMu.Unlock()
	return ch
}

func (n *Node) peerLinkGen(routeID string) uint64 {
	n.routeMu.Lock()
	gen := n.peerGen[routeID]
	n.routeMu.Unlock()
	return gen
}

func (n *Node) isKnownPeerForHandover(routeID string) bool {
	if routeID == "" || routeID == n.cfg.NodeID {
		return false
	}
	n.mu.RLock()
	_, inPeers := n.peers[routeID]
	_, inReal := n.routeToReal[routeID]
	n.mu.RUnlock()
	if inPeers || inReal {
		return true
	}
	return n.canDirectPeer(routeID)
}

func fnv32a(s string) uint32 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	var h uint32 = offset32
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= prime32
	}
	return h
}

func poolStartIndex(poolLen int, streamID string, stripeIdx uint64) int {
	if poolLen <= 1 {
		return 0
	}
	base := uint64(0)
	if streamID != "" {
		base = uint64(fnv32a(streamID))
	}
	if stripeIdx > 0 {
		// Stripe 2-chunk bursts (~128 KiB) across all underlay BBR TCP connections
		// so even a single stream aggregates the full pool and bypasses per-socket
		// head-of-line stalling under trans-Pacific packet loss.
		return int((base + ((stripeIdx - 1) / 2)) % uint64(poolLen))
	}
	return int(base % uint64(poolLen))
}

func (n *Node) nextPacketID() string {
	seq := n.pktSeq.Add(1)
	var buf [24]byte
	copy(buf[:len(n.bootID)], n.bootID)
	pos := len(n.bootID)
	buf[pos] = '-'
	pos++
	b := strconv.AppendUint(buf[:pos], seq, 36)
	return string(b)
}

func (n *Node) canSendBinaryPath(dstRouteID string) bool {
	if n.disableBinaryData.Load() {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	adj := n.buildAdjacencyLocked()
	weights := n.buildEdgeWeightsLocked()
	plan := findDisjointNextHopsWeighted(adj, weights, n.neighbors, n.cfg.NodeID, dstRouteID, 4)
	if len(plan.routes) == 0 {
		if direct := n.neighbors[dstRouteID]; direct != nil {
			return direct.binaryDataV1
		}
		return false
	}
	checkCount := plan.stripeCount
	if checkCount <= 0 {
		checkCount = 1
	}
	if checkCount > len(plan.routes) {
		checkCount = len(plan.routes)
	}
	for i := 0; i < checkCount; i++ {
		p := plan.routes[i].Path
		if len(p) < 2 {
			return false
		}
		if len(p) == 2 {
			direct := n.neighbors[dstRouteID]
			if direct == nil || !direct.binaryDataV1 {
				return false
			}
			continue
		}
		dstRec := n.peers[dstRouteID]
		if dstRec == nil || !dstRec.binaryDataV1 {
			return false
		}
		nextLink := n.neighbors[p[1]]
		if nextLink == nil || !nextLink.binaryDataV1 {
			return false
		}
		for _, mid := range p[1 : len(p)-1] {
			midRec := n.peers[mid]
			if midRec == nil || !midRec.binaryDataV1 {
				return false
			}
		}
	}
	return true
}

func (n *Node) sendPacketOnLink(link *neighborLink, pkt Packet, stripeIdx uint64) error {
	tunnels := link.activeTunnels()
	if len(tunnels) == 0 {
		return errors.New("neighbor has no active tunnels")
	}
	start := poolStartIndex(len(tunnels), pkt.streamID, stripeIdx)
	if pkt.isBinary {
		var (
			wire    []byte
			jsonPkt Packet
			builtW  bool
			builtJ  bool
			err     error
		)
		for off := 0; off < len(tunnels); off++ {
			tun := tunnels[(start+off)%len(tunnels)]
			if tun == nil || tun.RPC == nil {
				continue
			}
			if link.binaryDataV1 {
				if !builtW {
					var flags byte
					if pkt.encrypted {
						flags |= protocol.BinaryFlagEncrypted
					}
					if pkt.innerBinary {
						flags |= protocol.BinaryFlagInnerBinary
					}
					ttl := uint8(0)
					if pkt.TTL > 0 {
						if pkt.TTL > 255 {
							ttl = 255
						} else {
							ttl = uint8(pkt.TTL)
						}
					}
					wire, err = protocol.EncodeMeshBinaryFrame(protocol.BinaryMeshFrame{
						Flags:    flags,
						TTL:      ttl,
						Src:      pkt.Src,
						Dst:      pkt.Dst,
						KeyID:    pkt.KeyID,
						PacketID: pkt.PacketID,
						Via:      pkt.Via,
						Payload:  pkt.rawAEAD,
					})
					if err != nil {
						return err
					}
					builtW = true
				}
				if err := tun.RPC.SendBinary(wire); err == nil {
					return nil
				}
			} else if !pkt.innerBinary {
				if !builtJ {
					jsonPkt = pkt
					jsonPkt.EncPayload = base64.StdEncoding.EncodeToString(pkt.rawAEAD)
					builtJ = true
				}
				if err := tun.RPC.SendEvent(protocol.EventMeshPacket, jsonPkt); err == nil {
					return nil
				}
			} else {
				return fmt.Errorf("next hop %s does not support binary data-plane", link.nodeID)
			}
		}
		return fmt.Errorf("all %d pool tunnels to %s failed", len(tunnels), link.nodeID)
	}
	for off := 0; off < len(tunnels); off++ {
		tun := tunnels[(start+off)%len(tunnels)]
		if tun == nil || tun.RPC == nil {
			continue
		}
		if err := tun.RPC.SendEvent(protocol.EventMeshPacket, pkt); err == nil {
			return nil
		}
	}
	return fmt.Errorf("all %d pool tunnels to %s failed", len(tunnels), link.nodeID)
}

func (n *Node) tryForwardImmediate(pkt Packet, stripeIdx uint64) error {
	if pkt.Dst == n.cfg.NodeID {
		n.deliverLocal(pkt)
		return nil
	}
	plan := n.resolveForwardPlan(pkt.Dst)
	if len(plan.links) == 0 {
		return fmt.Errorf("no active mesh route from %s to %s", n.cfg.NodeID, pkt.Dst)
	}

	stripeN := plan.stripeCount
	if stripeN <= 0 || stripeN > len(plan.links) {
		stripeN = 1
	}
	fast := plan.links[:stripeN]
	if len(fast) > 1 && stripeIdx > 0 {
		start := int(stripeIdx % uint64(len(fast)))
		for off := 0; off < len(fast); off++ {
			cand := fast[(start+off)%len(fast)]
			if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
				return nil
			}
		}
		for _, cand := range plan.links[stripeN:] {
			if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
				return nil
			}
		}
		return fmt.Errorf("all mesh routes from %s to %s failed", n.cfg.NodeID, pkt.Dst)
	}

	for _, cand := range plan.links {
		if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no active mesh route from %s to %s", n.cfg.NodeID, pkt.Dst)
}

// tryForwardAlternateRelay sends a single packet over a non-direct relay path (if one
// exists), allowing Call and PFS retry attempts to route around a blackholed UDP link
// without duplicating packets onto healthy paths.
func (n *Node) tryForwardAlternateRelay(pkt Packet, stripeIdx uint64) error {
	if pkt.Dst == n.cfg.NodeID {
		n.deliverLocal(pkt)
		return nil
	}
	n.mu.RLock()
	directLink := n.neighbors[pkt.Dst]
	n.mu.RUnlock()
	plan := n.resolveForwardPlan(pkt.Dst)

	relays := make([]*neighborLink, 0, len(plan.links))
	for _, cand := range plan.links {
		if cand != nil && cand != directLink {
			relays = append(relays, cand)
		}
	}
	if len(relays) == 0 {
		return fmt.Errorf("no alternate relay path to %s", pkt.Dst)
	}
	start := 0
	if stripeIdx > 0 {
		start = int((stripeIdx - 1) % uint64(len(relays)))
	}
	for off := 0; off < len(relays); off++ {
		cand := relays[(start+off)%len(relays)]
		if err := n.sendPacketOnLink(cand, pkt, stripeIdx); err == nil {
			return nil
		}
	}
	return fmt.Errorf("all alternate relay paths to %s failed", pkt.Dst)
}

func (n *Node) tryForwardViaSpecificNeighbor(neighborID string, pkt Packet) error {
	if neighborID == "" {
		return errors.New("empty neighbor id")
	}
	n.mu.RLock()
	link := n.neighbors[neighborID]
	n.mu.RUnlock()
	if link == nil {
		return fmt.Errorf("neighbor %s unavailable", neighborID)
	}
	return n.sendPacketOnLink(link, pkt, 0)
}

func (n *Node) tryForwardBinaryWire(dstRouteID, streamID string, stripeIdx uint64, wire []byte) error {
	plan := n.resolveForwardPlan(dstRouteID)
	if len(plan.links) == 0 {
		return fmt.Errorf("no active mesh route from %s to %s", n.cfg.NodeID, dstRouteID)
	}

	tryLink := func(cand *neighborLink) bool {
		if cand == nil || !cand.binaryDataV1 {
			return false
		}
		tunnels := cand.activeTunnels()
		if len(tunnels) == 0 {
			return false
		}
		tStart := poolStartIndex(len(tunnels), streamID, stripeIdx)
		for toff := 0; toff < len(tunnels); toff++ {
			tun := tunnels[(tStart+toff)%len(tunnels)]
			if tun != nil && tun.RPC != nil {
				if err := tun.RPC.SendBinary(wire); err == nil {
					return true
				}
			}
		}
		return false
	}

	stripeN := plan.stripeCount
	if stripeN <= 0 || stripeN > len(plan.links) {
		stripeN = 1
	}
	fast := plan.links[:stripeN]
	start := 0
	if len(fast) > 1 && stripeIdx > 0 {
		start = int(stripeIdx % uint64(len(fast)))
	}
	for off := 0; off < len(fast); off++ {
		if tryLink(fast[(start+off)%len(fast)]) {
			return nil
		}
	}
	for _, backup := range plan.links[stripeN:] {
		if tryLink(backup) {
			return nil
		}
	}
	return fmt.Errorf("no active mesh route from %s to %s", n.cfg.NodeID, dstRouteID)
}

func (n *Node) sendBinaryDataPlane(
	ctx context.Context,
	dstRouteID, streamID string,
	stripeIdx uint64,
	subType byte,
	seq uint64,
	rawPayload []byte,
	errMsg string,
) error {
	if n.ctx == nil || n.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	dstRouteID = n.resolveTargetRouteID(dstRouteID)
	if dstRouteID == n.cfg.NodeID {
		return n.deliverDataPlaneSubType(n.cfg.NodeID, "all", subType, streamID, seq, rawPayload, errMsg)
	}

	if n.hasE2E() && n.pfs != nil && !n.pfs.hasActiveSession(dstRouteID) {
		pfsCtx := ctx
		var cancel context.CancelFunc
		if pfsCtx == nil {
			pfsCtx, cancel = context.WithTimeout(n.ctx, 2*time.Second)
		} else if _, hasDeadline := pfsCtx.Deadline(); !hasDeadline {
			pfsCtx, cancel = context.WithTimeout(pfsCtx, 2*time.Second)
		}
		err := n.ensurePFSSession(pfsCtx, dstRouteID)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			return err
		}
	}

	if n.canSendBinaryPath(dstRouteID) {
		bufPtr := binaryPlainPool.Get().(*[]byte)
		plain := (*bufPtr)[:0]
		switch subType {
		case protocol.BinarySubTCPData:
			plain = protocol.AppendBinaryTCPData(plain, streamID, seq, rawPayload)
		case protocol.BinarySubTCPAck:
			plain = protocol.AppendBinaryTCPAck(plain, streamID, seq)
		case protocol.BinarySubTCPClose:
			plain = protocol.AppendBinaryTCPClose(plain, streamID, seq, errMsg)
		case protocol.BinarySubMeshIP:
			plain = protocol.AppendBinaryMeshIP(plain, rawPayload)
		default:
			if cap(plain) <= 128*1024 {
				*bufPtr = plain[:0]
				binaryPlainPool.Put(bufPtr)
			}
			return fmt.Errorf("unknown binary data subtype: %#x", subType)
		}

		var (
			wire []byte
			err  error
		)
		pktID := n.nextPacketID()
		via := []string{n.cfg.NodeID}
		if n.hasE2E() {
			if n.pfs == nil {
				if cap(plain) <= 128*1024 {
					*bufPtr = plain[:0]
					binaryPlainPool.Put(bufPtr)
				}
				return fmt.Errorf("pfs not initialized")
			}
			aad := n.cfg.NodeID + ":" + dstRouteID
			_, sealedWire, ok := n.pfs.sealBinaryWithPrefix(dstRouteID, aad, plain, func(keyID string, payloadCap int) ([]byte, error) {
				hdr := protocol.BinaryMeshFrame{
					Flags:    protocol.BinaryFlagEncrypted | protocol.BinaryFlagInnerBinary,
					TTL:      DefaultTTL,
					Src:      n.cfg.NodeID,
					Dst:      dstRouteID,
					KeyID:    keyID,
					PacketID: pktID,
					Via:      via,
				}
				out := make([]byte, 0, protocol.MeshBinaryHeaderLen(hdr)+payloadCap)
				return protocol.AppendMeshBinaryHeader(out, hdr)
			})
			if cap(plain) <= 128*1024 {
				*bufPtr = plain[:0]
				binaryPlainPool.Put(bufPtr)
			}
			if !ok {
				if n.pfs.needsRekey(dstRouteID) {
					go n.initiateRekey(dstRouteID, false)
				}
				return fmt.Errorf("pfs session not established for %s", dstRouteID)
			}
			if n.pfs.needsRekey(dstRouteID) {
				go n.initiateRekey(dstRouteID, false)
			}
			wire = sealedWire
		} else {
			wire, err = protocol.EncodeMeshBinaryFrame(protocol.BinaryMeshFrame{
				Flags:    protocol.BinaryFlagInnerBinary,
				TTL:      DefaultTTL,
				Src:      n.cfg.NodeID,
				Dst:      dstRouteID,
				PacketID: pktID,
				Via:      via,
				Payload:  plain,
			})
			if cap(plain) <= 128*1024 {
				*bufPtr = plain[:0]
				binaryPlainPool.Put(bufPtr)
			}
			if err != nil {
				return err
			}
		}
		return n.tryForwardBinaryWire(dstRouteID, streamID, stripeIdx, wire)
	}

	// Legacy JSON EventMeshPacket fallback for unupgraded peers or relay hops.
	var (
		method string
		params any
	)
	switch subType {
	case protocol.BinarySubTCPData:
		method = protocol.EventTCPData
		params = protocol.TCPDataEvent{
			StreamID:   streamID,
			Seq:        seq,
			DataBase64: base64.StdEncoding.EncodeToString(rawPayload),
		}
	case protocol.BinarySubTCPAck:
		method = protocol.EventTCPAck
		params = protocol.TCPAckEvent{
			StreamID: streamID,
			AckSeq:   seq,
		}
	case protocol.BinarySubTCPClose:
		method = protocol.EventTCPClose
		params = protocol.TCPCloseEvent{
			StreamID: streamID,
			FinalSeq: seq,
			Error:    errMsg,
		}
	case protocol.BinarySubMeshIP:
		method = protocol.EventMeshIP
		params = protocol.IPPacketEvent{
			DataBase64: base64.StdEncoding.EncodeToString(rawPayload),
		}
	default:
		return fmt.Errorf("unknown binary data subtype: %#x", subType)
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	pkt, err := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
		Type:   "event",
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return err
	}
	pkt.streamID = streamID
	return n.tryForwardImmediate(pkt, stripeIdx)
}

func (n *Node) sendTCPDataFast(dstRouteID, streamID string, seq uint64, raw []byte) error {
	return n.sendBinaryDataPlane(nil, dstRouteID, streamID, seq, protocol.BinarySubTCPData, seq, raw, "")
}

func (n *Node) sendTCPDataFastStripe(dstRouteID, streamID string, seq, stripeIdx uint64, raw []byte) error {
	return n.sendBinaryDataPlane(nil, dstRouteID, streamID, stripeIdx, protocol.BinarySubTCPData, seq, raw, "")
}

func (n *Node) sendTCPAckFast(dstRouteID, streamID string, ackSeq uint64) error {
	return n.sendBinaryDataPlane(nil, dstRouteID, streamID, n.pktSeq.Load()+1, protocol.BinarySubTCPAck, ackSeq, nil, "")
}

func (n *Node) sendTCPCloseFast(dstRouteID, streamID string, finalSeq uint64, errMsg string) error {
	return n.sendBinaryDataPlane(nil, dstRouteID, streamID, 0, protocol.BinarySubTCPClose, finalSeq, nil, errMsg)
}

func (n *Node) sendTCPEventFast(dstRouteID, method string, params any, stripeIdx uint64) error {
	if n.ctx == nil || n.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	dstRouteID = n.resolveTargetRouteID(dstRouteID)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	if n.hasE2E() && n.pfs != nil && !n.pfs.hasActiveSession(dstRouteID) {
		pfsCtx, cancel := context.WithTimeout(n.ctx, 2*time.Second)
		err := n.ensurePFSSession(pfsCtx, dstRouteID)
		cancel()
		if err != nil {
			return err
		}
	}
	pkt, err := n.buildOutboundPacket(dstRouteID, protocol.Envelope{
		Type:   "event",
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return err
	}
	return n.tryForwardImmediate(pkt, stripeIdx)
}

func (n *Node) triggerHandoverReconnect(dstRouteID string) {
	if n.ctx == nil || n.ctx.Err() != nil {
		return
	}
	now := time.Now()
	n.mu.Lock()
	if now.Sub(n.reverseDialAt[dstRouteID]) < 2*time.Second {
		n.mu.Unlock()
		return
	}
	n.reverseDialAt[dstRouteID] = now
	noNeighbors := len(n.neighbors) == 0
	n.mu.Unlock()

	if n.canDirectPeer(dstRouteID) {
		go func() {
			dCtx, cancel := context.WithTimeout(n.ctx, 8*time.Second)
			defer cancel()
			_ = n.DialNeighbor(dCtx, dstRouteID)
		}()
	}
	if noNeighbors {
		if seeds := n.collectSeedAddresses(); len(seeds) > 0 {
			n.dialSeedAddresses(seeds)
		}
	}
}

func (n *Node) registerClientTCPStream(s *meshTCPStream) {
	n.tcpMu.Lock()
	n.clientStreams[s.streamID] = s
	n.tcpMu.Unlock()
}

func (n *Node) unregisterClientTCPStream(streamID string) {
	n.tcpMu.Lock()
	delete(n.clientStreams, streamID)
	n.tcpMu.Unlock()
}

func (n *Node) getClientTCPStream(streamID string) *meshTCPStream {
	n.tcpMu.Lock()
	cs := n.clientStreams[streamID]
	n.tcpMu.Unlock()
	return cs
}

func (n *Node) getTCPManagerIfExists(remoteSrc string) *meshTCPManager {
	n.tcpMu.Lock()
	tm := n.tcpMgrs[remoteSrc]
	n.tcpMu.Unlock()
	return tm
}

func (n *Node) replayActiveTCPStreamsForPeer(remoteID string) {
	if remoteID == "" || n.ctx == nil || n.ctx.Err() != nil {
		return
	}
	n.tcpReplayMu.Lock()
	if n.tcpReplaying[remoteID] {
		n.tcpReplayPending[remoteID] = true
		n.tcpReplayMu.Unlock()
		return
	}
	n.tcpReplaying[remoteID] = true
	delete(n.tcpReplayPending, remoteID)
	n.tcpReplayMu.Unlock()

	for {
		n.runTCPReplayPass(remoteID)

		n.tcpReplayMu.Lock()
		if n.tcpReplayPending[remoteID] && n.ctx != nil && n.ctx.Err() == nil {
			delete(n.tcpReplayPending, remoteID)
			n.tcpReplayMu.Unlock()
			continue
		}
		delete(n.tcpReplaying, remoteID)
		n.tcpReplayMu.Unlock()
		return
	}
}

func (n *Node) runTCPReplayPass(remoteID string) {
	if remoteID == "" || n.ctx == nil || n.ctx.Err() != nil {
		return
	}

	// Collect matching client streams & server managers without holding tcpMu during I/O.
	n.mu.RLock()
	singleNeighbor := len(n.neighbors) <= 1
	n.mu.RUnlock()

	n.tcpMu.Lock()
	var cStreams []*meshTCPStream
	for _, cs := range n.clientStreams {
		if cs.dstRouteID == remoteID || singleNeighbor {
			cStreams = append(cStreams, cs)
		}
	}
	var srvTargets []struct {
		peer string
		mgr  *meshTCPManager
	}
	if tm, ok := n.tcpMgrs[remoteID]; ok && tm != nil {
		srvTargets = append(srvTargets, struct {
			peer string
			mgr  *meshTCPManager
		}{peer: remoteID, mgr: tm})
	} else if singleNeighbor {
		for peer, tm := range n.tcpMgrs {
			if tm != nil {
				srvTargets = append(srvTargets, struct {
					peer string
					mgr  *meshTCPManager
				}{peer: peer, mgr: tm})
			}
		}
	}
	n.tcpMu.Unlock()

	if len(cStreams) == 0 && len(srvTargets) == 0 {
		return
	}

	if n.hasE2E() && n.pfs != nil {
		pfsCtx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
		_ = n.ensurePFSSession(pfsCtx, remoteID)
		cancel()
	}

	for _, cs := range cStreams {
		if n.ctx.Err() != nil {
			return
		}
		cs.replayOnReconnect()
	}
	for _, st := range srvTargets {
		if n.ctx.Err() != nil {
			return
		}
		peerID := st.peer
		st.mgr.ReplayAll(
			func(streamID string, ackSeq uint64) {
				_ = n.sendTCPAckFast(peerID, streamID, ackSeq)
			},
			func(streamID string, seq uint64, data []byte) error {
				return n.sendTCPDataFast(peerID, streamID, seq, data)
			},
			func(streamID string, finalSeq uint64, errMsg string) {
				_ = n.sendTCPCloseFast(peerID, streamID, finalSeq, errMsg)
			},
		)
	}
}

func (n *Node) forwardPacket(ctx context.Context, pkt Packet) error {
	if ctx == nil {
		ctx = n.ctx
		if ctx == nil {
			ctx = context.Background()
		}
	}
	if err := n.tryForwardImmediate(pkt, 0); err == nil {
		return nil
	}

	// If Dst is a known peer (e.g. mobile Wi-Fi <-> 5G handover blackout window),
	// wait up to min(ctx deadline, 10s) for a replacement route/tunnel to come online
	// while triggering non-blocking reconnection.
	if n.isKnownPeerForHandover(pkt.Dst) {
		waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		n.triggerHandoverReconnect(pkt.Dst)

		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			waitCh := n.routeWaitCh()
			if err := n.tryForwardImmediate(pkt, 0); err == nil {
				return nil
			}
			select {
			case <-waitCh:
			case <-tick.C:
				n.triggerHandoverReconnect(pkt.Dst)
			case <-waitCtx.Done():
				return fmt.Errorf("no mesh route from %s to %s (direct unavailable and no relay path found)", n.cfg.NodeID, pkt.Dst)
			}
		}
	}

	return fmt.Errorf("no mesh route from %s to %s (direct unavailable and no relay path found)", n.cfg.NodeID, pkt.Dst)
}

func (n *Node) markRelayPacketSeen(pktID string) bool {
	if pktID == "" {
		return true
	}
	now := time.Now()
	n.relaySeenMu.Lock()
	defer n.relaySeenMu.Unlock()
	if len(n.relaySeen) > 2048 {
		for k, ts := range n.relaySeen {
			if now.Sub(ts) > 60*time.Second {
				delete(n.relaySeen, k)
			}
		}
	}
	if ts, ok := n.relaySeen[pktID]; ok && now.Sub(ts) < 60*time.Second {
		return false
	}
	n.relaySeen[pktID] = now
	return true
}

func (n *Node) handleLinkEvent(fromNeighbor string, ev protocol.Envelope) {
	switch ev.Method {
	case protocol.EventMeshTopology:
		var upd TopologyUpdate
		if json.Unmarshal(ev.Params, &upd) == nil && upd.FromNode != "" && upd.FromNode != n.cfg.NodeID {
			shouldExpandPool := false
			n.mu.Lock()
			n.recordPeerMetaWithHiddenLocked(upd.FromNode, upd.OS, upd.Arch, upd.IsAdmin, upd.CanRelay, upd.Hidden, upd.EncMeta, upd.Neighbors)
			if rec, ok := n.peers[upd.FromNode]; ok {
				rec.directUpdatedAt = time.Now()
				rec.binaryDataV1 = upd.BinaryDataV1
				if upd.MaxTCPPool > 0 {
					rec.maxTCPPool = upd.MaxTCPPool
				}
				if len(upd.NeighborRTTs) > 0 {
					nbrSet := make(map[string]struct{}, len(upd.Neighbors))
					for _, nb := range upd.Neighbors {
						if nb != "" {
							nbrSet[nb] = struct{}{}
						}
					}
					rtts := make(map[string]int, len(upd.NeighborRTTs))
					for nb, ms := range upd.NeighborRTTs {
						if _, active := nbrSet[nb]; active && nb != "" && clampEdgeRTTMS(ms) > 0 {
							rtts[nb] = clampEdgeRTTMS(ms)
						}
					}
					if len(rtts) > 0 {
						rec.neighborRTTs = rtts
					} else {
						rec.neighborRTTs = nil
					}
				} else {
					rec.neighborRTTs = nil
				}
			}
			// Compute peers actually reachable from upd.FromNode in this topology update
			// so orphaned zombie entries gossiped by older peers are dropped on sight.
			reachableInUpd := make(map[string]struct{}, len(upd.Neighbors)+4)
			queue := make([]string, 0, len(upd.Neighbors)+4)
			for _, nb := range upd.Neighbors {
				if nb != "" && nb != n.cfg.NodeID && nb != upd.FromNode {
					if _, seen := reachableInUpd[nb]; !seen {
						reachableInUpd[nb] = struct{}{}
						queue = append(queue, nb)
					}
				}
			}
			for len(queue) > 0 {
				cur := queue[0]
				queue = queue[1:]
				for _, nb := range upd.Known[cur] {
					if nb != "" && nb != n.cfg.NodeID && nb != upd.FromNode {
						if _, seen := reachableInUpd[nb]; !seen {
							reachableInUpd[nb] = struct{}{}
							queue = append(queue, nb)
						}
					}
				}
			}

			for id, nbrs := range upd.Known {
				if id == "" || id == n.cfg.NodeID || id == upd.FromNode {
					continue
				}
				if _, ok := reachableInUpd[id]; !ok {
					continue
				}
				encMeta := upd.KnownMeta[id]
				if existing, ok := n.peers[id]; !ok {
					n.recordPeerMetaLocked(id, "", "", false, true, encMeta, nbrs)
				} else {
					if len(nbrs) > 0 && (len(existing.neighbors) == 0 || len(nbrs) > len(existing.neighbors) || time.Since(existing.directUpdatedAt) > 2*time.Second) {
						existing.neighbors = append([]string(nil), nbrs...)
					}
					if encMeta != "" {
						n.recordPeerMetaWithHiddenLocked(id, "", "", false, existing.canRelay, existing.hidden, encMeta, nil)
					}
				}
			}
			for id, rttMap := range upd.KnownRTTs {
				if id == "" || id == n.cfg.NodeID || id == upd.FromNode || len(rttMap) == 0 {
					continue
				}
				if _, ok := reachableInUpd[id]; !ok {
					continue
				}
				if existing, ok := n.peers[id]; ok {
					if len(existing.neighborRTTs) == 0 || time.Since(existing.directUpdatedAt) > 2*time.Second {
						rtts := make(map[string]int, len(rttMap))
						for nb, ms := range rttMap {
							if nb != "" && clampEdgeRTTMS(ms) > 0 {
								rtts[nb] = clampEdgeRTTMS(ms)
							}
						}
						if len(rtts) > 0 {
							existing.neighborRTTs = rtts
						}
					}
				}
			}
			for id, encMeta := range upd.KnownMeta {
				if id == "" || id == n.cfg.NodeID || id == upd.FromNode || encMeta == "" {
					continue
				}
				if _, ok := reachableInUpd[id]; !ok {
					continue
				}
				hidden := false
				if existing, ok := n.peers[id]; ok {
					hidden = existing.hidden
				}
				n.recordPeerMetaWithHiddenLocked(id, "", "", false, true, hidden, encMeta, nil)
			}
			for id, supported := range upd.KnownBinaryV1 {
				if id == "" || id == n.cfg.NodeID || id == upd.FromNode {
					continue
				}
				if _, ok := reachableInUpd[id]; !ok {
					continue
				}
				if pRec, ok := n.peers[id]; ok {
					pRec.binaryDataV1 = supported
				} else if supported {
					n.recordPeerMetaLocked(id, "", "", false, true, "", nil)
					if pRec, ok := n.peers[id]; ok {
						pRec.binaryDataV1 = true
					}
				}
			}
			if cur := n.neighbors[upd.FromNode]; cur != nil {
				if cur.binaryDataV1 != upd.BinaryDataV1 {
					updated := *cur
					updated.binaryDataV1 = upd.BinaryDataV1
					n.neighbors[upd.FromNode] = &updated
				}
				if (upd.BinaryDataV1 || upd.MaxTCPPool > 1) && cur.outboundTCPAddr != "" && len(cur.pool) < n.targetTCPPoolSizeLocked(upd.FromNode) {
					shouldExpandPool = true
				}
			}
			n.invalidateRouteCacheLocked()
			n.mu.Unlock()
			if shouldExpandPool {
				go n.maybeExpandTCPPool(upd.FromNode)
			}
			if n.hasE2E() && n.pfs != nil && !n.pfs.hasActiveSession(upd.FromNode) {
				n.mu.RLock()
				_, isNeighbor := n.neighbors[upd.FromNode]
				n.mu.RUnlock()
				if isNeighbor {
					if key, _ := n.sessionKeyForPeer(upd.FromNode); len(key) > 0 {
						go n.initiateRekey(upd.FromNode, false)
					}
				}
			}
			if n.ota != nil {
				go n.ota.MaybePushToPeer(upd.FromNode)
			}
		}

	case protocol.EventMeshPacket:
		var pkt Packet
		if err := json.Unmarshal(ev.Params, &pkt); err != nil {
			log.Printf("[mesh:%s] drop EventMeshPacket unmarshal err: %v", n.cfg.NodeID, err)
			return
		}
		if pkt.Src == "" || pkt.Src == n.cfg.NodeID {
			return
		}
		if pkt.Dst == n.cfg.NodeID {
			pkt.Via = append(pkt.Via, n.cfg.NodeID)
			n.deliverLocal(pkt)
			return
		}
		// Relay forwarding!
		if !n.cfg.CanRelay || pkt.TTL <= 0 {
			return
		}
		if !n.markRelayPacketSeen(pkt.PacketID) {
			return
		}
		for _, visited := range pkt.Via {
			if visited == n.cfg.NodeID {
				return // loop detected; drop cleanly
			}
		}
		pkt.TTL--
		if !n.cfg.HideRelay {
			pkt.Via = append(pkt.Via, n.cfg.NodeID)
		}
		n.enqueueRelayPacket(pkt)

	case protocol.EventMeshPing:
		var ping linkPingPayload
		if json.Unmarshal(ev.Params, &ping) == nil && fromNeighbor != "" {
			n.mu.RLock()
			link := n.neighbors[fromNeighbor]
			var rpc *protocol.RPCChannel
			if link != nil && link.tunnel != nil {
				rpc = link.tunnel.RPC
			}
			n.mu.RUnlock()
			if rpc != nil {
				go func(c *protocol.RPCChannel, p linkPingPayload) {
					_ = c.SendEvent(protocol.EventMeshPong, p)
				}(rpc, ping)
			}
		}

	case protocol.EventMeshPong:
		var pong linkPingPayload
		if json.Unmarshal(ev.Params, &pong) == nil && fromNeighbor != "" && pong.SentNS > 0 {
			elapsed := time.Since(n.bootAt) - time.Duration(pong.SentNS)
			if elapsed >= 0 && elapsed < 30*time.Second {
				n.recordNeighborRTT(fromNeighbor, elapsed)
			}
		}

	case protocol.EventMeshSignal:
		var env InBandSignalEnvelope
		if err := json.Unmarshal(ev.Params, &env); err != nil {
			return
		}
		if !n.markInBandSeen(env.Msg) {
			return
		}
		n.handleSignalMessage(env.Msg)
		if env.TTL > 1 {
			n.floodInBandSignal(env.Msg, env.TTL-1, fromNeighbor)
		}
	}
}

func (n *Node) handleBinaryFrame(_ string, frame []byte) {
	bf, err := protocol.DecodeMeshBinaryFrame(frame)
	if err != nil {
		log.Printf("[mesh:%s] drop malformed binary frame: %v", n.cfg.NodeID, err)
		return
	}
	if bf.Src == "" || bf.Src == n.cfg.NodeID {
		return
	}
	if bf.Dst == n.cfg.NodeID {
		n.deliverBinaryLocal(bf)
		return
	}
	if !n.cfg.CanRelay || bf.TTL == 0 {
		return
	}
	if !n.markRelayPacketSeen(bf.PacketID) {
		return
	}
	for _, visited := range bf.Via {
		if visited == n.cfg.NodeID {
			return
		}
	}
	via := make([]string, len(bf.Via), len(bf.Via)+1)
	copy(via, bf.Via)
	if !n.cfg.HideRelay {
		via = append(via, n.cfg.NodeID)
	}
	pkt := Packet{
		PacketID:    bf.PacketID,
		Src:         bf.Src,
		Dst:         bf.Dst,
		Via:         via,
		TTL:         int(bf.TTL) - 1,
		KeyID:       bf.KeyID,
		rawAEAD:     append([]byte(nil), bf.Payload...),
		isBinary:    true,
		innerBinary: (bf.Flags & protocol.BinaryFlagInnerBinary) != 0,
		encrypted:   (bf.Flags & protocol.BinaryFlagEncrypted) != 0,
	}
	n.enqueueRelayPacket(pkt)
}

func approxPacketBytes(pkt Packet) int {
	if pkt.isBinary {
		n := len(pkt.rawAEAD) + 128
		if n < 256 {
			return 256
		}
		return n
	}
	n := len(pkt.EncPayload) + len(pkt.Envelope.Params) + 128
	if n < 256 {
		return 256
	}
	return n
}

func (n *Node) enqueueRelayPacket(pkt Packet) {
	ch := n.relayCh
	if n.ownRelayCh != nil && n.isOwnPeer(pkt.Src) {
		ch = n.ownRelayCh
	}
	if ch == nil {
		return
	}
	select {
	case ch <- pkt:
	default:
		t := time.NewTimer(150 * time.Millisecond)
		select {
		case ch <- pkt:
			t.Stop()
		case <-t.C:
			log.Printf("[mesh:%s] relay queue full, dropping %s -> %s", n.cfg.NodeID, pkt.Src, pkt.Dst)
		case <-n.doneCh():
			t.Stop()
		}
	}
}

func (n *Node) ownRelayLoop() {
	for {
		select {
		case <-n.doneCh():
			return
		case fwd := <-n.ownRelayCh:
			ctx, cancel := context.WithTimeout(n.ctx, 12*time.Second)
			if err := n.forwardPacket(ctx, fwd); err != nil {
				log.Printf("[mesh:%s] own relay %s -> %s failed: %v", n.cfg.NodeID, fwd.Src, fwd.Dst, err)
			} else {
				n.relayQuota.RecordRelayed()
			}
			cancel()
		}
	}
}

func (n *Node) relayLoop() {
	for {
		select {
		case <-n.doneCh():
			return
		case fwd := <-n.relayCh:
			allowed, wait := n.relayQuota.AllowAndReserve(fwd.Src+"->"+fwd.Dst, approxPacketBytes(fwd), n.isOwnPeer(fwd.Src))
			if !allowed {
				continue
			}
			if wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-n.ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			ctx, cancel := context.WithTimeout(n.ctx, 12*time.Second)
			if err := n.forwardPacket(ctx, fwd); err != nil {
				log.Printf("[mesh:%s] relay %s -> %s failed: %v", n.cfg.NodeID, fwd.Src, fwd.Dst, err)
			} else {
				n.relayQuota.RecordRelayed()
			}
			cancel()
		}
	}
}

type tcpQueuedWriteBatch struct {
	chunks     [][]byte
	ackSeq     uint64
	delivered  int
	closeAfter bool
}

type managedMeshTCPConn struct {
	id                 string
	conn               net.Conn
	writeMu            sync.Mutex
	reorder            *tunnel.ReorderBuffer
	txWin              *tcpSendWindow
	ackTracker         *tcpAckTracker
	remoteClosePending bool
	writeQueue         []tcpQueuedWriteBatch
	writeQueueBytes    int
	writingNow         bool
	writeWakeCh        chan struct{}
	writeStopCh        chan struct{}
	writeStopOnce      sync.Once

	stateMu  sync.Mutex
	readDone bool
	finalSeq uint64
}

func (mc *managedMeshTCPConn) notifyWrite() {
	select {
	case mc.writeWakeCh <- struct{}{}:
	default:
	}
}

func (mc *managedMeshTCPConn) stopWriteQueue() {
	mc.writeStopOnce.Do(func() {
		if mc.writeStopCh != nil {
			close(mc.writeStopCh)
		}
	})
}

type meshTCPManager struct {
	ctx           context.Context
	mu            sync.Mutex
	conns         map[string]*managedMeshTCPConn
	onData        func(streamID string, seq, stripeOffset uint64, data []byte) error
	onAck         func(streamID string, ackSeq uint64)
	onClose       func(streamID string, finalSeq uint64, errMsg string)
	winSizeFn     func() int
	baseRTOFn     func() time.Duration
	resolver      *net.Resolver
	desktopDialFn func() net.Conn
}

func newMeshTCPManager(
	ctx context.Context,
	onData func(string, uint64, uint64, []byte) error,
	onAck func(string, uint64),
	onClose func(string, uint64, string),
	winSizeFn func() int,
	baseRTOFn func() time.Duration,
	resolver *net.Resolver,
) *meshTCPManager {
	if ctx == nil {
		ctx = context.Background()
	}
	return &meshTCPManager{
		ctx:       ctx,
		conns:     make(map[string]*managedMeshTCPConn),
		onData:    onData,
		onAck:     onAck,
		onClose:   onClose,
		winSizeFn: winSizeFn,
		baseRTOFn: baseRTOFn,
		resolver:  resolver,
	}
}

func (m *meshTCPManager) DialWithOptions(ctx context.Context, req protocol.TCPDialRequest, publicOnly bool) (protocol.TCPDialResponse, error) {
	if req.Address == "" {
		return protocol.TCPDialResponse{}, errors.New("address is required")
	}
	var (
		conn net.Conn
		err  error
	)
	if isSpeedtestAddress(req.Address) {
		conn, err = newSpeedtestVirtualConn(req.Address)
		if err != nil {
			return protocol.TCPDialResponse{}, err
		}
	} else if isStreamFileWriteAddress(req.Address) {
		if publicOnly {
			return protocol.TCPDialResponse{}, errors.New("permission denied: stream file write requires full device trust")
		}
		conn = newStreamFileWriteConn()
	} else if isStreamFileReadAddress(req.Address) {
		if publicOnly {
			return protocol.TCPDialResponse{}, errors.New("permission denied: stream file read requires full device trust")
		}
		conn = newStreamFileReadConn()
	} else if isDesktopStreamAddress(req.Address) {
		if publicOnly || m.desktopDialFn == nil {
			return protocol.TCPDialResponse{}, errors.New("permission denied: desktop video stream requires full device trust")
		}
		conn = m.desktopDialFn()
	} else {
		if publicOnly {
			if err := validateDialAddressSyntax(req.Address); err != nil {
				return protocol.TCPDialResponse{}, fmt.Errorf("permission denied: %w", err)
			}
		}
		timeout := time.Duration(req.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		d := &net.Dialer{
			Timeout:  timeout,
			Resolver: m.resolver,
		}
		if publicOnly {
			d.Control = publicOnlyDialControl
		}
		if ctx == nil {
			ctx = context.Background()
		}
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		conn, err = d.DialContext(dialCtx, "tcp", req.Address)
		if err != nil {
			if publicOnly {
				return protocol.TCPDialResponse{}, fmt.Errorf("permission denied: remote dial %s: %w", req.Address, err)
			}
			return protocol.TCPDialResponse{}, fmt.Errorf("remote dial %s: %w", req.Address, err)
		}
	}

	id := strings.TrimSpace(req.StreamID)
	if id == "" || len(id) > 36 {
		id = uuid.NewString()[:12]
	}
	m.mu.Lock()
	if _, dup := m.conns[id]; dup {
		id = uuid.NewString()[:12]
	}
	m.mu.Unlock()
	winBytes := tcpStreamWindowMaxBytes
	if m.winSizeFn != nil {
		if w := m.winSizeFn(); w > 0 {
			winBytes = w
		}
	}
	mc := &managedMeshTCPConn{
		id:          id,
		conn:        conn,
		reorder:     tunnel.NewReorderBuffer(),
		txWin:       newTCPSendWindow(winBytes),
		writeWakeCh: make(chan struct{}, 1),
		writeStopCh: make(chan struct{}),
	}
	mc.ackTracker = newTCPAckTracker(func(ackSeq uint64) {
		if m.onAck != nil {
			m.onAck(id, ackSeq)
		}
	})
	m.mu.Lock()
	m.conns[id] = mc
	m.mu.Unlock()

	go m.pumpWrite(mc)
	go m.pumpRead(mc)
	go m.retransmitWatchdog(mc)

	return protocol.TCPDialResponse{
		StreamID:   id,
		RemoteAddr: conn.RemoteAddr().String(),
	}, nil
}

func (m *meshTCPManager) pumpWrite(mc *managedMeshTCPConn) {
	for {
		mc.writeMu.Lock()
		if len(mc.writeQueue) == 0 {
			mc.writingNow = false
			mc.writeMu.Unlock()
			select {
			case <-mc.writeStopCh:
				return
			case <-m.ctx.Done():
				return
			case <-mc.writeWakeCh:
				continue
			}
		}
		batch := mc.writeQueue[0]
		if len(mc.writeQueue) == 1 {
			mc.writeQueue = nil
		} else {
			mc.writeQueue = mc.writeQueue[1:]
		}
		for _, ch := range batch.chunks {
			mc.writeQueueBytes -= len(ch)
		}
		if mc.writeQueueBytes < 0 {
			mc.writeQueueBytes = 0
		}
		mc.writingNow = true
		mc.writeMu.Unlock()

		var writeFailed bool
		for _, ch := range batch.chunks {
			if _, werr := mc.conn.Write(ch); werr != nil {
				writeFailed = true
				break
			}
		}
		if writeFailed {
			mc.writeMu.Lock()
			mc.writingNow = false
			mc.writeMu.Unlock()
			m.removeIfMatch(mc.id, mc)
			return
		}
		if batch.delivered > 0 && batch.ackSeq > 0 && mc.ackTracker != nil {
			mc.ackTracker.OnDelivered(batch.ackSeq, batch.delivered)
		}
		if batch.closeAfter {
			mc.writeMu.Lock()
			mc.writingNow = false
			mc.writeMu.Unlock()
			m.removeIfMatch(mc.id, mc)
			return
		}
	}
}

func (m *meshTCPManager) baseRTO() time.Duration {
	if m.baseRTOFn != nil {
		if d := m.baseRTOFn(); d > 0 {
			return d
		}
	}
	return 6 * time.Second
}

func (m *meshTCPManager) retransmitWatchdog(mc *managedMeshTCPConn) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	lastReplay := time.Time{}
	lastAckSeen := uint64(0)
	var replayAttempt uint64
	rto := m.baseRTO()
	for {
		select {
		case <-mc.txWin.ClosedCh():
			return
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			curAck := mc.txWin.AckedSeq()
			if curAck > lastAckSeen {
				lastAckSeen = curAck
				rto = m.baseRTO()
			}
			age := mc.txWin.OldestUnackedAge()
			if age >= rto && (lastReplay.IsZero() || time.Since(lastReplay) >= rto) {
				lastReplay = time.Now()
				replayAttempt++
				if rto < 24*time.Second {
					rto *= 2
				}
				mc.writeMu.Lock()
				ackSeq := mc.reorder.AckedSeq()
				mc.writeMu.Unlock()
				if m.onAck != nil {
					m.onAck(mc.id, ackSeq)
				}
				chunks, hasClose, finalSeq, closeErr := mc.txWin.SnapshotForReplay()
				if len(chunks) > 16 {
					chunks = chunks[:16]
				}
				for _, ch := range chunks {
					if m.onData != nil {
						if err := m.onData(mc.id, ch.seq, replayAttempt, ch.data); err != nil {
							break
						}
					}
				}
				if len(chunks) == 0 && hasClose && m.onClose != nil {
					m.onClose(mc.id, finalSeq, closeErr)
				}
			}
		}
	}
}

func (m *meshTCPManager) pumpRead(mc *managedMeshTCPConn) {
	bufPtr := meshTCPReadBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer meshTCPReadBufPool.Put(bufPtr)

	var closeErr string
	var seq uint64
	for {
		n, err := mc.conn.Read(buf)
		if n > 0 {
			seq++
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if aerr := mc.txWin.Append(m.ctx, seq, chunk); aerr != nil {
				closeErr = aerr.Error()
				break
			}
			if m.onData != nil {
				// Best-effort send; if the peer tunnel is mid-handover, keep chunk safely in
				// mc.txWin so registerNeighbor replays it without dropping or killing the stream.
				_ = m.onData(mc.id, seq, 0, chunk)
			}
		}
		if err != nil {
			closeErr = err.Error()
			break
		}
	}
	_ = mc.conn.Close()
	mc.txWin.MarkPendingClose(seq, closeErr)
	mc.stateMu.Lock()
	mc.readDone = true
	mc.finalSeq = seq
	mc.stateMu.Unlock()

	if m.onClose != nil {
		m.onClose(mc.id, seq, closeErr)
	}

	if !mc.txWin.HasUnacked() {
		m.removeIfMatch(mc.id, mc)
		return
	}
	// Keep unacked tail chunks replayable across handover for up to tcpHandoverGraceWindow,
	// then unconditionally reclaim memory.
	time.AfterFunc(tcpHandoverGraceWindow, func() {
		m.removeIfMatch(mc.id, mc)
	})
}

func (m *meshTCPManager) WriteSeq(streamID string, seq uint64, dataB64 string) error {
	raw, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		return err
	}
	return m.WriteSeqBytes(streamID, seq, raw)
}

func (m *meshTCPManager) WriteSeqBytes(streamID string, seq uint64, raw []byte) error {
	m.mu.Lock()
	mc, ok := m.conns[streamID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("tcp stream %s not found", streamID)
	}
	var (
		ackSeq        uint64
		delivered     int
		shouldClose   bool
		hasPendingGap bool
		enqueued      bool
	)
	mc.writeMu.Lock()
	chunks, err := mc.reorder.Push(seq, raw)
	if err != nil {
		mc.writeMu.Unlock()
		m.removeIfMatch(streamID, mc)
		return err
	}
	hasPendingGap = mc.reorder.HasPending()
	delivered = len(chunks)
	ackSeq = mc.reorder.AckedSeq()
	if mc.remoteClosePending && mc.reorder.IsComplete() {
		shouldClose = true
	}
	if delivered > 0 || shouldClose {
		addedBytes := 0
		for _, ch := range chunks {
			addedBytes += len(ch)
		}
		if mc.writeQueueBytes+addedBytes > (16 << 20) {
			mc.writeMu.Unlock()
			m.removeIfMatch(streamID, mc)
			return errors.New("tcp stream inbound write queue limit exceeded")
		}
		mc.writeQueueBytes += addedBytes
		mc.writeQueue = append(mc.writeQueue, tcpQueuedWriteBatch{
			chunks:     chunks,
			ackSeq:     ackSeq,
			delivered:  delivered,
			closeAfter: shouldClose,
		})
		enqueued = true
	}
	mc.writeMu.Unlock()

	if enqueued {
		mc.notifyWrite()
	}
	if hasPendingGap && len(chunks) == 0 && len(raw) > 0 && seq > 0 {
		time.AfterFunc(16*time.Second, func() {
			m.mu.Lock()
			cur, alive := m.conns[streamID]
			m.mu.Unlock()
			if !alive || cur != mc {
				return
			}
			mc.writeMu.Lock()
			gapErr := mc.reorder.CheckGapTimeout()
			mc.writeMu.Unlock()
			if gapErr != nil {
				log.Printf("[mesh] tcp WriteSeq stream=%s stalled: %v", streamID, gapErr)
				m.removeIfMatch(streamID, mc)
			}
		})
	}
	return nil
}

func (m *meshTCPManager) HandleAck(streamID string, ackSeq uint64) {
	m.mu.Lock()
	mc, ok := m.conns[streamID]
	m.mu.Unlock()
	if !ok || mc == nil {
		return
	}
	mc.txWin.Ack(ackSeq)
	mc.stateMu.Lock()
	done := mc.readDone && ackSeq >= mc.finalSeq
	mc.stateMu.Unlock()
	if done && !mc.txWin.HasUnacked() {
		m.removeIfMatch(streamID, mc)
	}
}

func (m *meshTCPManager) HandleRemoteClose(streamID string, finalSeq uint64) {
	m.mu.Lock()
	mc, ok := m.conns[streamID]
	m.mu.Unlock()
	if !ok || mc == nil {
		return
	}
	var queuedClose bool
	mc.writeMu.Lock()
	mc.reorder.SetFinalSeq(finalSeq)
	complete := mc.reorder.IsComplete()
	if !complete {
		mc.remoteClosePending = true
	} else if len(mc.writeQueue) > 0 || mc.writingNow {
		mc.writeQueue = append(mc.writeQueue, tcpQueuedWriteBatch{closeAfter: true})
		queuedClose = true
	}
	mc.writeMu.Unlock()
	if queuedClose {
		mc.notifyWrite()
		return
	}
	if complete {
		m.removeIfMatch(streamID, mc)
		return
	}
	time.AfterFunc(tcpHandoverGraceWindow, func() {
		m.removeIfMatch(streamID, mc)
	})
}

func (m *meshTCPManager) ReplayAll(
	sendAck func(streamID string, ackSeq uint64),
	sendData func(streamID string, seq uint64, data []byte) error,
	sendClose func(streamID string, finalSeq uint64, errMsg string),
) {
	m.mu.Lock()
	list := make([]*managedMeshTCPConn, 0, len(m.conns))
	for _, mc := range m.conns {
		list = append(list, mc)
	}
	m.mu.Unlock()

	for _, mc := range list {
		mc.writeMu.Lock()
		ackSeq := mc.reorder.AckedSeq()
		mc.writeMu.Unlock()
		if sendAck != nil {
			sendAck(mc.id, ackSeq)
		}
		chunks, hasClose, finalSeq, closeErr := mc.txWin.SnapshotForReplay()
		for _, ch := range chunks {
			if sendData != nil {
				if err := sendData(mc.id, ch.seq, ch.data); err != nil {
					return
				}
			}
		}
		if hasClose && sendClose != nil {
			sendClose(mc.id, finalSeq, closeErr)
		}
	}
}

func (m *meshTCPManager) removeIfMatch(streamID string, target *managedMeshTCPConn) {
	m.mu.Lock()
	cur, ok := m.conns[streamID]
	if ok && (target == nil || cur == target) {
		delete(m.conns, streamID)
	} else {
		ok = false
	}
	m.mu.Unlock()
	if ok && cur != nil {
		cur.stopWriteQueue()
		if cur.ackTracker != nil {
			cur.ackTracker.Stop()
		}
		if cur.txWin != nil {
			cur.txWin.ClearAndClose()
		}
		_ = cur.conn.Close()
	}
}

func (m *meshTCPManager) Close(streamID string) {
	m.removeIfMatch(streamID, nil)
}

func (m *meshTCPManager) CloseAll() {
	m.mu.Lock()
	all := make([]*managedMeshTCPConn, 0, len(m.conns))
	for id, mc := range m.conns {
		all = append(all, mc)
		delete(m.conns, id)
	}
	m.mu.Unlock()
	for _, mc := range all {
		mc.stopWriteQueue()
		if mc.ackTracker != nil {
			mc.ackTracker.Stop()
		}
		if mc.txWin != nil {
			mc.txWin.ClearAndClose()
		}
		_ = mc.conn.Close()
	}
}

func (n *Node) getOrCreateTCPManager(remoteSrc string) *meshTCPManager {
	n.tcpMu.Lock()
	defer n.tcpMu.Unlock()
	if tm, ok := n.tcpMgrs[remoteSrc]; ok {
		return tm
	}
	tm := newMeshTCPManager(
		n.ctx,
		func(streamID string, seq, stripeOffset uint64, data []byte) error {
			err := n.sendTCPDataFastStripe(remoteSrc, streamID, seq, seq+stripeOffset, data)
			if err != nil {
				n.triggerHandoverReconnect(remoteSrc)
			}
			return err
		},
		func(streamID string, ackSeq uint64) {
			_ = n.sendTCPAckFast(remoteSrc, streamID, ackSeq)
		},
		func(streamID string, finalSeq uint64, errMsg string) {
			_ = n.sendTCPCloseFast(remoteSrc, streamID, finalSeq, errMsg)
		},
		func() int {
			return n.streamSendWindowBytes(remoteSrc)
		},
		func() time.Duration {
			if !n.isDirectNeighbor(remoteSrc) {
				return 2 * time.Second
			}
			return 6 * time.Second
		},
		n.tcpResolver,
	)
	tm.desktopDialFn = func() net.Conn {
		return newDesktopStreamConn(n, remoteSrc)
	}
	n.tcpMgrs[remoteSrc] = tm
	return tm
}

func (n *Node) deliverTCPData(srcRouteID, streamID string, seq uint64, raw []byte) {
	if cs := n.getClientTCPStream(streamID); cs != nil {
		if cs.dstRouteID == srcRouteID {
			cs.pushSeqData(seq, raw)
		}
		return
	}
	if tm := n.getTCPManagerIfExists(srcRouteID); tm != nil {
		if err := tm.WriteSeqBytes(streamID, seq, raw); err != nil && !strings.Contains(err.Error(), "not found") {
			log.Printf("[mesh:%s] tcp WriteSeq from %s stream=%s seq=%d err: %v", n.cfg.NodeID, srcRouteID, streamID, seq, err)
		}
	}
}

func (n *Node) deliverTCPAck(srcRouteID, streamID string, ackSeq uint64) {
	if cs := n.getClientTCPStream(streamID); cs != nil {
		if cs.dstRouteID == srcRouteID {
			cs.txWin.Ack(ackSeq)
		}
		return
	}
	if tm := n.getTCPManagerIfExists(srcRouteID); tm != nil {
		tm.HandleAck(streamID, ackSeq)
	}
}

func (n *Node) deliverTCPClose(srcRouteID, streamID string, finalSeq uint64, errMsg string) {
	if cs := n.getClientTCPStream(streamID); cs != nil {
		if cs.dstRouteID == srcRouteID {
			cs.handleRemoteClose(finalSeq, errMsg)
		}
		return
	}
	if tm := n.getTCPManagerIfExists(srcRouteID); tm != nil {
		tm.HandleRemoteClose(streamID, finalSeq)
	}
}

func (n *Node) deliverIPv4Packet(srcRouteID string, raw []byte) {
	if len(raw) < 20 || (raw[0]>>4) != 4 {
		return
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || ihl > len(raw) {
		return
	}
	n.mu.RLock()
	senderRealID, hasReal := n.routeToReal[srcRouteID]
	rec := n.peers[srcRouteID]
	n.mu.RUnlock()
	if srcRouteID == n.cfg.NodeID {
		senderRealID = n.realNodeID
		hasReal = true
	} else if !hasReal || senderRealID == "" || rec == nil || rec.friend {
		return
	}
	senderVIP := DeriveVirtualIP(n.cfg.UserKey, senderRealID).To4()
	if len(senderVIP) != 4 || !bytes.Equal(raw[12:16], senderVIP) {
		return
	}
	n.ipHandlerMu.RLock()
	h := n.ipHandler
	n.ipHandlerMu.RUnlock()
	if h != nil {
		h(srcRouteID, raw)
	}
}

func (n *Node) deliverDataPlaneSubType(srcRouteID, peerScope string, subType byte, streamID string, seq uint64, payload []byte, errMsg string) error {
	switch subType {
	case protocol.BinarySubTCPData:
		if peerScope == "tcp" || peerScope == "all" {
			n.deliverTCPData(srcRouteID, streamID, seq, payload)
		}
	case protocol.BinarySubTCPAck:
		if peerScope == "tcp" || peerScope == "all" {
			n.deliverTCPAck(srcRouteID, streamID, seq)
		}
	case protocol.BinarySubTCPClose:
		if peerScope == "tcp" || peerScope == "all" {
			n.deliverTCPClose(srcRouteID, streamID, seq, errMsg)
		}
	case protocol.BinarySubMeshIP:
		if peerScope == "all" && n.hasUserKey() {
			n.deliverIPv4Packet(srcRouteID, payload)
		}
	default:
		return fmt.Errorf("unknown binary data subtype: %#x", subType)
	}
	return nil
}

func (n *Node) deliverBinaryLocal(bf protocol.BinaryMeshFrame) {
	peerScope := "all"
	plain := bf.Payload
	if n.hasE2E() {
		aad := bf.Src + ":" + n.cfg.NodeID
		key, sc := n.sessionKeyForPeer(bf.Src)
		if len(key) == 0 || sc == "" {
			log.Printf("[mesh:%s] drop binary packet from %s: unknown/unauthorized peer (scope=%q)", n.cfg.NodeID, bf.Src, sc)
			return
		}
		if (bf.Flags&protocol.BinaryFlagEncrypted) == 0 || bf.KeyID == "" {
			log.Printf("[mesh:%s] drop unencrypted/non-pfs binary packet from %s", n.cfg.NodeID, bf.Src)
			return
		}
		if n.pfs == nil {
			return
		}
		var err error
		plain, err = n.pfs.openBinary(bf.Src, bf.KeyID, aad, bf.Payload)
		if err != nil {
			log.Printf("[mesh:%s] drop pfs binary packet from %s kid=%s: %v", n.cfg.NodeID, bf.Src, bf.KeyID, err)
			if errors.Is(err, errUnknownPFSKey) {
				go n.initiateRekey(bf.Src, false)
			}
			return
		}
		peerScope = sc
	}

	if (bf.Flags & protocol.BinaryFlagInnerBinary) != 0 {
		subType, streamID, seq, payload, err := protocol.DecodeBinaryDataPayload(plain)
		if err != nil {
			log.Printf("[mesh:%s] drop invalid inner binary payload from %s: %v", n.cfg.NodeID, bf.Src, err)
			return
		}
		errMsg := ""
		if subType == protocol.BinarySubTCPClose && len(payload) > 0 {
			errMsg = string(payload)
		}
		_ = n.deliverDataPlaneSubType(bf.Src, peerScope, subType, streamID, seq, payload, errMsg)
		return
	}

	var env protocol.Envelope
	if err := json.Unmarshal(plain, &env); err != nil {
		log.Printf("[mesh:%s] deliverBinaryLocal envelope unmarshal pkt=%s err=%v", n.cfg.NodeID, bf.PacketID, err)
		return
	}
	via := make([]string, len(bf.Via), len(bf.Via)+1)
	copy(via, bf.Via)
	via = append(via, n.cfg.NodeID)
	n.deliverLocalEnvelope(Packet{
		PacketID: bf.PacketID,
		Src:      bf.Src,
		Dst:      bf.Dst,
		Via:      via,
		TTL:      int(bf.TTL),
		Envelope: env,
		KeyID:    bf.KeyID,
	}, peerScope)
}

func (n *Node) deliverLocal(pkt Packet) {
	peerScope := "all"
	if n.hasE2E() {
		aad := pkt.Src + ":" + n.cfg.NodeID
		key, sc := n.sessionKeyForPeer(pkt.Src)
		if len(key) == 0 || sc == "" {
			log.Printf("[mesh:%s] drop packet from %s: unknown/unauthorized peer (scope=%q)", n.cfg.NodeID, pkt.Src, sc)
			return
		}
		var (
			plain []byte
			err   error
		)
		if pkt.KeyID != "" {
			if n.pfs == nil {
				return
			}
			plain, err = n.pfs.open(pkt.Src, pkt.KeyID, aad, pkt.EncPayload)
			if err != nil {
				log.Printf("[mesh:%s] drop pfs packet from %s kid=%s: %v", n.cfg.NodeID, pkt.Src, pkt.KeyID, err)
				if errors.Is(err, errUnknownPFSKey) {
					go n.initiateRekey(pkt.Src, false)
				}
				return
			}
		} else {
			// Strict PFS: only EventMeshRekey handshake packets may use the static session key.
			plain, err = openE2E(key, aad, pkt.EncPayload)
			if err != nil {
				log.Printf("[mesh:%s] drop static packet from %s: %v", n.cfg.NodeID, pkt.Src, err)
				return
			}
			var checkEnv protocol.Envelope
			if json.Unmarshal(plain, &checkEnv) != nil || checkEnv.Type != "event" || checkEnv.Method != protocol.EventMeshRekey {
				log.Printf("[mesh:%s] drop non-rekey static packet from %s (method=%q)", n.cfg.NodeID, pkt.Src, checkEnv.Method)
				return
			}
		}
		peerScope = sc
		if err := json.Unmarshal(plain, &pkt.Envelope); err != nil {
			log.Printf("[mesh:%s] deliverLocal unmarshal pkt=%s err=%v", n.cfg.NodeID, pkt.PacketID, err)
			return
		}
	}
	n.deliverLocalEnvelope(pkt, peerScope)
}

func (n *Node) deliverLocalEnvelope(pkt Packet, peerScope string) {
	env := pkt.Envelope
	switch env.Type {
	case "resp":
		n.callMu.Lock()
		pending, ok := n.calls[env.ID]
		if ok && pending.dstRouteID != "" && pkt.Src != pending.dstRouteID {
			ok = false
		}
		if ok {
			delete(n.calls, env.ID)
		}
		n.callMu.Unlock()
		if ok {
			pending.ch <- pkt
		}

	case "event":
		switch env.Method {
		case protocol.EventPTYInput:
			if peerScope != "all" || !n.hasUserKey() {
				return
			}
			var p protocol.PTYDataEvent
			if json.Unmarshal(env.Params, &p) == nil {
				_ = n.ptySup.WriteInput(p.PTYID, pkt.Src, p.DataBase64)
			}
		case protocol.EventPTYResize:
			if peerScope != "all" || !n.hasUserKey() {
				return
			}
			var p protocol.PTYResizeEvent
			if json.Unmarshal(env.Params, &p) == nil {
				_ = n.ptySup.ResizeFor(p.PTYID, pkt.Src, p.Cols, p.Rows)
			}
		case protocol.EventDesktopInput:
			if peerScope != "all" || n.cfg.RelayOnly || !n.hasUserKey() || n.desktopMgr == nil {
				return
			}
			var p protocol.DesktopInputEvent
			if json.Unmarshal(env.Params, &p) != nil || p.SessionID == "" {
				return
			}
			n.desktopMu.Lock()
			subSessID, isSub := n.desktopSubs[pkt.Src]
			n.desktopMu.Unlock()
			if !isSub || subSessID != p.SessionID {
				return
			}
			_ = n.desktopMgr.InjectInputFor(pkt.Src, p)
		case protocol.EventTCPData:
			if peerScope == "tcp" || peerScope == "all" {
				var p protocol.TCPDataEvent
				if json.Unmarshal(env.Params, &p) == nil {
					if raw, err := base64.StdEncoding.DecodeString(p.DataBase64); err == nil {
						n.deliverTCPData(pkt.Src, p.StreamID, p.Seq, raw)
					}
				}
			}
			n.dispatchEventSubscribers(pkt)
		case protocol.EventTCPAck:
			if peerScope == "tcp" || peerScope == "all" {
				var p protocol.TCPAckEvent
				if json.Unmarshal(env.Params, &p) == nil {
					n.deliverTCPAck(pkt.Src, p.StreamID, p.AckSeq)
				}
			}
			n.dispatchEventSubscribers(pkt)
		case protocol.EventTCPClose:
			if peerScope == "tcp" || peerScope == "all" {
				var p protocol.TCPCloseEvent
				if json.Unmarshal(env.Params, &p) == nil {
					n.deliverTCPClose(pkt.Src, p.StreamID, p.FinalSeq, p.Error)
				}
			}
			n.dispatchEventSubscribers(pkt)
		case protocol.EventMeshIP:
			if peerScope != "all" || !n.hasUserKey() {
				return
			}
			var p protocol.IPPacketEvent
			if json.Unmarshal(env.Params, &p) == nil {
				if raw, err := base64.StdEncoding.DecodeString(p.DataBase64); err == nil {
					n.deliverIPv4Packet(pkt.Src, raw)
				}
			}
		case protocol.EventMeshRekey:
			if !n.hasE2E() || n.pfs == nil || pkt.KeyID != "" {
				return
			}
			var rp rekeyPayload
			if err := json.Unmarshal(env.Params, &rp); err != nil {
				log.Printf("[mesh:%s] rekey unmarshal from %s failed: %v", n.cfg.NodeID, pkt.Src, err)
				return
			}
			staticKey, _ := n.sessionKeyForPeer(pkt.Src)
			if len(staticKey) == 0 {
				log.Printf("[mesh:%s] rekey phase=%s from %s dropped: missing static session key", n.cfg.NodeID, rp.Phase, pkt.Src)
				return
			}
			expectedPeerPub := n.peerIdentityPub(pkt.Src)
			switch rp.Phase {
			case "init":
				resp, err := n.pfs.handleInit(pkt.Src, staticKey, expectedPeerPub, rp)
				if err != nil {
					log.Printf("[mesh:%s] rekey handleInit from %s kid=%s failed: %v", n.cfg.NodeID, pkt.Src, rp.KeyID, err)
					return
				}
				inboundHop := ""
				if len(pkt.Via) >= 2 {
					inboundHop = pkt.Via[len(pkt.Via)-1]
				}
				if inboundHop != "" && inboundHop != pkt.Src && inboundHop != n.cfg.NodeID {
					if rawResp, merr := json.Marshal(resp); merr == nil {
						if respPkt, berr := n.buildStaticOutboundPacket(pkt.Src, protocol.Envelope{
							ID:     uuid.NewString()[:8],
							Type:   "event",
							Method: protocol.EventMeshRekey,
							Params: rawResp,
						}); berr == nil {
							if n.tryForwardViaSpecificNeighbor(inboundHop, respPkt) == nil {
								return
							}
						}
					}
				}
				if err := n.sendRekeyPayload(pkt.Src, resp); err != nil {
					log.Printf("[mesh:%s] rekey send resp to %s kid=%s failed: %v", n.cfg.NodeID, pkt.Src, rp.KeyID, err)
				}
			case "resp":
				fin, err := n.pfs.handleResp(pkt.Src, staticKey, expectedPeerPub, rp)
				if err != nil {
					log.Printf("[mesh:%s] rekey handleResp from %s kid=%s failed: %v", n.cfg.NodeID, pkt.Src, rp.KeyID, err)
					return
				}
				inboundHop := ""
				if len(pkt.Via) >= 2 {
					inboundHop = pkt.Via[len(pkt.Via)-1]
				}
				if inboundHop != "" && inboundHop != pkt.Src && inboundHop != n.cfg.NodeID {
					if rawFin, merr := json.Marshal(fin); merr == nil {
						if finPkt, berr := n.buildStaticOutboundPacket(pkt.Src, protocol.Envelope{
							ID:     uuid.NewString()[:8],
							Type:   "event",
							Method: protocol.EventMeshRekey,
							Params: rawFin,
						}); berr == nil {
							if n.tryForwardViaSpecificNeighbor(inboundHop, finPkt) == nil {
								n.notifyPFSReady(pkt.Src)
								return
							}
						}
					}
				}
				if err := n.sendRekeyPayload(pkt.Src, fin); err != nil {
					log.Printf("[mesh:%s] rekey send fin to %s kid=%s failed: %v", n.cfg.NodeID, pkt.Src, rp.KeyID, err)
				}
				n.notifyPFSReady(pkt.Src)
			case "fin":
				if err := n.pfs.handleFin(pkt.Src, expectedPeerPub, rp); err != nil {
					log.Printf("[mesh:%s] rekey handleFin from %s kid=%s failed: %v", n.cfg.NodeID, pkt.Src, rp.KeyID, err)
					return
				}
				n.notifyPFSReady(pkt.Src)
			default:
				log.Printf("[mesh:%s] rekey unknown phase %q from %s", n.cfg.NodeID, rp.Phase, pkt.Src)
			}
		case protocol.EventOTAManifest:
			if len(n.e2eKey) == 0 || !n.hasUserKey() || n.ota == nil || peerScope != "all" {
				return
			}
			var m protocol.OTAManifest
			if json.Unmarshal(env.Params, &m) == nil {
				n.ota.OnManifest(pkt.Src, m)
			}
		default:
			n.dispatchEventSubscribers(pkt)
		}

	case "req":
		inboundHop := ""
		if len(pkt.Via) >= 2 {
			inboundHop = pkt.Via[len(pkt.Via)-1]
		}
		go func(hop string) {
			respEnv := n.executeLocalRPCDedup(n.ctx, pkt.Src, peerScope, env)
			respEnv.ID = env.ID
			respEnv.Type = "resp"
			reply, err := n.buildOutboundPacket(pkt.Src, respEnv)
			if err != nil {
				return
			}
			if hop != "" && hop != pkt.Src && hop != n.cfg.NodeID {
				if n.tryForwardViaSpecificNeighbor(hop, reply) == nil {
					return
				}
			}
			_ = n.forwardPacket(n.ctx, reply)
		}(inboundHop)
	}
}

func (n *Node) executeLocalRPCDedup(ctx context.Context, srcNode, peerScope string, env protocol.Envelope) protocol.Envelope {
	if ctx == nil {
		ctx = context.Background()
	}
	runOnce := func() protocol.Envelope {
		var resp protocol.Envelope
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[mesh:%s] panic in executeLocalRPC(%s): %v", n.cfg.NodeID, env.Method, r)
					resp = protocol.Envelope{Error: fmt.Sprintf("remote panic in %s: %v", env.Method, r)}
				}
			}()
			resp = n.executeLocalRPC(ctx, srcNode, peerScope, env)
		}()
		return resp
	}
	if env.ID == "" {
		return runOnce()
	}

	key := srcNode + ":" + env.ID
	now := time.Now()
	n.dedupMu.Lock()
	if n.rpcDedup == nil {
		n.rpcDedup = make(map[string]*rpcDedupEntry)
	}
	if len(n.rpcDedup) > 512 {
		for k, ent := range n.rpcDedup {
			if now.Sub(ent.createdAt) > 45*time.Second {
				delete(n.rpcDedup, k)
			}
		}
	}
	if ent, exists := n.rpcDedup[key]; exists {
		if now.Sub(ent.createdAt) <= 45*time.Second {
			n.dedupMu.Unlock()
			select {
			case <-ent.done:
				return ent.resp
			case <-ctx.Done():
				return protocol.Envelope{Error: ctx.Err().Error()}
			}
		}
	}
	ent := &rpcDedupEntry{
		done:      make(chan struct{}),
		createdAt: now,
	}
	n.rpcDedup[key] = ent
	n.dedupMu.Unlock()

	resp := runOnce()
	ent.resp = resp
	close(ent.done)
	return resp
}

func (n *Node) dispatchEventSubscribers(pkt Packet) {
	n.eventMu.RLock()
	subs := make([]func(Packet), 0, len(n.evSub))
	for _, fn := range n.evSub {
		subs = append(subs, fn)
	}
	n.eventMu.RUnlock()
	for _, fn := range subs {
		fn(pkt)
	}
}

func (n *Node) executeLocalRPC(ctx context.Context, srcNode, scope string, req protocol.Envelope) protocol.Envelope {
	okResp := func(v any) protocol.Envelope {
		b, err := json.Marshal(v)
		if err != nil {
			return protocol.Envelope{Error: err.Error()}
		}
		return protocol.Envelope{Result: b}
	}
	errResp := func(msg string) protocol.Envelope { return protocol.Envelope{Error: msg} }

	switch req.Method {
	case protocol.MethodPing:
		pingID := n.realNodeID
		if n.cfg.HideRelay {
			pingID = n.cfg.NodeID
		}
		return okResp(map[string]any{"pong": true, "node_id": pingID, "relay_only": n.cfg.RelayOnly, "ts": time.Now().UnixMilli()})
	case protocol.MethodChatSend:
		var msg protocol.ChatMessage
		if err := json.Unmarshal(req.Params, &msg); err != nil {
			return errResp("invalid chat_send params: " + err.Error())
		}
		n.mu.RLock()
		if rn, ok := n.routeToReal[srcNode]; ok {
			msg.From = rn
		} else if msg.From == "" {
			msg.From = srcNode
		}
		n.mu.RUnlock()
		msg.To = n.realNodeID
		if msg.Timestamp == 0 {
			msg.Timestamp = time.Now().UnixMilli()
		}
		n.appendChatMessage(msg)
		return okResp(map[string]any{"delivered": true, "ts": msg.Timestamp})
	}

	if scope == "chat" || scope == "control" {
		return errResp("permission denied: one-way control target cannot control this node")
	}

	switch req.Method {
	case protocol.MethodSysInfo:
		if n.cfg.HideRelay {
			return errResp("node is configured as hidden relay-only")
		}
		return okResp(n.engine.SysInfo(protocol.ConnInfo{ICEState: "mesh"}))
	case protocol.MethodOTAStatus:
		if n.ota == nil {
			return errResp("ota not initialized")
		}
		return okResp(n.ota.Status())
	case protocol.MethodOTAFetchChunk:
		if n.ota == nil {
			return errResp("ota not initialized")
		}
		var otaReq protocol.OTAFetchChunkRequest
		if err := json.Unmarshal(req.Params, &otaReq); err != nil {
			return errResp("invalid ota_fetch_chunk params: " + err.Error())
		}
		resp, err := n.ota.HandleFetchChunk(otaReq)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(resp)
	case protocol.MethodTCPDial:
		if n.cfg.HideRelay {
			return errResp("node is configured as hidden relay-only")
		}
		var p protocol.TCPDialRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid tcp_dial params: " + err.Error())
		}
		if isStreamFileWriteAddress(p.Address) || isStreamFileReadAddress(p.Address) || isDesktopStreamAddress(p.Address) {
			if scope != "all" {
				return errResp("permission denied: friend scope " + scope + " cannot execute commands or access files")
			}
			if !n.hasUserKey() {
				return errResp("permission denied: UserKey is required for exec, files, desktop, and PTY")
			}
			if n.cfg.RelayOnly {
				return errResp("node " + n.realNodeID + " is configured as relay-only")
			}
		}
		res, err := n.getOrCreateTCPManager(srcNode).DialWithOptions(ctx, p, scope == "tcp")
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	}
	if scope != "all" {
		return errResp("permission denied: friend scope " + scope + " cannot execute commands or access files")
	}
	if !n.hasUserKey() {
		return errResp("permission denied: UserKey is required for exec, files, desktop, and PTY")
	}
	if n.cfg.RelayOnly {
		if n.cfg.HideRelay {
			return errResp("node is configured as hidden relay-only")
		}
		return errResp("node " + n.realNodeID + " is configured as relay-only")
	}

	switch req.Method {
	case protocol.MethodExec:
		var p protocol.ExecRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid exec params: " + err.Error())
		}
		return okResp(n.engine.Exec(ctx, p))
	case protocol.MethodFileRead:
		var p protocol.FileReadRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid file_read params: " + err.Error())
		}
		res, err := n.engine.FileRead(p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodFileWrite:
		var p protocol.FileWriteRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid file_write params: " + err.Error())
		}
		res, err := n.engine.FileWrite(p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodFileList:
		var p protocol.FileListRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid file_list params: " + err.Error())
		}
		res, err := n.engine.FileList(p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodPTYOpen:
		var p protocol.PTYOpenRequest
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp("invalid pty_open params: " + err.Error())
			}
		}
		res, err := n.ptySup.Open(srcNode, p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodPTYList:
		return okResp(protocol.PTYListResponse{
			Sessions: n.ptySup.List(srcNode),
		})
	case protocol.MethodPTYAttach:
		var p protocol.PTYAttachRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid pty_attach params: " + err.Error())
		}
		res, err := n.ptySup.Attach(p.PTYID, srcNode, p.Cols, p.Rows)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodPTYClose:
		var p protocol.PTYCloseRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid pty_close params: " + err.Error())
		}
		if err := n.ptySup.CloseFor(p.PTYID, srcNode); err != nil {
			return errResp(err.Error())
		}
		return okResp(map[string]any{"closed": true})
	case protocol.MethodDesktopStart:
		if n.desktopMgr == nil {
			return errResp("desktop manager unavailable")
		}
		var p protocol.DesktopStartRequest
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &p); err != nil {
				return errResp("invalid desktop_start params: " + err.Error())
			}
		}
		res, err := n.desktopMgr.Start(srcNode, p)
		if err != nil {
			return errResp(err.Error())
		}
		n.desktopMu.Lock()
		n.desktopSubs[srcNode] = res.SessionID
		n.desktopMu.Unlock()
		return okResp(res)
	case protocol.MethodDesktopStop:
		if n.desktopMgr != nil {
			n.desktopMgr.Stop(srcNode)
		}
		n.desktopMu.Lock()
		delete(n.desktopSubs, srcNode)
		n.desktopMu.Unlock()
		return okResp(map[string]any{"stopped": true})
	case protocol.MethodDesktopClipboard:
		if n.desktopMgr == nil {
			return errResp("desktop manager unavailable")
		}
		var p protocol.DesktopClipboardRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid desktop_clipboard params: " + err.Error())
		}
		res, err := n.desktopMgr.Clipboard(p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	case protocol.MethodDesktopAction:
		if n.desktopMgr == nil {
			return errResp("desktop manager unavailable")
		}
		var p protocol.DesktopActionRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errResp("invalid desktop_action params: " + err.Error())
		}
		res, err := n.desktopMgr.Action(p)
		if err != nil {
			return errResp(err.Error())
		}
		return okResp(res)
	default:
		return errResp("unknown mesh method: " + req.Method)
	}
}

func (n *Node) appendChatMessage(msg protocol.ChatMessage) {
	n.chatMu.Lock()
	defer n.chatMu.Unlock()
	n.chatMsgs = append(n.chatMsgs, msg)
	if len(n.chatMsgs) > 200 {
		n.chatMsgs = append([]protocol.ChatMessage(nil), n.chatMsgs[len(n.chatMsgs)-200:]...)
	}
}

// ChatHistory returns up to the last 200 E2E encrypted chat messages sent or received by this node.
func (n *Node) ChatHistory() []protocol.ChatMessage {
	n.chatMu.Lock()
	defer n.chatMu.Unlock()
	out := make([]protocol.ChatMessage, len(n.chatMsgs))
	copy(out, n.chatMsgs)
	return out
}

// SendChat sends an end-to-end encrypted chat message to dstNodeID (own device or trusted friend).
func (n *Node) SendChat(ctx context.Context, dstNodeID, text string) (protocol.ChatMessage, []string, error) {
	msg := protocol.ChatMessage{
		ID:        uuid.NewString()[:12],
		From:      n.realNodeID,
		To:        dstNodeID,
		Text:      text,
		Timestamp: time.Now().UnixMilli(),
	}
	via, err := n.Call(ctx, dstNodeID, protocol.MethodChatSend, msg, nil)
	if err != nil {
		return msg, via, err
	}
	n.appendChatMessage(msg)
	return msg, via, nil
}

// targetedSignal adapts the shared Mesh signaling channel to a point-to-point
// p2p.DialWithChannel / p2p.AcceptOffer exchange between two specific NodeIDs.
type targetedSignal struct {
	node     *Node
	fromNode string
	toNode   string
	recvCh   chan signal.Message
}

func (t *targetedSignal) Send(ctx context.Context, msg signal.Message) error {
	msg.Role = "mesh"
	msg.FromNode = t.fromNode
	msg.ToNode = t.toNode
	return t.node.sendSignal(ctx, msg)
}

func (t *targetedSignal) Receive() <-chan signal.Message {
	return t.recvCh
}

func (t *targetedSignal) Close() error {
	return nil
}
