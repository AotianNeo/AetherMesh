package mobileengine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/transport"
	"aethermesh/internal/webui"
)

const mobileContentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' http://127.0.0.1:* http://localhost:* ws: wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

// MobileContact represents a trusted Session Account ID saved on the phone.
type MobileContact struct {
	AccountID string `json:"account_id"`
	Alias     string `json:"alias,omitempty"`
	Scope     string `json:"scope"`
	AddedAt   string `json:"added_at"`
}

type vpnSettings struct {
	Mode           string   `json:"mode"`
	ExitPeer       string   `json:"exit_peer"`
	BootstrapAddrs []string `json:"bootstrap_addrs,omitempty"`
}

// Engine is the shared mobile core embedded identically in Android
// (libaethermesh_engine.so) and iOS (libaethermesh_ios.a).
type Engine struct {
	mu            sync.Mutex
	dataDir       string
	sessionToken  string
	account       *mesh.SessionAccount
	contacts      []MobileContact
	node          *mesh.Node
	nodeCancel    context.CancelFunc
	nodeStartDone chan struct{}
	statusText    string

	vpnEnabled      bool
	vpnNativeActive bool
	vpnMode         string
	vpnExitPeer     string
	bootstrapAddrs  []string
	vpnRouter       *UserspaceTUNRouter
	vpnPipeLn       net.Listener
	vpnPipeAddr     string
	vpnPipeConns    map[net.Conn]struct{}

	httpLn  net.Listener
	httpSrv *http.Server
	closed  bool

	netMonStop       chan struct{}
	netMonWg         sync.WaitGroup
	lastRefreshIface string
	lastRefreshAt    time.Time

	ptyBridge             *mobilePTYBridge
	desktopBridge         *mobileDesktopBridge
	desktopClientOverride desktopMeshClient
	termuxCacheMu         sync.Mutex
	termuxCache           executor.TermuxStatus
	termuxCacheAt         time.Time
}

func generateMobileToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var (
	mobileDNSMu        sync.RWMutex
	mobileDNSServers   []string
	mobileDNSInstalled bool
	mobileDNSCursor    uint64
)

func isVirtualTunnelIfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "meta") ||
		strings.HasPrefix(lower, "wg") ||
		strings.HasPrefix(lower, "tailscale") ||
		strings.HasPrefix(lower, "ppp")
}

func collectLocalTunnelSubnets() []*net.IPNet {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var nets []*net.IPNet
	for _, ifc := range ifaces {
		if !isVirtualTunnelIfaceName(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
				nets = append(nets, ipn)
			}
		}
	}
	return nets
}

func isPoisonedOrTunnelDNSIP(ip net.IP, tunNets []*net.IPNet) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Reject RFC 2544 benchmark / Fake-IP (198.18.0.0/15) and mesh overlay (10.24.0.0/16).
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
		if v4[0] == 10 && v4[1] == 24 {
			return true
		}
	}
	for _, n := range tunNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func sanitizeDNSServers(rawList []string, tunNets []*net.IPNet) []string {
	var servers []string
	seen := make(map[string]struct{})
	addDNS := func(raw string, checkFilter bool) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host = strings.Trim(s, "[]")
			port = "53"
		}
		host = strings.Trim(host, "[]")
		if idx := strings.IndexByte(host, '%'); idx >= 0 {
			host = host[:idx]
		}
		ip := net.ParseIP(host)
		if ip == nil {
			return
		}
		if checkFilter && isPoisonedOrTunnelDNSIP(ip, tunNets) {
			return
		}
		norm := net.JoinHostPort(ip.String(), port)
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			servers = append(servers, norm)
		}
	}
	for _, part := range rawList {
		addDNS(part, true)
	}
	for _, fb := range []string{
		"223.5.5.5:53",
		"119.29.29.29:53",
		"1.1.1.1:53",
		"8.8.8.8:53",
		"[2400:3200::1]:53",
		"[2606:4700:4700::1111]:53",
	} {
		addDNS(fb, false)
	}
	return servers
}

func ensureDynamicDNSResolverLocked() {
	if mobileDNSInstalled {
		return
	}
	dialer := &net.Dialer{
		Timeout: 3 * time.Second,
		Control: transport.BindDialerToPreferredInterface,
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			mobileDNSMu.RLock()
			srvs := append([]string(nil), mobileDNSServers...)
			mobileDNSMu.RUnlock()
			if len(srvs) == 0 {
				return nil, errors.New("no dns server configured")
			}
			start := int((atomic.AddUint64(&mobileDNSCursor, 1) - 1) % uint64(len(srvs)))
			var lastErr error
			for i := 0; i < len(srvs); i++ {
				srv := srvs[(start+i)%len(srvs)]
				c, err := dialer.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no dns server reachable")
			}
			return nil, lastErr
		},
	}
	mobileDNSInstalled = true
}

// UpdateDNSServers hot-reloads the active pure-Go DNS server list at runtime
// (e.g. when Android switches between Wi-Fi and 5G cellular), filtering out
// local VPN TUN DNS addresses and RFC 2544 Fake-IP ranges.
func UpdateDNSServers(rawServers []string) []string {
	tunNets := collectLocalTunnelSubnets()
	servers := sanitizeDNSServers(rawServers, tunNets)
	mobileDNSMu.Lock()
	mobileDNSServers = servers
	atomic.StoreUint64(&mobileDNSCursor, 0)
	ensureDynamicDNSResolverLocked()
	mobileDNSMu.Unlock()
	log.Printf("[mobile] pure-Go DNS resolver updated (servers=%v)", servers)
	return append([]string(nil), servers...)
}

// InstallDNSFallback installs a pure-Go DNS resolver on mobile targets where
// /etc/resolv.conf is absent (notably Android static binaries).
func InstallDNSFallback(dnsListRaw string) {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil && strings.TrimSpace(dnsListRaw) == "" {
		return
	}
	var parts []string
	for _, part := range strings.Split(dnsListRaw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			parts = append(parts, s)
		}
	}
	UpdateDNSServers(parts)
}

// NewEngine creates a mobile engine backed by dataDir and starts its loopback
// VPN packet pipe listener for OS-level TUN integration.
func NewEngine(dataDir, token string) *Engine {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = filepath.Join(config.DefaultConfigDir(), "mobile")
	}
	_ = os.MkdirAll(dataDir, 0o700)
	_ = os.Setenv("AETHERMESH_DATA_DIR", dataDir)
	if strings.TrimSpace(token) == "" {
		token = generateMobileToken()
	}
	e := &Engine{
		dataDir:       dataDir,
		sessionToken:  token,
		statusText:    "未登录 — 请新建账号 ID 或导入助记词",
		vpnMode:       "global",
		vpnExitPeer:   "auto",
		vpnPipeConns:  make(map[net.Conn]struct{}),
		netMonStop:    make(chan struct{}),
		ptyBridge:     newMobilePTYBridge(dataDir),
		desktopBridge: newMobileDesktopBridge(),
	}
	e.loadContactsLocked()
	e.loadVPNSettingsLocked()
	if acc, err := mesh.LoadSessionAccount(e.accountPath()); err == nil {
		e.account = acc
		e.statusText = "正在恢复账号并接入去中心化 Mesh..."
	}
	e.startVPNPipeListener()
	e.startNetworkSelfMonitor()
	return e
}

// DataDir returns the persistent storage directory.
func (e *Engine) DataDir() string { return e.dataDir }

// SessionToken returns the per-launch loopback authentication token.
func (e *Engine) SessionToken() string { return e.sessionToken }

// HasAccount reports whether a Session Account ID is currently persisted.
func (e *Engine) HasAccount() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.account != nil
}

// StartMeshIfAccountPresent connects the persisted account to the Mesh in the background.
func (e *Engine) StartMeshIfAccountPresent() {
	e.mu.Lock()
	acc := e.account
	e.mu.Unlock()
	if acc != nil {
		_ = e.StartMeshForAccount(acc)
	}
}

func (e *Engine) accountPath() string {
	return filepath.Join(e.dataDir, mesh.SessionAccountFileName)
}

func (e *Engine) contactsPath() string {
	return filepath.Join(e.dataDir, "contacts.json")
}

func (e *Engine) vpnSettingsPath() string {
	return filepath.Join(e.dataDir, "vpn_settings.json")
}

func (e *Engine) loadContactsLocked() {
	raw, err := os.ReadFile(e.contactsPath())
	if err != nil {
		return
	}
	var list []MobileContact
	if json.Unmarshal(raw, &list) == nil {
		e.contacts = list
	}
}

func (e *Engine) saveContactsLocked() error {
	raw, err := json.MarshalIndent(e.contacts, "", "  ")
	if err != nil {
		return err
	}
	tmp := e.contactsPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, e.contactsPath())
}

func (e *Engine) loadVPNSettingsLocked() {
	raw, err := os.ReadFile(e.vpnSettingsPath())
	if err != nil {
		return
	}
	var st vpnSettings
	if json.Unmarshal(raw, &st) == nil {
		if st.Mode == "global" || st.Mode == "split" {
			e.vpnMode = st.Mode
		}
		if strings.TrimSpace(st.ExitPeer) != "" {
			e.vpnExitPeer = strings.TrimSpace(st.ExitPeer)
		}
		if len(st.BootstrapAddrs) > 0 {
			e.bootstrapAddrs = append([]string(nil), st.BootstrapAddrs...)
		}
	}
}

func (e *Engine) saveVPNSettingsLocked() {
	raw, err := json.MarshalIndent(vpnSettings{
		Mode:           e.vpnMode,
		ExitPeer:       e.vpnExitPeer,
		BootstrapAddrs: e.bootstrapAddrs,
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := e.vpnSettingsPath() + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		_ = os.Rename(tmp, e.vpnSettingsPath())
	}
}

func (e *Engine) derivedLocalVIPLocked() string {
	if e.node != nil {
		if vip := strings.TrimSpace(e.node.VirtualIP()); vip != "" {
			return vip
		}
	}
	if e.account != nil {
		name := strings.TrimSpace(e.account.DisplayName)
		if name == "" && len(e.account.AccountID) >= 8 {
			name = "mobile-" + e.account.AccountID[2:8]
		}
		if vip := mesh.VirtualIPString(e.account.MeshUserKey, name); vip != "" {
			return vip
		}
	}
	return DefaultFallbackVIP
}

func (e *Engine) ensureRouterLocked() *UserspaceTUNRouter {
	vip := e.derivedLocalVIPLocked()
	var resolver PeerResolver
	if e.node != nil {
		resolver = e.node
	}
	if e.vpnRouter == nil {
		e.vpnRouter = NewUserspaceTUNRouter(resolver, e.vpnMode, e.vpnExitPeer, vip)
	} else {
		e.vpnRouter.UpdateConfig(resolver, e.vpnMode, e.vpnExitPeer, vip)
	}
	return e.vpnRouter
}

func (e *Engine) closeRouterLocked() {
	if e.vpnRouter != nil {
		_ = e.vpnRouter.Close()
		e.vpnRouter = nil
	}
	for c := range e.vpnPipeConns {
		_ = c.Close()
	}
}

func (e *Engine) vpnSnapshotLocked() map[string]any {
	vip := e.derivedLocalVIPLocked()
	var stats TunnelStats
	resolvedExit := ""
	if e.vpnRouter != nil {
		stats = e.vpnRouter.Stats()
		resolvedExit = e.vpnRouter.ResolvedExitPeer()
		if rv := e.vpnRouter.LocalVIP(); rv != "" {
			vip = rv
		}
	} else if e.node != nil {
		tmp := &UserspaceTUNRouter{node: e.node, exitPeer: e.vpnExitPeer}
		resolvedExit = tmp.ResolvedExitPeer()
	}
	return map[string]any{
		"enabled":       e.vpnEnabled,
		"native_active": e.vpnNativeActive,
		"platform":      runtime.GOOS,
		"mode":          e.vpnMode,
		"exit_peer":     e.vpnExitPeer,
		"resolved_exit": resolvedExit,
		"virtual_ip":    vip,
		"dns":           DefaultGatewayIP,
		"mtu":           DefaultTunnelMTU,
		"pipe_addr":     e.vpnPipeAddr,
		"tx_bytes":      stats.TxBytes,
		"rx_bytes":      stats.RxBytes,
		"tx_packets":    stats.TxPackets,
		"rx_packets":    stats.RxPackets,
		"active_flows":  stats.ActiveFlows,
	}
}

func (e *Engine) startVPNPipeListener() {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Printf("[mobile] vpn pipe listen failed: %v", err)
		return
	}
	e.vpnPipeLn = ln
	e.vpnPipeAddr = ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go e.serveVPNPipeConn(conn)
		}
	}()
}

func (e *Engine) serveVPNPipeConn(conn net.Conn) {
	defer conn.Close()
	if !isLoopbackAddr(conn.RemoteAddr().String()) {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 64*1024)
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	tok := strings.TrimSpace(line)
	if subtle.ConstantTimeCompare([]byte(tok), []byte(e.sessionToken)) != 1 {
		log.Printf("[mobile] rejected unauthorized vpn pipe connection")
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	e.mu.Lock()
	e.vpnPipeConns[conn] = struct{}{}
	e.vpnEnabled = true
	e.vpnNativeActive = true
	router := e.ensureRouterLocked()
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		delete(e.vpnPipeConns, conn)
		if len(e.vpnPipeConns) == 0 {
			e.vpnNativeActive = false
		}
		e.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Downlink writer: UserspaceTUNRouter -> OS TUN fd via length-prefixed frames.
	go func() {
		var hdr [2]byte
		for {
			pkt, err := router.PopPacket(ctx)
			if err != nil {
				_ = conn.Close()
				return
			}
			if len(pkt) == 0 || len(pkt) > 65535 {
				continue
			}
			binary.BigEndian.PutUint16(hdr[:], uint16(len(pkt)))
			if _, err := conn.Write(hdr[:]); err != nil {
				return
			}
			if _, err := conn.Write(pkt); err != nil {
				return
			}
		}
	}()

	// Uplink reader: OS TUN fd -> UserspaceTUNRouter.
	var hdr [2]byte
	buf := make([]byte, 65536)
	for {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n == 0 || n > len(buf) {
			return
		}
		if _, err := io.ReadFull(br, buf[:n]); err != nil {
			return
		}
		router.PushPacket(buf[:n])
	}
}

// SetNativeVPNState lets iOS native code (or Simulator fallback) toggle the
// in-process UserspaceTUNRouter and report OS tunnel activation state.
func (e *Engine) SetNativeVPNState(active bool, mode, exitPeer string) (map[string]any, error) {
	e.mu.Lock()
	if mode == "global" || mode == "split" {
		e.vpnMode = mode
	}
	if strings.TrimSpace(exitPeer) != "" {
		e.vpnExitPeer = strings.TrimSpace(exitPeer)
	}
	e.saveVPNSettingsLocked()
	e.vpnEnabled = active
	e.vpnNativeActive = active
	var router *UserspaceTUNRouter
	if active {
		router = e.ensureRouterLocked()
	} else {
		e.closeRouterLocked()
	}
	snap := e.vpnSnapshotLocked()
	e.mu.Unlock()

	if active && router != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, _ = router.ProbeGateway(ctx)
		cancel()
		e.mu.Lock()
		snap = e.vpnSnapshotLocked()
		e.mu.Unlock()
	}
	return snap, nil
}

// PushTUNPacket injects a raw IPv4 packet directly into the active router.
func (e *Engine) PushTUNPacket(pkt []byte) {
	e.mu.Lock()
	router := e.vpnRouter
	e.mu.Unlock()
	if router != nil {
		router.PushPacket(pkt)
	}
}

// PopTUNPacket reads the next downlink IPv4 packet from the active router.
func (e *Engine) PopTUNPacket(ctx context.Context) ([]byte, error) {
	e.mu.Lock()
	router := e.vpnRouter
	e.mu.Unlock()
	if router == nil {
		return nil, io.EOF
	}
	return router.PopPacket(ctx)
}

func (e *Engine) detachNodeLocked() (*mesh.Node, context.CancelFunc, chan struct{}) {
	node := e.node
	cancel := e.nodeCancel
	startDone := e.nodeStartDone
	e.node = nil
	e.nodeCancel = nil
	e.nodeStartDone = nil
	if cancel != nil {
		cancel()
	}
	if node != nil {
		node.SetIPHandler(nil)
	}
	return node, cancel, startDone
}

func finishStopNode(node *mesh.Node, cancel context.CancelFunc, startDone chan struct{}) {
	if cancel != nil {
		cancel()
	}
	if startDone != nil {
		<-startDone
	}
	if node != nil {
		_ = node.Close()
	}
}

// StartMeshForAccount starts or restarts the decentralized Mesh stack for acc.
func (e *Engine) StartMeshForAccount(acc *mesh.SessionAccount) error {
	if acc == nil {
		return errors.New("nil account")
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return errors.New("engine closed")
	}
	prevNode, prevCancel, prevStartDone := e.detachNodeLocked()
	trusted := make(map[string]string, len(e.contacts))
	for _, c := range e.contacts {
		if strings.TrimSpace(c.AccountID) != "" {
			sc := c.Scope
			if sc == "" {
				sc = "chat"
			}
			trusted[c.AccountID] = sc
		}
	}
	displayName := strings.TrimSpace(acc.DisplayName)
	if displayName == "" && len(acc.AccountID) >= 8 {
		displayName = "mobile-" + acc.AccountID[2:8]
	}
	e.statusText = "正在接入去中心化 Mesh..."
	bootstrapAddrs := append([]string(nil), e.bootstrapAddrs...)
	e.mu.Unlock()

	finishStopNode(prevNode, prevCancel, prevStartDone)

	urls := append([]string(nil), config.DefaultSignalURLs...)
	urls = config.EnsureLANSignal(urls)

	ctx, cancel := context.WithCancel(context.Background())
	node := mesh.NewNode(mesh.Config{
		NodeID:           displayName,
		Identity:         acc.Identity,
		UserKey:          acc.MeshUserKey,
		TrustedKeys:      trusted,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       urls,
		CanRelay:         true,
		TransportMode:    "auto",
		DirectListenAddr: ":0",
		BootstrapAddrs:   bootstrapAddrs,
		PeerCachePath:    filepath.Join(e.dataDir, "known_peers.json"),
	}, p2p.ICEOptions{})

	startDone := make(chan struct{})
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		cancel()
		_ = node.Close()
		return errors.New("engine closed")
	}
	replacedNode, replacedCancel, replacedStartDone := e.detachNodeLocked()
	e.node = node
	e.nodeCancel = cancel
	e.nodeStartDone = startDone
	if e.vpnRouter != nil {
		e.vpnRouter.UpdateConfig(node, e.vpnMode, e.vpnExitPeer, e.derivedLocalVIPLocked())
	}
	e.mu.Unlock()

	finishStopNode(replacedNode, replacedCancel, replacedStartDone)

	go func() {
		defer close(startDone)
		if err := node.Start(ctx); err != nil {
			cancel()
			e.mu.Lock()
			if e.node == node {
				e.node = nil
				e.nodeCancel = nil
				e.nodeStartDone = nil
				e.statusText = fmt.Sprintf("连接失败：%v", err)
			}
			e.mu.Unlock()
			return
		}
		e.mu.Lock()
		if e.node == node {
			e.statusText = fmt.Sprintf("已加密在线 · %s", node.NodeID())
			if e.vpnRouter != nil {
				e.vpnRouter.UpdateConfig(node, e.vpnMode, e.vpnExitPeer, node.VirtualIP())
			}
		}
		e.mu.Unlock()
	}()
	return nil
}

func (e *Engine) activeDesktopClient() desktopMeshClient {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.desktopClientOverride != nil {
		return e.desktopClientOverride
	}
	if e.node == nil {
		return nil
	}
	return e.node
}

func (e *Engine) validToken(r *http.Request) bool {
	if e.sessionToken == "" {
		return false
	}
	if tok := r.Header.Get("X-Aether-Token"); tok != "" {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(e.sessionToken)) == 1
	}
	for _, name := range []string{"aether_mobile_token", "aether_token"} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			if subtle.ConstantTimeCompare([]byte(c.Value), []byte(e.sessionToken)) == 1 {
				return true
			}
		}
	}
	if r.URL != nil && r.URL.Path == "/api/desktop/ws" {
		if tok := r.URL.Query().Get("token"); tok != "" {
			return subtle.ConstantTimeCompare([]byte(tok), []byte(e.sessionToken)) == 1
		}
	}
	return false
}

func writeMobileJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func isLoopbackAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ValidateLoopbackListenAddr ensures the mobile control HTTP server never binds
// to a non-loopback network interface.
func ValidateLoopbackListenAddr(listenAddr string) error {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return nil
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid listen port in %q", listenAddr)
	}
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return nil
	}
	ip := net.ParseIP(h)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing non-loopback mobile HTTP listen address %q", listenAddr)
	}
	return nil
}

// StartHTTP binds and serves the mobile HTTP/WebView API in a background goroutine.
func (e *Engine) StartHTTP(listenAddr string) (string, error) {
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "127.0.0.1:18089"
	}
	if err := ValidateLoopbackListenAddr(listenAddr); err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: e.Handler()}
	e.mu.Lock()
	e.httpLn = ln
	e.httpSrv = srv
	e.mu.Unlock()

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[mobile] http server stopped: %v", err)
		}
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the HTTP server, VPN pipe listener, TUN router, and Mesh node.
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	netMonStop := e.netMonStop
	srv := e.httpSrv
	pipeLn := e.vpnPipeLn
	ptyBr := e.ptyBridge
	deskBr := e.desktopBridge
	e.closeRouterLocked()
	oldNode, oldCancel, oldStartDone := e.detachNodeLocked()
	if e.account != nil {
		e.account.Wipe()
		e.account = nil
	}
	e.mu.Unlock()

	finishStopNode(oldNode, oldCancel, oldStartDone)

	if netMonStop != nil {
		close(netMonStop)
		e.netMonWg.Wait()
	}
	if deskBr != nil {
		deskBr.CloseAll()
	}
	if ptyBr != nil {
		ptyBr.CloseAll()
	}
	if pipeLn != nil {
		_ = pipeLn.Close()
	}
	if srv != nil {
		_ = srv.Close()
	}
	return nil
}

func (e *Engine) getTermuxStatus(force bool) executor.TermuxStatus {
	e.termuxCacheMu.Lock()
	if !force && !e.termuxCacheAt.IsZero() && time.Since(e.termuxCacheAt) < 3*time.Second {
		st := e.termuxCache
		e.termuxCacheMu.Unlock()
		return st
	}
	e.termuxCacheMu.Unlock()

	st := executor.ProbeTermuxStatus(e.dataDir)
	e.termuxCacheMu.Lock()
	e.termuxCache = st
	e.termuxCacheAt = time.Now()
	e.termuxCacheMu.Unlock()
	return st
}

// Handler returns the loopback-restricted HTTP handler serving the shared Web UI and APIs.
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeMobileJSON(w, 200, map[string]any{
			"ok":                  true,
			"os":                  runtime.GOOS,
			"arch":                runtime.GOARCH,
			"running_as_root":     os.Geteuid() == 0,
			"visiontcp_supported": transport.VisionTCPSupported(),
		})
	})

	mux.HandleFunc("/api/engine/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
		go func() {
			time.Sleep(50 * time.Millisecond)
			_ = e.Close()
			os.Exit(0)
		}()
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/healthz" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			for _, cookieName := range []string{"aether_mobile_token", "aether_token"} {
				http.SetCookie(w, &http.Cookie{
					Name:     cookieName,
					Value:    e.sessionToken,
					Path:     "/",
					HttpOnly: false,
					SameSite: http.SameSiteStrictMode,
				})
			}
		}
		if !webui.ServeAsset(w, r) {
			http.NotFound(w, r)
			return
		}
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		acc := e.account
		node := e.node
		contacts := append([]MobileContact(nil), e.contacts...)
		status := e.statusText
		vpnSnap := e.vpnSnapshotLocked()
		bootstrapSnap := append([]string(nil), e.bootstrapAddrs...)
		e.mu.Unlock()

		resp := map[string]any{
			"ui_profile": "mobile",
			"ui_capabilities": map[string]bool{
				"terminal_poll":      true,
				"remote_desktop":     true,
				"file_transfer":      true,
				"mobile_vpn":         true,
				"mobile_root_prompt": false,
				"termux_wizard":      true,
				"bootstrap_seeds":    true,
				"contacts_manager":   true,
				"account_onboarding": true,
				"chat":               true,
				"topology":           true,
			},
			"has_account":         acc != nil,
			"connected":           node != nil,
			"status":              status,
			"platform":            runtime.GOOS,
			"running_as_root":     os.Geteuid() == 0,
			"visiontcp_supported": transport.VisionTCPSupported(),
			"bootstrap_addrs":     bootstrapSnap,
			"contacts":            contacts,
			"peers":               []mesh.PeerInfo{},
			"chats":               []protocol.ChatMessage{},
			"vpn":                 vpnSnap,
			"termux":              e.getTermuxStatus(false),
		}
		if acc != nil {
			resp["account_id"] = acc.AccountID
			resp["display_name"] = acc.DisplayName
			resp["created_at"] = acc.CreatedAt.Format(time.RFC3339)
		}
		if node != nil {
			resp["node_id"] = node.NodeID()
			resp["route_id"] = node.RouteID()
			resp["virtual_ip"] = node.VirtualIP()
			resp["peers"] = node.Peers()
			resp["chats"] = node.ChatHistory()
		} else if vip, ok := vpnSnap["virtual_ip"].(string); ok && vip != "" {
			resp["virtual_ip"] = vip
		}
		writeMobileJSON(w, 200, resp)
	})

	mux.HandleFunc("/api/vpn/configure", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Enabled  *bool  `json:"enabled"`
			Mode     string `json:"mode"`
			ExitPeer string `json:"exit_peer"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		if req.Mode == "global" || req.Mode == "split" {
			e.vpnMode = req.Mode
		}
		if strings.TrimSpace(req.ExitPeer) != "" {
			e.vpnExitPeer = strings.TrimSpace(req.ExitPeer)
		}
		e.saveVPNSettingsLocked()
		if req.Enabled != nil {
			e.vpnEnabled = *req.Enabled
			if *req.Enabled {
				e.ensureRouterLocked()
			} else {
				e.vpnNativeActive = false
				e.closeRouterLocked()
			}
		} else if e.vpnRouter != nil {
			e.ensureRouterLocked()
		}
		snap := e.vpnSnapshotLocked()
		e.mu.Unlock()
		snap["ok"] = true
		writeMobileJSON(w, 200, snap)
	})

	mux.HandleFunc("/api/vpn/probe", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		e.mu.Lock()
		router := e.vpnRouter
		if router == nil {
			router = e.ensureRouterLocked()
		}
		e.mu.Unlock()

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		rtt, err := router.ProbeGateway(ctx)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		e.mu.Lock()
		snap := e.vpnSnapshotLocked()
		e.mu.Unlock()
		writeMobileJSON(w, 200, map[string]any{
			"ok":            true,
			"gateway":       DefaultGatewayIP,
			"virtual_ip":    snap["virtual_ip"],
			"resolved_exit": snap["resolved_exit"],
			"rtt_ms":        float64(rtt.Microseconds()) / 1000.0,
			"vpn":           snap,
		})
	})

	mux.HandleFunc("/api/account/preview-mnemonic", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Mnemonic string `json:"mnemonic"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		acc, err := mesh.SessionAccountFromMnemonic(req.Mnemonic, "")
		if err != nil {
			writeMobileJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		id := acc.AccountID
		acc.Wipe()
		writeMobileJSON(w, 200, map[string]any{"valid": true, "account_id": id})
	})

	mux.HandleFunc("/api/account/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DisplayName string `json:"display_name"`
			Connect     *bool  `json:"connect"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = "AetherPhone"
		}
		acc, err := mesh.GenerateSessionAccount(name)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		if err := mesh.SaveSessionAccount(e.accountPath(), acc); err != nil {
			acc.Wipe()
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		if e.account != nil {
			e.account.Wipe()
		}
		e.account = acc
		e.mu.Unlock()

		shouldConnect := req.Connect == nil || *req.Connect
		if shouldConnect {
			_ = e.StartMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{
			"ok":           true,
			"account_id":   acc.AccountID,
			"mnemonic":     acc.Mnemonic,
			"display_name": acc.DisplayName,
		})
	})

	mux.HandleFunc("/api/account/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Mnemonic    string `json:"mnemonic"`
			DisplayName string `json:"display_name"`
			Connect     *bool  `json:"connect"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = "AetherPhone"
		}
		acc, err := mesh.SessionAccountFromMnemonic(req.Mnemonic, name)
		if err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := mesh.SaveSessionAccount(e.accountPath(), acc); err != nil {
			acc.Wipe()
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		if e.account != nil {
			e.account.Wipe()
		}
		e.account = acc
		e.mu.Unlock()

		shouldConnect := req.Connect == nil || *req.Connect
		if shouldConnect {
			_ = e.StartMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{
			"ok":           true,
			"account_id":   acc.AccountID,
			"display_name": acc.DisplayName,
		})
	})

	mux.HandleFunc("/api/account/mnemonic", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		acc := e.account
		e.mu.Unlock()
		if acc == nil {
			writeMobileJSON(w, 404, map[string]any{"error": "尚未创建账号 ID"})
			return
		}
		writeMobileJSON(w, 200, map[string]any{
			"account_id": acc.AccountID,
			"mnemonic":   acc.Mnemonic,
		})
	})

	mux.HandleFunc("/api/account/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DisplayName string `json:"display_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			writeMobileJSON(w, 400, map[string]any{"error": "昵称不能为空"})
			return
		}
		e.mu.Lock()
		acc := e.account
		if acc == nil {
			e.mu.Unlock()
			writeMobileJSON(w, 404, map[string]any{"error": "尚未创建账号"})
			return
		}
		acc.DisplayName = name
		err := mesh.SaveSessionAccount(e.accountPath(), acc)
		e.mu.Unlock()
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		_ = e.StartMeshForAccount(acc)
		writeMobileJSON(w, 200, map[string]any{"ok": true, "display_name": name})
	})

	mux.HandleFunc("/api/account/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		e.mu.Lock()
		e.vpnEnabled = false
		e.vpnNativeActive = false
		e.closeRouterLocked()
		oldNode, oldCancel, oldStartDone := e.detachNodeLocked()
		if e.account != nil {
			e.account.Wipe()
			e.account = nil
		}
		e.contacts = nil
		e.statusText = "已退出账号"
		_ = os.Remove(e.accountPath())
		_ = os.Remove(e.contactsPath())
		deskBr := e.desktopBridge
		e.mu.Unlock()
		finishStopNode(oldNode, oldCancel, oldStartDone)
		if deskBr != nil {
			deskBr.CloseAll()
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/contacts/add", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			AccountID string `json:"account_id"`
			Alias     string `json:"alias"`
			Scope     string `json:"scope"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		rawID := strings.TrimSpace(req.AccountID)
		pub, err := mesh.ParseIdentityPublicKey(rawID)
		if err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": "无效的账号 ID（需为 66 位 05... 十六进制 ID 或 aepk-... 公钥）"})
			return
		}
		canonicalID := mesh.EncodeSessionAccountID(pub)
		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		if scope != "all" && scope != "control" && scope != "tcp" && scope != "chat" {
			scope = "chat"
		}
		alias := strings.TrimSpace(req.Alias)
		if alias == "" {
			alias = canonicalID[:10] + "..." + canonicalID[len(canonicalID)-6:]
		}

		e.mu.Lock()
		if e.account != nil && strings.EqualFold(e.account.AccountID, canonicalID) {
			e.mu.Unlock()
			writeMobileJSON(w, 400, map[string]any{"error": "不能添加自己的账号 ID"})
			return
		}
		updated := false
		for i := range e.contacts {
			if strings.EqualFold(e.contacts[i].AccountID, canonicalID) {
				e.contacts[i].Alias = alias
				e.contacts[i].Scope = scope
				updated = true
				break
			}
		}
		if !updated {
			e.contacts = append(e.contacts, MobileContact{
				AccountID: canonicalID,
				Alias:     alias,
				Scope:     scope,
				AddedAt:   time.Now().UTC().Format(time.RFC3339),
			})
		}
		_ = e.saveContactsLocked()
		node := e.node
		e.mu.Unlock()

		if node != nil {
			if err := node.AddTrustedKey(canonicalID, scope); err != nil {
				writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
				return
			}
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true, "account_id": canonicalID, "alias": alias, "scope": scope})
	})

	mux.HandleFunc("/api/contacts/remove", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			AccountID string `json:"account_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		target := strings.ToLower(strings.TrimSpace(req.AccountID))
		e.mu.Lock()
		kept := e.contacts[:0]
		for _, c := range e.contacts {
			if strings.ToLower(c.AccountID) != target {
				kept = append(kept, c)
			}
		}
		e.contacts = kept
		_ = e.saveContactsLocked()
		acc := e.account
		e.mu.Unlock()
		if acc != nil {
			_ = e.StartMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/chat/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		node := e.node
		e.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		msg, via, err := node.SendChat(ctx, strings.TrimSpace(req.Target), req.Text)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true, "message": msg, "via": via})
	})

	mux.HandleFunc("/api/sysinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		node := e.node
		e.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		var out protocol.SysInfoResponse
		via, err := node.Call(ctx, strings.TrimSpace(req.Target), protocol.MethodSysInfo, nil, &out)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"sysinfo": out, "via": via})
	})

	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target  string `json:"target"`
			Command string `json:"command"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		node := e.node
		e.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		var out protocol.ExecResponse
		via, err := node.Call(ctx, strings.TrimSpace(req.Target), protocol.MethodExec, protocol.ExecRequest{
			Command:    req.Command,
			TimeoutSec: 25,
		}, &out)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"result": out, "via": via})
	})

	mux.HandleFunc("/api/bootstrap/configure", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Addrs []string `json:"bootstrap_addrs"`
			Raw   string   `json:"raw"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		var merged []string
		seen := make(map[string]struct{})
		addOne := func(s string) {
			s = strings.TrimSpace(s)
			if s == "" {
				return
			}
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				merged = append(merged, s)
			}
		}
		for _, a := range req.Addrs {
			addOne(a)
		}
		if strings.TrimSpace(req.Raw) != "" {
			for _, part := range strings.FieldsFunc(req.Raw, func(r rune) bool {
				return r == ',' || r == '\n' || r == '\r' || r == ';' || r == ' ' || r == '\t'
			}) {
				addOne(part)
			}
		}
		for _, a := range merged {
			if _, _, err := net.SplitHostPort(a); err != nil {
				writeMobileJSON(w, 400, map[string]any{"error": fmt.Sprintf("地址格式无效：%s（示例：203.0.113.10:9528）", a)})
				return
			}
		}

		e.mu.Lock()
		e.bootstrapAddrs = merged
		e.saveVPNSettingsLocked()
		node := e.node
		e.mu.Unlock()

		var dialed []string
		var dialErrors []string
		if node != nil {
			for _, addr := range merged {
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				rid, err := node.DialDirectBootstrap(ctx, addr)
				cancel()
				if err != nil {
					dialErrors = append(dialErrors, addr+": "+err.Error())
				} else {
					dialed = append(dialed, addr+" ("+rid+")")
				}
			}
		}
		writeMobileJSON(w, 200, map[string]any{
			"ok":              true,
			"bootstrap_addrs": merged,
			"connected":       dialed,
			"errors":          dialErrors,
		})
	})

	mux.HandleFunc("/api/network/refresh", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DNS       []string `json:"dns"`
			DNSRaw    string   `json:"dns_raw"`
			Interface string   `json:"interface"`
			Transport string   `json:"transport"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		dnsInput := append([]string(nil), req.DNS...)
		if strings.TrimSpace(req.DNSRaw) != "" {
			for _, part := range strings.Split(req.DNSRaw, ",") {
				if s := strings.TrimSpace(part); s != "" {
					dnsInput = append(dnsInput, s)
				}
			}
		}
		iface := strings.TrimSpace(req.Interface)
		transportName := strings.TrimSpace(req.Transport)
		effectiveDNS, rebindTriggered := e.RefreshNetwork(dnsInput, iface, transportName)
		writeMobileJSON(w, 200, map[string]any{
			"ok":               true,
			"dns_servers":      effectiveDNS,
			"interface":        iface,
			"transport":        transportName,
			"rebind_triggered": rebindTriggered,
		})
	})

	mux.HandleFunc("/api/termux/status", func(w http.ResponseWriter, r *http.Request) {
		st := e.getTermuxStatus(true)
		writeMobileJSON(w, 200, st)
	})

	mux.HandleFunc("/api/termux/configure", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			HostPort      string `json:"host_port"`
			User          string `json:"user"`
			Password      string `json:"password"`
			ClearPassword bool   `json:"clear_password"`
			Disabled      *bool  `json:"disabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		cur := executor.LoadTermuxConfig(e.dataDir)
		if strings.TrimSpace(req.HostPort) != "" {
			cur.HostPort = strings.TrimSpace(req.HostPort)
		}
		if strings.TrimSpace(req.User) != "" {
			cur.User = strings.TrimSpace(req.User)
		}
		if req.ClearPassword {
			cur.Password = ""
		} else if req.Password != "" {
			cur.Password = req.Password
		}
		if req.Disabled != nil {
			cur.Disabled = *req.Disabled
		}
		if _, err := executor.SaveTermuxConfig(e.dataDir, cur); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		st := e.getTermuxStatus(true)
		writeMobileJSON(w, 200, map[string]any{"ok": true, "termux": st})
	})

	mux.HandleFunc("/api/pty/open", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Shell  string `json:"shell"`
			Cols   int    `json:"cols"`
			Rows   int    `json:"rows"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.mu.Lock()
		node := e.node
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		out, err := e.ptyBridge.Open(ctx, node, req.Target, req.Shell, req.Cols, req.Rows)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, out)
	})

	mux.HandleFunc("/api/pty/poll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			SessionID string `json:"session_id"`
			Offset    int64  `json:"offset"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		out, err := e.ptyBridge.Poll(req.SessionID, req.Offset)
		if err != nil {
			writeMobileJSON(w, 404, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, out)
	})

	mux.HandleFunc("/api/pty/input", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			SessionID  string `json:"session_id"`
			DataBase64 string `json:"data_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := e.ptyBridge.WriteInput(req.SessionID, req.DataBase64); err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/pty/resize", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			SessionID string `json:"session_id"`
			Cols      int    `json:"cols"`
			Rows      int    `json:"rows"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := e.ptyBridge.Resize(req.SessionID, req.Cols, req.Rows); err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/pty/close", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		e.ptyBridge.CloseSession(req.SessionID)
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/desktop/start", e.handleDesktopStart)
	mux.HandleFunc("/api/desktop/stop", e.handleDesktopStop)
	mux.HandleFunc("/api/desktop/input", e.handleDesktopInput)
	mux.HandleFunc("/api/desktop/ws", e.handleDesktopWS)
	mux.HandleFunc("/api/desktop/clipboard", e.handleDesktopClipboard)
	mux.HandleFunc("/api/desktop/action", e.handleDesktopAction)
	mux.HandleFunc("/api/files/list", e.handleFilesList)
	mux.HandleFunc("/api/files/read", e.handleFilesRead)
	mux.HandleFunc("/api/files/write", e.handleFilesWrite)
	mux.HandleFunc("/api/files/upload", e.handleFilesUploadStream)
	mux.HandleFunc("/api/files/download", e.handleFilesDownloadStream)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", mobileContentSecurityPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !isLoopbackAddr(r.RemoteAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !isAllowedMobileHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if !isAllowedMobileWSOrigin(r) {
				writeMobileJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
				return
			}
			if !e.validToken(r) {
				writeMobileJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// RefreshNetwork applies updated DNS servers and active physical interface metadata,
// refreshes UserspaceTUNRouter upstream DNS without resetting active flows, and triggers
// immediate mesh handover reconnection (deduplicating back-to-back same-interface bursts).
func (e *Engine) RefreshNetwork(dnsInput []string, iface, transportName string) ([]string, bool) {
	iface = strings.TrimSpace(iface)
	transportName = strings.TrimSpace(transportName)

	var effectiveDNS []string
	if len(dnsInput) > 0 {
		effectiveDNS = UpdateDNSServers(dnsInput)
	} else {
		mobileDNSMu.RLock()
		installed := mobileDNSInstalled
		effectiveDNS = append([]string(nil), mobileDNSServers...)
		mobileDNSMu.RUnlock()
		if !installed || len(effectiveDNS) == 0 {
			effectiveDNS = UpdateDNSServers(nil)
		}
	}

	if iface != "" {
		transport.SetPreferredPhysicalInterface(iface)
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return effectiveDNS, false
	}
	node := e.node
	router := e.vpnRouter
	now := time.Now()
	skipDupRebind := iface != "" && iface == e.lastRefreshIface && !e.lastRefreshAt.IsZero() && now.Sub(e.lastRefreshAt) < 1500*time.Millisecond
	if !skipDupRebind {
		e.lastRefreshIface = iface
		e.lastRefreshAt = now
	}
	e.mu.Unlock()

	if router != nil && len(effectiveDNS) > 0 {
		router.SetUpstreamDNS(effectiveDNS)
	}
	rebindTriggered := false
	if node != nil && !skipDupRebind {
		rebindTriggered = true
		go node.OnNetworkChanged(iface)
	}
	log.Printf("[mobile] network refresh applied (transport=%q interface=%q dns=%d rebind=%v)",
		transportName, iface, len(effectiveDNS), rebindTriggered)
	return effectiveDNS, rebindTriggered
}

type physicalNetSnapshot struct {
	iface       string
	transport   string
	fingerprint string
}

func isNonPhysicalInterfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return lower == "lo" ||
		isVirtualTunnelIfaceName(lower) ||
		strings.HasPrefix(lower, "docker") ||
		strings.HasPrefix(lower, "veth") ||
		strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "virbr") ||
		strings.HasPrefix(lower, "cni") ||
		strings.HasPrefix(lower, "flannel") ||
		strings.HasPrefix(lower, "dummy") ||
		strings.HasPrefix(lower, "ifb") ||
		strings.HasPrefix(lower, "sit") ||
		strings.HasPrefix(lower, "ip6tnl") ||
		strings.HasPrefix(lower, "ip6gre") ||
		strings.HasPrefix(lower, "awdl") ||
		strings.HasPrefix(lower, "llw") ||
		strings.HasPrefix(lower, "anpi") ||
		strings.HasPrefix(lower, "bridge") ||
		strings.HasPrefix(lower, "ap")
}

func physicalInterfacePriority(name string) (int, string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(lower, "wlan") || strings.HasPrefix(lower, "wifi"):
		return 100, "wifi"
	case strings.HasPrefix(lower, "eth") || strings.HasPrefix(lower, "en"):
		return 90, "ethernet"
	case strings.HasPrefix(lower, "rmnet") || strings.HasPrefix(lower, "ccmni") || strings.HasPrefix(lower, "wwan") || strings.HasPrefix(lower, "pdp_ip"):
		return 80, "cellular"
	case strings.HasPrefix(lower, "v4-"):
		return 70, "cellular"
	default:
		return 50, "other"
	}
}

func snapshotPhysicalInterfaces() (physicalNetSnapshot, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return physicalNetSnapshot{}, false
	}
	bestPrio := -1
	bestIface := ""
	bestTransport := ""
	var entries []string

	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isNonPhysicalInterfaceName(ifc.Name) {
			continue
		}
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		var usable []string
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) || (v4[0] == 10 && v4[1] == 24) {
					continue
				}
				usable = append(usable, v4.String())
			} else if ip.IsGlobalUnicast() {
				usable = append(usable, ip.String())
			}
		}
		if len(usable) == 0 {
			continue
		}
		sort.Strings(usable)
		entries = append(entries, ifc.Name+"="+strings.Join(usable, ","))
		prio, tr := physicalInterfacePriority(ifc.Name)
		if prio > bestPrio || (prio == bestPrio && (bestIface == "" || ifc.Name < bestIface)) {
			bestPrio = prio
			bestIface = ifc.Name
			bestTransport = tr
		}
	}
	if bestIface == "" {
		return physicalNetSnapshot{}, false
	}
	sort.Strings(entries)
	return physicalNetSnapshot{
		iface:       bestIface,
		transport:   bestTransport,
		fingerprint: bestIface + "|" + strings.Join(entries, ";"),
	}, true
}

func (e *Engine) netRefreshFilePath() string {
	return filepath.Join(e.dataDir, "net_refresh.json")
}

// startNetworkSelfMonitor runs a 250ms pure-Go physical interface monitor and
// <dataDir>/net_refresh.json file IPC watcher so Android 15 / HyperOS background
// eBPF loopback blocking on the UI UID can never stall Wi-Fi <-> 5G handovers.
func (e *Engine) startNetworkSelfMonitor() {
	stopCh := e.netMonStop
	if stopCh == nil {
		return
	}
	var lastFP string
	if initSnap, ok := snapshotPhysicalInterfaces(); ok {
		lastFP = initSnap.fingerprint
		if transport.PreferredPhysicalInterface() == "" && initSnap.iface != "" {
			transport.SetPreferredPhysicalInterface(initSnap.iface)
		}
	}

	refreshPath := e.netRefreshFilePath()
	var lastFileMod time.Time
	var lastFileRaw []byte
	if st, err := os.Stat(refreshPath); err == nil {
		lastFileMod = st.ModTime()
		if b, rerr := os.ReadFile(refreshPath); rerr == nil {
			lastFileRaw = b
		}
	}

	e.netMonWg.Add(1)
	go func() {
		defer e.netMonWg.Done()

		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				// 1. Check <dataDir>/net_refresh.json file IPC written by Android MainActivity.
				if st, err := os.Stat(refreshPath); err == nil {
					modChanged := st.ModTime().After(lastFileMod)
					if raw, rerr := os.ReadFile(refreshPath); rerr == nil && len(raw) > 0 && (modChanged || !bytes.Equal(raw, lastFileRaw)) {
						var req struct {
							DNS       []string `json:"dns"`
							DNSRaw    string   `json:"dns_raw"`
							Interface string   `json:"interface"`
							Transport string   `json:"transport"`
						}
						if json.Unmarshal(raw, &req) == nil {
							lastFileMod = st.ModTime()
							lastFileRaw = append([]byte(nil), raw...)
							dnsInput := append([]string(nil), req.DNS...)
							if strings.TrimSpace(req.DNSRaw) != "" {
								for _, part := range strings.Split(req.DNSRaw, ",") {
									if s := strings.TrimSpace(part); s != "" {
										dnsInput = append(dnsInput, s)
									}
								}
							}
							if snap, ok := snapshotPhysicalInterfaces(); ok {
								lastFP = snap.fingerprint
							}
							e.RefreshNetwork(dnsInput, req.Interface, req.Transport)
							continue
						}
					}
				}

				// 2. Pure-Go physical NIC change detection (works even when Java is frozen).
				if snap, ok := snapshotPhysicalInterfaces(); ok {
					if lastFP != "" && snap.fingerprint != lastFP {
						lastFP = snap.fingerprint
						log.Printf("[mobile] self-monitor detected physical network change -> iface=%s transport=%s", snap.iface, snap.transport)
						e.RefreshNetwork(nil, snap.iface, snap.transport)
					} else if lastFP == "" {
						lastFP = snap.fingerprint
					}
				}
			}
		}
	}()
}
