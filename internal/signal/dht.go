package signal

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/transport"
)

var defaultDHTRouters = []string{
	"router.bittorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"router.utorrent.com:6881",
	"router.silotis.us:6881",
	"dht.aelitis.com:6881",
	"dht.libtorrent.org:25401",
}

// Numeric IPv4 fallbacks for public BitTorrent Mainline DHT bootstrap routers.
// Used when VPN/Fake-IP TUN (e.g. Clash/CMFA on non-root mobile) hijacks all UDP:53 DNS
// and DoH is temporarily unreachable, ensuring cold-start DHT never fails on DNS alone.
var defaultDHTRouterFallbackIPs = []string{
	"52.72.53.129:6881",
	"212.129.33.59:6881",
	"87.98.162.88:6881",
	"82.221.103.244:6881",
	"185.157.221.247:25401",
}

const dhtClientVersion = "LT\x01\x02"

func randomDHTTid() string {
	var tid [2]byte
	_, _ = rand.Read(tid[:])
	return string(tid[:])
}

type dhtNode struct {
	id    [20]byte
	addr  *net.UDPAddr
	hasID bool
}

type dhtChannel struct {
	opts       Options
	codec      *codec
	listenPort int
	connMu     sync.RWMutex
	conn       *net.UDPConn
	myID       [20]byte
	recvCh     chan Message
	startedAt  time.Time

	ctx    context.Context
	cancel context.CancelFunc

	explicitBootstrap string

	mu            sync.RWMutex
	routingNodes  map[string]dhtNode
	discovered    map[string]*net.UDPAddr
	tokens        map[string][]byte
	lastAnnounce  *Message
	lastCacheSave time.Time
	refreshing    atomic.Bool
}

func dhtInfoHash(room, token, dateUTC string) [20]byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("aether-dht-v1:" + room + ":" + dateUTC))
	return sha1.Sum(mac.Sum(nil))
}

func activeDHTInfoHashes(room, token string) [][20]byte {
	now := time.Now().UTC()
	today := dhtInfoHash(room, token, now.Format("2006-01-02"))
	yesterday := dhtInfoHash(room, token, now.Add(-24*time.Hour).Format("2006-01-02"))
	return [][20]byte{today, yesterday}
}

func dhtCachePath() string {
	if dataDir := strings.TrimSpace(os.Getenv("AETHERMESH_DATA_DIR")); dataDir != "" {
		return filepath.Join(dataDir, "dht-cache.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "aethermesh-dht-cache.json")
	}
	return filepath.Join(home, ".aethermesh", "dht-cache.json")
}

func legacyDHTCachePath() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".aethermesh", "dht-cache.json")
}

func loadDHTCacheFrom(p string) []string {
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var addrs []string
	if json.Unmarshal(b, &addrs) != nil {
		return nil
	}
	return addrs
}

func loadDHTCache() []string {
	p := dhtCachePath()
	addrs := loadDHTCacheFrom(p)
	if len(addrs) == 0 {
		if leg := legacyDHTCachePath(); leg != "" && leg != p {
			addrs = loadDHTCacheFrom(leg)
		}
	}
	return addrs
}

var cleanPublicDNSServers = []string{
	"223.5.5.5:53",
	"119.29.29.29:53",
	"1.1.1.1:53",
	"8.8.8.8:53",
	"[2400:3200::1]:53",
	"[2606:4700:4700::1111]:53",
}

func isBenchmarkOrOverlayIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// Reject RFC 2544 benchmark / VPN Fake-IP (198.18.0.0/15) and mesh overlay (10.24.0.0/16).
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
		if v4[0] == 10 && v4[1] == 24 {
			return true
		}
	}
	return false
}

func isUsablePublicDHTIP(ip net.IP, allowPrivate bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if isBenchmarkOrOverlayIP(ip) {
		return false
	}
	if allowPrivate {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// Reject CGNAT 100.64.0.0/10 and reserved/zero ranges.
		if v4[0] == 0 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) {
			return false
		}
	}
	return true
}

func filterCleanPublicIPs(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if isUsablePublicDHTIP(ip, false) {
			out = append(out, ip)
		}
	}
	return out
}

var cleanDoHEndpoints = []string{
	"https://223.5.5.5/resolve",
	"https://1.1.1.1/dns-query",
}

func resolveViaCleanDoH(host string) []net.IP {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 2 * time.Second,
			Control: transport.BindDialerToPreferredInterface,
		}).DialContext,
		TLSHandshakeTimeout:   2 * time.Second,
		ResponseHeaderTimeout: 2 * time.Second,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	for _, base := range cleanDoHEndpoints {
		reqURL := base + "?name=" + url.QueryEscape(host) + "&type=A"
		req, err := http.NewRequest(http.MethodGet, reqURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()
		if rErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var parsed struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if json.Unmarshal(body, &parsed) != nil {
			continue
		}
		var raw []net.IP
		for _, ans := range parsed.Answer {
			if ans.Type == 1 || ans.Type == 28 {
				if ip := net.ParseIP(strings.TrimSpace(ans.Data)); ip != nil {
					raw = append(raw, ip)
				}
			}
		}
		if clean := filterCleanPublicIPs(raw); len(clean) > 0 {
			return clean
		}
	}
	return nil
}

func resolveViaCleanPublicDNS(host string) []net.IP {
	dialer := &net.Dialer{
		Timeout: 1500 * time.Millisecond,
		Control: transport.BindDialerToPreferredInterface,
	}
	for _, srv := range cleanPublicDNSServers {
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, srv)
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := res.LookupIP(ctx, "ip", host)
		cancel()
		if err != nil || len(ips) == 0 {
			continue
		}
		if clean := filterCleanPublicIPs(ips); len(clean) > 0 {
			return clean
		}
	}
	// UDP:53 may be transparently hijacked by a local Fake-IP VPN TUN (e.g. Clash/CMFA
	// when running unprivileged without SO_BINDTODEVICE). Direct-IP DoH over HTTPS:443
	// bypasses Fake-IP UDP:53 hijacking cleanly.
	return resolveViaCleanDoH(host)
}

func saveDHTCache(addrs []string) {
	p := dhtCachePath()
	if p == "" || len(addrs) == 0 {
		return
	}
	if len(addrs) > 64 {
		addrs = addrs[:64]
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if b, err := json.Marshal(addrs); err == nil {
		tmp := p + ".tmp"
		_ = os.Remove(tmp)
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, p)
		}
	}
}

func resolveBootstrapAddrs(hostPort string) []*net.UDPAddr {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return nil
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		if ua, rErr := net.ResolveUDPAddr("udp", hostPort); rErr == nil && isUsablePublicDHTIP(ua.IP, true) {
			return []*net.UDPAddr{ua}
		}
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isUsablePublicDHTIP(ip, true) {
			return nil
		}
		return []*net.UDPAddr{{IP: ip, Port: port}}
	}
	rawIPs, err := net.LookupIP(host)
	var ips []net.IP
	if err == nil && len(rawIPs) > 0 {
		ips = filterCleanPublicIPs(rawIPs)
	}
	if len(ips) == 0 {
		// System/VPN DNS returned either an error or poisoned Fake-IPs (e.g. 198.18.x.x);
		// fall back to direct public DNS lookup to bypass Fake-IP poisoning.
		ips = resolveViaCleanPublicDNS(host)
	}
	if len(ips) == 0 {
		if ua, rErr := net.ResolveUDPAddr("udp", hostPort); rErr == nil && isUsablePublicDHTIP(ua.IP, false) {
			return []*net.UDPAddr{ua}
		}
		return nil
	}
	var v4, v6 []*net.UDPAddr
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		ua := &net.UDPAddr{IP: ip, Port: port}
		k := ua.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		if ip.To4() != nil {
			v4 = append(v4, ua)
		} else {
			v6 = append(v6, ua)
		}
	}
	return append(v4, v6...)
}

func parseDHTListenPort(rawURL string) int {
	if idx := strings.IndexByte(rawURL, '?'); idx >= 0 {
		if q, err := url.ParseQuery(rawURL[idx+1:]); err == nil {
			if pStr := strings.TrimSpace(q.Get("port")); pStr != "" {
				if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
					return p
				}
			}
		}
	}
	if pStr := strings.TrimSpace(os.Getenv("AETHER_DHT_PORT")); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

func connectDHT(ctx context.Context, opts Options) (Channel, error) {
	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		return nil, err
	}
	listenPort := parseDHTListenPort(opts.URL)
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: listenPort})
	if err != nil {
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
	}
	if err != nil {
		return nil, fmt.Errorf("dht udp listen: %w", err)
	}

	var myID [20]byte
	_, _ = rand.Read(myID[:])

	dctx, cancel := context.WithCancel(context.Background())
	d := &dhtChannel{
		opts:         opts,
		codec:        c,
		listenPort:   listenPort,
		conn:         udpConn,
		myID:         myID,
		recvCh:       make(chan Message, 128),
		startedAt:    time.Now(),
		ctx:          dctx,
		cancel:       cancel,
		routingNodes: make(map[string]dhtNode),
		discovered:   make(map[string]*net.UDPAddr),
		tokens:       make(map[string][]byte),
	}

	target := strings.TrimPrefix(strings.TrimSpace(opts.URL), "dht://")
	target = strings.TrimPrefix(target, "DHT://")
	if idx := strings.IndexByte(target, '?'); idx >= 0 {
		target = target[:idx]
	}
	target = strings.TrimSuffix(target, "/")

	if target == "" || strings.EqualFold(target, "mainline") {
		transport.BindUDPConnToPreferredInterface(udpConn)
		for _, hostPort := range defaultDHTRouters {
			for _, ua := range resolveBootstrapAddrs(hostPort) {
				d.routingNodes[ua.String()] = dhtNode{addr: ua}
			}
		}
		for _, cached := range loadDHTCache() {
			for _, ua := range resolveBootstrapAddrs(cached) {
				d.routingNodes[ua.String()] = dhtNode{addr: ua}
			}
		}
		if len(d.routingNodes) < 2 {
			for _, fallbackIP := range defaultDHTRouterFallbackIPs {
				for _, ua := range resolveBootstrapAddrs(fallbackIP) {
					d.routingNodes[ua.String()] = dhtNode{addr: ua}
				}
			}
		}
	} else {
		d.explicitBootstrap = target
		for _, ua := range resolveBootstrapAddrs(target) {
			d.routingNodes[ua.String()] = dhtNode{addr: ua}
		}
		if len(d.routingNodes) == 0 {
			_ = udpConn.Close()
			cancel()
			return nil, fmt.Errorf("resolve dht bootstrap %q: no addresses resolved", target)
		}
	}

	if len(d.routingNodes) == 0 {
		_ = udpConn.Close()
		cancel()
		return nil, errors.New("dht: no bootstrap routers resolved")
	}

	go d.readLoop()
	go d.crawlLoop()

	return d, nil
}

func (d *dhtChannel) buildPutPacket(wrappedPayload string, token []byte) []byte {
	args := map[string]any{
		"id": string(d.myID[:]),
		"v":  wrappedPayload,
	}
	if len(token) > 0 {
		args["token"] = string(token)
	}
	return bencodeEncode(map[string]any{
		"t": randomDHTTid(),
		"y": "q",
		"q": "put",
		"v": dhtClientVersion,
		"a": args,
	})
}

func (d *dhtChannel) Send(ctx context.Context, msg Message) error {
	enc, err := d.codec.encode(msg)
	if err != nil {
		return err
	}
	wrapped := base64.RawStdEncoding.EncodeToString(enc)

	type peerTarget struct {
		addr  *net.UDPAddr
		token []byte
	}

	d.mu.Lock()
	if msg.Type == "announce" {
		cp := msg
		cp.Timestamp = 0
		d.lastAnnounce = &cp
	}
	targets := make([]peerTarget, 0, len(d.discovered))
	for k, ua := range d.discovered {
		var tok []byte
		if t := d.tokens[k]; len(t) > 0 {
			tok = append([]byte(nil), t...)
		}
		targets = append(targets, peerTarget{addr: ua, token: tok})
	}
	d.mu.Unlock()

	for _, tgt := range targets {
		pkt := d.buildPutPacket(wrapped, tgt.token)
		d.writeUDP(pkt, tgt.addr)
	}
	return nil
}

func (d *dhtChannel) getConn() *net.UDPConn {
	d.connMu.RLock()
	c := d.conn
	d.connMu.RUnlock()
	return c
}

func (d *dhtChannel) writeUDP(pkt []byte, addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	if c := d.getConn(); c != nil {
		_, _ = c.WriteToUDP(pkt, addr)
	}
}

func (d *dhtChannel) rebindConn() {
	if d.ctx.Err() != nil {
		return
	}
	newConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: d.listenPort})
	if err != nil {
		newConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: d.listenPort})
	}
	if err != nil {
		return
	}
	if d.explicitBootstrap == "" {
		transport.BindUDPConnToPreferredInterface(newConn)
	}
	d.connMu.Lock()
	if d.ctx.Err() != nil {
		d.connMu.Unlock()
		_ = newConn.Close()
		return
	}
	old := d.conn
	d.conn = newConn
	d.connMu.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

// RefreshNetwork rebinds the ephemeral DHT UDP socket on network switches,
// clears stale NAT peer mappings, re-resolves bootstrap routers, and re-queries immediately.
func (d *dhtChannel) RefreshNetwork() {
	if d.ctx.Err() != nil {
		return
	}
	if d.listenPort == 0 {
		d.rebindConn()
	}
	d.mu.Lock()
	d.discovered = make(map[string]*net.UDPAddr)
	d.tokens = make(map[string][]byte)
	d.startedAt = time.Now()
	d.mu.Unlock()

	d.refreshBootstrapRouters()
	d.queryAllHashes()
}

func (d *dhtChannel) Receive() <-chan Message { return d.recvCh }

func (d *dhtChannel) Close() error {
	d.cancel()
	if c := d.getConn(); c != nil {
		return c.Close()
	}
	return nil
}

func (d *dhtChannel) refreshBootstrapRouters() {
	if !d.refreshing.CompareAndSwap(false, true) {
		return
	}
	defer d.refreshing.Store(false)
	var targets []string
	if d.explicitBootstrap != "" {
		targets = []string{d.explicitBootstrap}
	} else {
		targets = append([]string(nil), defaultDHTRouters...)
	}
	var resolved []*net.UDPAddr
	for _, hostPort := range targets {
		resolved = append(resolved, resolveBootstrapAddrs(hostPort)...)
	}
	if len(resolved) == 0 {
		return
	}
	d.mu.Lock()
	for _, ua := range resolved {
		k := ua.String()
		if _, ok := d.routingNodes[k]; !ok {
			d.routingNodes[k] = dhtNode{addr: ua}
		}
	}
	d.mu.Unlock()
}

func (d *dhtChannel) crawlLoop() {
	d.queryAllHashes()
	fastTicker := time.NewTicker(5 * time.Second)
	defer fastTicker.Stop()
	lastQuery := time.Now()
	lastRefresh := time.Now()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-fastTicker.C:
			d.mu.RLock()
			discCount := len(d.discovered)
			nodeCount := len(d.routingNodes)
			startedAt := d.startedAt
			d.mu.RUnlock()
			if (discCount == 0 || nodeCount < 6) && time.Since(lastRefresh) >= 20*time.Second {
				lastRefresh = time.Now()
				go d.refreshBootstrapRouters()
			}
			interval := 15 * time.Second
			if discCount == 0 && time.Since(startedAt) < 60*time.Second {
				interval = 5 * time.Second
			}
			if time.Since(lastQuery) >= interval-100*time.Millisecond {
				lastQuery = time.Now()
				d.queryAllHashes()
			}
		}
	}
}

func xorLess(a, b, target [20]byte) bool {
	for i := 0; i < 20; i++ {
		da := a[i] ^ target[i]
		db := b[i] ^ target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

func (d *dhtChannel) queryAllHashes() {
	hashes := activeDHTInfoHashes(d.opts.Room, d.opts.Token)
	d.mu.RLock()
	nodes := make([]dhtNode, 0, len(d.routingNodes))
	for _, nd := range d.routingNodes {
		nodes = append(nodes, nd)
	}
	d.mu.RUnlock()

	for _, ih := range hashes {
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].hasID != nodes[j].hasID {
				return nodes[i].hasID
			}
			if !nodes[i].hasID {
				return false
			}
			return xorLess(nodes[i].id, nodes[j].id, ih)
		})
		limit := len(nodes)
		if limit > 24 {
			limit = 24
		}
		pkt := bencodeEncode(map[string]any{
			"t": randomDHTTid(),
			"y": "q",
			"q": "get_peers",
			"v": dhtClientVersion,
			"a": map[string]any{
				"id":        string(d.myID[:]),
				"info_hash": string(ih[:]),
			},
		})
		for _, nd := range nodes[:limit] {
			d.writeUDP(pkt, nd.addr)
		}
	}
}

func (d *dhtChannel) readLoop() {
	buf := make([]byte, 65535)
	for {
		c := d.getConn()
		if c == nil {
			if d.ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		n, remote, err := c.ReadFromUDP(buf)
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			// Socket may have been rebound by RefreshNetwork(); loop onto new conn.
			if d.getConn() == c {
				time.Sleep(25 * time.Millisecond)
			}
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		d.handlePacket(raw, remote)
	}
}

func (d *dhtChannel) handlePacket(raw []byte, remote *net.UDPAddr) {
	val, _, err := bencodeDecode(raw)
	if err != nil {
		return
	}
	dict, ok := val.(map[string]any)
	if !ok {
		return
	}
	y, _ := dict["y"].(string)
	switch y {
	case "q":
		args, _ := dict["a"].(map[string]any)
		if args != nil {
			if vStr, ok := args["v"].(string); ok && len(vStr) > 0 {
				if rawWire, err := base64.RawStdEncoding.DecodeString(vStr); err == nil {
					if msg, valid, err := d.codec.decode(rawWire); err == nil && valid {
						d.registerPeer(remote)
						select {
						case d.recvCh <- msg:
						default:
						}
						return
					}
				}
			}
		}
		// Reply politely as a standard BEP-5 node.
		tid, _ := dict["t"].(string)
		resp := bencodeEncode(map[string]any{
			"t": tid,
			"y": "r",
			"r": map[string]any{
				"id": string(d.myID[:]),
			},
		})
		d.writeUDP(resp, remote)

	case "r":
		r, _ := dict["r"].(map[string]any)
		if r == nil {
			return
		}
		if nodesStr, ok := r["nodes"].(string); ok {
			d.ingestCompactNodes([]byte(nodesStr), 26, 4)
		}
		if nodes6Str, ok := r["nodes6"].(string); ok {
			d.ingestCompactNodes([]byte(nodes6Str), 38, 16)
		}
		if tok, ok := r["token"].(string); ok && len(tok) > 0 && len(tok) <= 256 {
			tokCopy := []byte(tok)
			if remote != nil && isUsablePublicDHTIP(remote.IP, d.explicitBootstrap != "") {
				d.mu.Lock()
				if _, exists := d.tokens[remote.String()]; !exists && len(d.tokens) >= 512 {
					for k := range d.tokens {
						delete(d.tokens, k)
						break
					}
				}
				d.tokens[remote.String()] = tokCopy
				d.mu.Unlock()
			}
			d.announceToNode(remote, tokCopy)
		}
		if vals, ok := r["values"].([]any); ok {
			for _, item := range vals {
				if b, ok := item.(string); ok {
					if ua := parseCompactPeer([]byte(b)); ua != nil {
						d.registerPeer(ua)
					}
				}
			}
		}
	}
}

func (d *dhtChannel) announceToNode(remote *net.UDPAddr, token []byte) {
	hashes := activeDHTInfoHashes(d.opts.Room, d.opts.Token)
	for _, ih := range hashes {
		pkt := bencodeEncode(map[string]any{
			"t": randomDHTTid(),
			"y": "q",
			"q": "announce_peer",
			"v": dhtClientVersion,
			"a": map[string]any{
				"id":           string(d.myID[:]),
				"implied_port": 1,
				"info_hash":    string(ih[:]),
				"port":         0,
				"token":        string(token),
			},
		})
		d.writeUDP(pkt, remote)
	}
}

func (d *dhtChannel) registerPeer(ua *net.UDPAddr) {
	if ua == nil || ua.Port <= 0 || ua.Port > 65535 {
		return
	}
	if !isUsablePublicDHTIP(ua.IP, d.explicitBootstrap != "") {
		return
	}
	key := ua.String()
	d.mu.Lock()
	_, exists := d.discovered[key]
	if !exists && len(d.discovered) >= 512 {
		d.mu.Unlock()
		return
	}
	d.discovered[key] = ua
	var annCopy *Message
	if !exists && d.lastAnnounce != nil {
		cp := *d.lastAnnounce
		annCopy = &cp
	}
	var tok []byte
	if t := d.tokens[key]; len(t) > 0 {
		tok = append([]byte(nil), t...)
	}
	d.mu.Unlock()

	if !exists && annCopy != nil && d.codec != nil {
		if enc, err := d.codec.encode(*annCopy); err == nil {
			wrapped := base64.RawStdEncoding.EncodeToString(enc)
			pkt := d.buildPutPacket(wrapped, tok)
			d.writeUDP(pkt, ua)
		}
	}
}

func (d *dhtChannel) ingestCompactNodes(raw []byte, stride, ipLen int) {
	if len(raw) < stride {
		return
	}
	var cacheList []string
	var shouldSave bool
	var newlyAdded []*net.UDPAddr

	var discCount int
	d.mu.Lock()
	for i := 0; i+stride <= len(raw); i += stride {
		var nid [20]byte
		copy(nid[:], raw[i:i+20])
		ipBytes := raw[i+20 : i+20+ipLen]
		port := int(binary.BigEndian.Uint16(raw[i+20+ipLen : i+stride]))
		if port <= 0 {
			continue
		}
		ip := net.IP(append([]byte(nil), ipBytes...))
		if !isUsablePublicDHTIP(ip, d.explicitBootstrap != "") {
			continue
		}
		ua := &net.UDPAddr{IP: ip, Port: port}
		k := ua.String()
		if _, exists := d.routingNodes[k]; !exists && len(d.routingNodes) < 192 {
			d.routingNodes[k] = dhtNode{id: nid, addr: ua, hasID: true}
			if len(newlyAdded) < 8 {
				newlyAdded = append(newlyAdded, ua)
			}
		}
	}
	discCount = len(d.discovered)
	if d.explicitBootstrap == "" && (d.lastCacheSave.IsZero() || time.Since(d.lastCacheSave) > 60*time.Second) && len(d.routingNodes) > 4 {
		d.lastCacheSave = time.Now()
		shouldSave = true
		for k := range d.routingNodes {
			cacheList = append(cacheList, k)
		}
	}
	startedAt := d.startedAt
	d.mu.Unlock()

	if len(newlyAdded) > 0 && time.Since(startedAt) < 35*time.Second && (discCount == 0 || time.Since(startedAt) < 12*time.Second) {
		hashes := activeDHTInfoHashes(d.opts.Room, d.opts.Token)
		for _, ih := range hashes {
			pkt := bencodeEncode(map[string]any{
				"t": randomDHTTid(),
				"y": "q",
				"q": "get_peers",
				"v": dhtClientVersion,
				"a": map[string]any{
					"id":        string(d.myID[:]),
					"info_hash": string(ih[:]),
				},
			})
			for _, ua := range newlyAdded {
				d.writeUDP(pkt, ua)
			}
		}
	}

	if shouldSave {
		go saveDHTCache(cacheList)
	}
}

func parseCompactPeer(b []byte) *net.UDPAddr {
	switch len(b) {
	case 6:
		ip := net.IP(append([]byte(nil), b[:4]...))
		port := int(binary.BigEndian.Uint16(b[4:6]))
		if port <= 0 {
			return nil
		}
		return &net.UDPAddr{IP: ip, Port: port}
	case 18:
		ip := net.IP(append([]byte(nil), b[:16]...))
		port := int(binary.BigEndian.Uint16(b[16:18]))
		if port <= 0 {
			return nil
		}
		return &net.UDPAddr{IP: ip, Port: port}
	default:
		return nil
	}
}

func bencodeEncode(v any) []byte {
	var buf bytes.Buffer
	writeBencode(&buf, v)
	return buf.Bytes()
}

func writeBencode(buf *bytes.Buffer, v any) {
	switch x := v.(type) {
	case string:
		buf.WriteString(strconv.Itoa(len(x)))
		buf.WriteByte(':')
		buf.WriteString(x)
	case []byte:
		buf.WriteString(strconv.Itoa(len(x)))
		buf.WriteByte(':')
		buf.Write(x)
	case int:
		buf.WriteByte('i')
		buf.WriteString(strconv.Itoa(x))
		buf.WriteByte('e')
	case int64:
		buf.WriteByte('i')
		buf.WriteString(strconv.FormatInt(x, 10))
		buf.WriteByte('e')
	case []any:
		buf.WriteByte('l')
		for _, item := range x {
			writeBencode(buf, item)
		}
		buf.WriteByte('e')
	case map[string]any:
		buf.WriteByte('d')
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeBencode(buf, k)
			writeBencode(buf, x[k])
		}
		buf.WriteByte('e')
	}
}

const maxBencodeDepth = 16

func bencodeDecode(data []byte) (any, int, error) {
	return bencodeDecodeDepth(data, 0)
}

func bencodeDecodeDepth(data []byte, depth int) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("empty bencode")
	}
	if depth > maxBencodeDepth {
		return nil, 0, errors.New("bencode max nesting depth exceeded")
	}
	switch data[0] {
	case 'i':
		end := bytes.IndexByte(data[1:], 'e')
		if end <= 0 || end > 20 {
			return nil, 0, errors.New("invalid or unterminated bencode int")
		}
		numBytes := data[1 : 1+end]
		if (len(numBytes) > 1 && numBytes[0] == '0') || (len(numBytes) >= 2 && numBytes[0] == '-' && numBytes[1] == '0') {
			return nil, 0, errors.New("invalid leading zero in bencode int")
		}
		n, err := strconv.ParseInt(string(numBytes), 10, 64)
		if err != nil {
			return nil, 0, err
		}
		return n, end + 2, nil
	case 'l':
		var list []any
		pos := 1
		for pos < len(data) && data[pos] != 'e' {
			item, n, err := bencodeDecodeDepth(data[pos:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			list = append(list, item)
			pos += n
		}
		if pos >= len(data) || data[pos] != 'e' {
			return nil, 0, errors.New("unterminated bencode list")
		}
		return list, pos + 1, nil
	case 'd':
		m := make(map[string]any)
		pos := 1
		for pos < len(data) && data[pos] != 'e' {
			kRaw, kn, err := bencodeDecodeDepth(data[pos:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			k, ok := kRaw.(string)
			if !ok {
				return nil, 0, errors.New("non-string bencode dict key")
			}
			pos += kn
			v, vn, err := bencodeDecodeDepth(data[pos:], depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[k] = v
			pos += vn
		}
		if pos >= len(data) || data[pos] != 'e' {
			return nil, 0, errors.New("unterminated bencode dict")
		}
		return m, pos + 1, nil
	default:
		if data[0] < '0' || data[0] > '9' {
			return nil, 0, fmt.Errorf("invalid bencode prefix %q", data[0])
		}
		colon := bytes.IndexByte(data, ':')
		if colon <= 0 || colon > 10 {
			return nil, 0, errors.New("missing or oversized bencode string colon")
		}
		if colon > 1 && data[0] == '0' {
			return nil, 0, errors.New("leading zero in bencode string length")
		}
		l, err := strconv.Atoi(string(data[:colon]))
		if err != nil || l < 0 || colon+1+l > len(data) {
			return nil, 0, errors.New("invalid bencode string length")
		}
		return string(data[colon+1 : colon+1+l]), colon + 1 + l, nil
	}
}

func init() {
	_ = log.LstdFlags
}
