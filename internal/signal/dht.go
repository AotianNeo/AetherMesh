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
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var defaultDHTRouters = []string{
	"router.bittorrent.com:6881",
	"dht.transmissionbt.com:6881",
	"router.utorrent.com:6881",
	"router.silotis.us:6881",
	"dht.aelitis.com:6881",
	"dht.libtorrent.org:25401",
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
	opts      Options
	codec     *codec
	conn      *net.UDPConn
	myID      [20]byte
	recvCh    chan Message
	startedAt time.Time

	ctx    context.Context
	cancel context.CancelFunc

	explicitBootstrap string

	mu              sync.RWMutex
	routingNodes    map[string]dhtNode
	discovered      map[string]*net.UDPAddr
	tokens          map[string][]byte
	lastAnnounceEnc []byte
	lastCacheSave   time.Time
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
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "aethermesh-dht-cache.json")
	}
	return filepath.Join(home, ".aethermesh", "dht-cache.json")
}

func loadDHTCache() []string {
	p := dhtCachePath()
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
		_ = os.WriteFile(p, b, 0o600)
	}
}

func resolveBootstrapAddrs(hostPort string) []*net.UDPAddr {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return nil
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		if ua, rErr := net.ResolveUDPAddr("udp", hostPort); rErr == nil {
			return []*net.UDPAddr{ua}
		}
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []*net.UDPAddr{{IP: ip, Port: port}}
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		if ua, rErr := net.ResolveUDPAddr("udp", hostPort); rErr == nil {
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
		d.lastAnnounceEnc = []byte(wrapped)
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
		_, _ = d.conn.WriteToUDP(pkt, tgt.addr)
	}
	return nil
}

func (d *dhtChannel) Receive() <-chan Message { return d.recvCh }

func (d *dhtChannel) Close() error {
	d.cancel()
	return d.conn.Close()
}

func (d *dhtChannel) refreshBootstrapRouters() {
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
			d.mu.RUnlock()
			if (discCount == 0 || nodeCount < 6) && time.Since(lastRefresh) >= 20*time.Second {
				lastRefresh = time.Now()
				go d.refreshBootstrapRouters()
			}
			interval := 15 * time.Second
			if discCount == 0 && time.Since(d.startedAt) < 60*time.Second {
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
			_, _ = d.conn.WriteToUDP(pkt, nd.addr)
		}
	}
}

func (d *dhtChannel) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := d.conn.ReadFromUDP(buf)
		if err != nil {
			if d.ctx.Err() != nil {
				return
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
		_, _ = d.conn.WriteToUDP(resp, remote)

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
		if tok, ok := r["token"].(string); ok && len(tok) > 0 {
			tokCopy := []byte(tok)
			if remote != nil {
				d.mu.Lock()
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
		_, _ = d.conn.WriteToUDP(pkt, remote)
	}
}

func (d *dhtChannel) registerPeer(ua *net.UDPAddr) {
	if ua == nil || ua.Port <= 0 {
		return
	}
	key := ua.String()
	d.mu.Lock()
	_, exists := d.discovered[key]
	d.discovered[key] = ua
	annEnc := d.lastAnnounceEnc
	var tok []byte
	if t := d.tokens[key]; len(t) > 0 {
		tok = append([]byte(nil), t...)
	}
	d.mu.Unlock()

	if !exists && len(annEnc) > 0 {
		pkt := d.buildPutPacket(string(annEnc), tok)
		_, _ = d.conn.WriteToUDP(pkt, ua)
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
	d.mu.Unlock()

	if len(newlyAdded) > 0 && time.Since(d.startedAt) < 35*time.Second && (discCount == 0 || time.Since(d.startedAt) < 12*time.Second) {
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
				_, _ = d.conn.WriteToUDP(pkt, ua)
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

func bencodeDecode(data []byte) (any, int, error) {
	if len(data) == 0 {
		return nil, 0, errors.New("empty bencode")
	}
	switch data[0] {
	case 'i':
		end := bytes.IndexByte(data[1:], 'e')
		if end < 0 {
			return nil, 0, errors.New("unterminated bencode int")
		}
		n, err := strconv.ParseInt(string(data[1:1+end]), 10, 64)
		if err != nil {
			return nil, 0, err
		}
		return n, end + 2, nil
	case 'l':
		var list []any
		pos := 1
		for pos < len(data) && data[pos] != 'e' {
			item, n, err := bencodeDecode(data[pos:])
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
			kRaw, kn, err := bencodeDecode(data[pos:])
			if err != nil {
				return nil, 0, err
			}
			k, ok := kRaw.(string)
			if !ok {
				return nil, 0, errors.New("non-string bencode dict key")
			}
			pos += kn
			v, vn, err := bencodeDecode(data[pos:])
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
		if colon < 0 {
			return nil, 0, errors.New("missing bencode string colon")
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
