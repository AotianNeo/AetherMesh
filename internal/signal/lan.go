package signal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/net/ipv4"
)

var lanDiscoveryPorts = []int{19530, 19531, 19532, 19533, 19534, 19535}

const (
	defaultMDNSMulticastIP = "224.0.0.251"
	defaultMDNSPort        = 5353
	mdnsServiceSuffix      = "_companion-link._tcp.local"
	lanPeerTTL             = 90 * time.Second
	mdnsPTRTTL             = 4500
	mdnsSRVTTL             = 120
	mdnsTXTTTL             = 4500
	mdnsATTL               = 120
)

// processMDNSInstance is a stable per-process instance label so beacons
// resemble persistent Bonjour advertisements rather than rotating every pulse.
var processMDNSInstance = randomHex(6)

type lanUnicastEnvelope struct {
	S string  `json:"s"`
	M Message `json:"m"`
}

type lanChannel struct {
	codec      *codec
	beaconKey  []byte
	mcast      *net.UDPAddr
	port       int
	instance   string
	mdnsConn   *net.UDPConn
	mcastConns []*net.UDPConn
	unicast    *net.UDPConn
	uport      uint16

	recvCh chan Message

	peerMu sync.Mutex
	peers  map[string]time.Time

	cookieMu   sync.Mutex
	ownCookies map[string]time.Time

	replyMu         sync.Mutex
	lastBeaconReply map[string]time.Time

	dedupMu sync.Mutex
	seen    map[string]time.Time

	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func parseLANURL(rawURL string) (*net.UDPAddr, int, error) {
	rest := strings.TrimPrefix(rawURL, "lan://")
	rest = strings.TrimPrefix(rest, "LAN://")
	rest = strings.TrimSpace(rest)
	rest = strings.TrimSuffix(rest, "/")

	host := defaultMDNSMulticastIP
	port := defaultMDNSPort

	if rest != "" && !strings.EqualFold(rest, "multicast") {
		if strings.HasPrefix(strings.ToLower(rest), "multicast:") {
			p, err := strconv.Atoi(strings.TrimPrefix(rest, "multicast:"))
			if err != nil || p <= 0 || p > 65535 {
				return nil, 0, fmt.Errorf("invalid LAN signal port in %q", rawURL)
			}
			port = p
		} else if h, pStr, err := net.SplitHostPort(rest); err == nil {
			if h != "" && !strings.EqualFold(h, "multicast") {
				host = h
			}
			p, err := strconv.Atoi(pStr)
			if err != nil || p <= 0 || p > 65535 {
				return nil, 0, fmt.Errorf("invalid LAN signal port in %q", rawURL)
			}
			port = p
		} else if ip := net.ParseIP(rest); ip != nil {
			host = ip.String()
		} else {
			return nil, 0, fmt.Errorf("invalid LAN signal URL %q", rawURL)
		}
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid LAN multicast IP %q", host)
	}
	return &net.UDPAddr{IP: ip, Port: port}, port, nil
}

func isLANInterface(iface net.Interface) bool {
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	name := strings.ToLower(iface.Name)
	for _, prefix := range []string{
		"lo", "utun", "tun", "tap", "wg", "tailscale",
		"docker", "br-", "veth",
		"vmnet", "awdl", "llw", "anpi",
	} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func deriveLANBeaconKey(room, token string) []byte {
	salt := sha256.Sum256([]byte("aethermesh-mdns-beacon-argon2id:" + room))
	return argon2.IDKey([]byte(token), salt[:], 3, 32*1024, 2, 32)
}

func computeBeaconTag(key []byte, day, rpBA string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("mdns-beacon-tag-v2:"))
	mac.Write([]byte(day))
	mac.Write([]byte(":"))
	mac.Write([]byte(rpBA))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

func verifyBeaconTag(key []byte, rpBA, rpHA string) bool {
	if len(rpBA) < 8 || len(rpHA) != 16 {
		return false
	}
	got, err := hex.DecodeString(rpHA)
	if err != nil || len(got) != 8 {
		return false
	}
	now := time.Now().UTC()
	for _, offset := range []time.Duration{0, -24 * time.Hour, 24 * time.Hour} {
		day := now.Add(offset).Format("2006-01-02")
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("mdns-beacon-tag-v2:"))
		mac.Write([]byte(day))
		mac.Write([]byte(":"))
		mac.Write([]byte(rpBA))
		expected := mac.Sum(nil)[:8]
		if hmac.Equal(got, expected) {
			return true
		}
	}
	return false
}

func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0)
	return out
}

func decodeDNSName(pkt []byte, offset int) (string, int, bool) {
	var labels []string
	cur := offset
	jumped := false
	nextOffset := 0
	totalLen := 0
	for steps := 0; steps < 64; steps++ {
		if cur < 0 || cur >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[cur])
		if l == 0 {
			if !jumped {
				nextOffset = cur + 1
			}
			return strings.Join(labels, "."), nextOffset, true
		}
		if (l & 0xC0) == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[cur+1])
			// RFC 1035 compression pointers must point strictly backward past the 12-byte header.
			if ptr < 12 || ptr >= cur {
				return "", 0, false
			}
			if !jumped {
				nextOffset = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if (l&0xC0) != 0 || l > 63 || cur+1+l > len(pkt) {
			return "", 0, false
		}
		totalLen += l + 1
		if totalLen > 255 {
			return "", 0, false
		}
		labels = append(labels, string(pkt[cur+1:cur+1+l]))
		cur += 1 + l
	}
	return "", 0, false
}

func udpLocalIPv4For(target string) net.IP {
	c, err := net.Dial("udp4", target)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.To4()
	}
	return nil
}

func localLANIPv4() net.IP {
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if !isLANInterface(iface) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() {
					return v4
				}
			}
		}
	}
	// Android API 30+ blocks netlink InterfaceAddrs for non-root apps; UDP route probe needs no netlink.
	if v4 := udpLocalIPv4For("1.1.1.1:53"); v4 != nil && !v4.IsLoopback() {
		return v4
	}
	return net.IPv4(127, 0, 0, 1)
}

// encodeMDNSBeacon builds a standard RFC 6762 mDNS response (Flags=0x8400)
// disguised as an Apple/Bonjour _companion-link._tcp.local advertisement
// containing PTR, SRV, TXT, and A records.
func encodeMDNSBeacon(instanceLabel string, port uint16, rpBA, rpHA string) []byte {
	return encodeMDNSBeaconWithIP(instanceLabel, port, localLANIPv4(), rpBA, rpHA)
}

func encodeMDNSBeaconWithIP(instanceLabel string, port uint16, ip net.IP, rpBA, rpHA string) []byte {
	svcFull := instanceLabel + "." + mdnsServiceSuffix
	targetHost := instanceLabel + ".local"

	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4(127, 0, 0, 1)
	}

	var buf []byte
	// DNS Header: ID=0, Flags=0x8400 (QR=1, AA=1), QD=0, AN=4, NS=0, AR=0
	buf = append(buf,
		0x00, 0x00,
		0x84, 0x00,
		0x00, 0x00,
		0x00, 0x04,
		0x00, 0x00,
		0x00, 0x00,
	)

	svcTypeWire := encodeDNSName(mdnsServiceSuffix)
	nameWire := encodeDNSName(svcFull)
	targetWire := encodeDNSName(targetHost)

	// Answer 1: PTR (Type 12, Class 0x0001 IN shared, TTL 4500)
	buf = append(buf, svcTypeWire...)
	buf = binary.BigEndian.AppendUint16(buf, 12)
	buf = binary.BigEndian.AppendUint16(buf, 0x0001)
	buf = binary.BigEndian.AppendUint32(buf, mdnsPTRTTL)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(nameWire)))
	buf = append(buf, nameWire...)

	// Answer 2: SRV (Type 33, Class 0x8001 IN+cache-flush, TTL 120)
	buf = append(buf, nameWire...)
	buf = binary.BigEndian.AppendUint16(buf, 33)
	buf = binary.BigEndian.AppendUint16(buf, 0x8001)
	buf = binary.BigEndian.AppendUint32(buf, mdnsSRVTTL)
	srvDataLen := 6 + len(targetWire)
	buf = binary.BigEndian.AppendUint16(buf, uint16(srvDataLen))
	buf = binary.BigEndian.AppendUint16(buf, 0) // priority
	buf = binary.BigEndian.AppendUint16(buf, 0) // weight
	buf = binary.BigEndian.AppendUint16(buf, port)
	buf = append(buf, targetWire...)

	// Answer 3: TXT (Type 16, Class 0x8001 IN+cache-flush, TTL 4500)
	kv1 := "rpBA=" + rpBA
	kv2 := "rpHA=" + rpHA
	txtLen := 1 + len(kv1) + 1 + len(kv2)
	buf = append(buf, nameWire...)
	buf = binary.BigEndian.AppendUint16(buf, 16)
	buf = binary.BigEndian.AppendUint16(buf, 0x8001)
	buf = binary.BigEndian.AppendUint32(buf, mdnsTXTTTL)
	buf = binary.BigEndian.AppendUint16(buf, uint16(txtLen))
	buf = append(buf, byte(len(kv1)))
	buf = append(buf, []byte(kv1)...)
	buf = append(buf, byte(len(kv2)))
	buf = append(buf, []byte(kv2)...)

	// Answer 4: A (Type 1, Class 0x8001 IN+cache-flush, TTL 120)
	buf = append(buf, targetWire...)
	buf = binary.BigEndian.AppendUint16(buf, 1)
	buf = binary.BigEndian.AppendUint16(buf, 0x8001)
	buf = binary.BigEndian.AppendUint32(buf, mdnsATTL)
	buf = binary.BigEndian.AppendUint16(buf, 4)
	buf = append(buf, ip4...)

	return buf
}

func parseMDNSBeacon(pkt []byte) (port uint16, rpBA, rpHA string, ok bool) {
	if len(pkt) < 12 {
		return 0, "", "", false
	}
	flags := binary.BigEndian.Uint16(pkt[2:4])
	if (flags & 0x8000) == 0 {
		return 0, "", "", false
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qdCount > 16 {
		return 0, "", "", false
	}
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, valid := decodeDNSName(pkt, off)
		if !valid || next+4 > len(pkt) {
			return 0, "", "", false
		}
		off = next + 4
	}

	totalRR := anCount + nsCount + arCount
	for i := 0; i < totalRR && i < 32; i++ {
		name, next, valid := decodeDNSName(pkt, off)
		if !valid || next+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		rdata := pkt[rdataOff : rdataOff+rdLen]
		off = rdataOff + rdLen

		if !strings.HasSuffix(strings.ToLower(name), "."+mdnsServiceSuffix) {
			continue
		}
		switch rrType {
		case 33: // SRV
			if len(rdata) >= 7 {
				port = binary.BigEndian.Uint16(rdata[4:6])
			}
		case 16: // TXT
			pos := 0
			for pos < len(rdata) {
				slen := int(rdata[pos])
				pos++
				if pos+slen > len(rdata) {
					break
				}
				entry := string(rdata[pos : pos+slen])
				pos += slen
				if strings.HasPrefix(entry, "rpBA=") {
					rpBA = strings.TrimPrefix(entry, "rpBA=")
				} else if strings.HasPrefix(entry, "rpHA=") {
					rpHA = strings.TrimPrefix(entry, "rpHA=")
				}
			}
		}
	}

	if port == 0 || rpBA == "" || rpHA == "" {
		return 0, "", "", false
	}
	return port, rpBA, rpHA, true
}

func sealLANUnicast(key []byte, aad []byte, env lanUnicastEnvelope) ([]byte, error) {
	if env.M.Timestamp == 0 {
		env.M.Timestamp = time.Now().Unix()
	}
	plainJSON, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(plainJSON) > 65000 {
		return nil, errors.New("lan unicast payload too large")
	}

	padN := 16
	if nBig, err := rand.Int(rand.Reader, big.NewInt(49)); err == nil {
		padN += int(nBig.Int64())
	}

	plain := make([]byte, 2+len(plainJSON)+padN)
	binary.BigEndian.PutUint16(plain[:2], uint16(len(plainJSON)))
	copy(plain[2:], plainJSON)
	_, _ = rand.Read(plain[2+len(plainJSON):])

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nonce, nonce, plain, aad)
	return sealed, nil
}

func openLANUnicast(key []byte, aad []byte, pkt []byte) (lanUnicastEnvelope, error) {
	var env lanUnicastEnvelope
	block, err := aes.NewCipher(key)
	if err != nil {
		return env, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return env, err
	}
	ns := gcm.NonceSize()
	if len(pkt) < ns+gcm.Overhead()+2 {
		return env, errors.New("short lan unicast packet")
	}
	plain, err := gcm.Open(nil, pkt[:ns], pkt[ns:], aad)
	if err != nil {
		return env, err
	}
	if len(plain) < 2 {
		return env, errors.New("invalid lan unicast plaintext")
	}
	msgLen := int(binary.BigEndian.Uint16(plain[:2]))
	if msgLen <= 0 || 2+msgLen > len(plain) {
		return env, errors.New("corrupt lan unicast length")
	}
	if err := json.Unmarshal(plain[2:2+msgLen], &env); err != nil {
		return env, err
	}
	if env.M.Timestamp <= 0 || math.Abs(float64(time.Now().Unix()-env.M.Timestamp)) > signalSkewWindowSeconds {
		return env, errors.New("stale lan unicast timestamp")
	}
	return env, nil
}

func bindLANUnicastSocket() (*net.UDPConn, error) {
	for _, p := range lanDiscoveryPorts {
		if uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: p}); err == nil {
			return uc, nil
		}
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
}

func hasQEMUGuestIPv4() bool {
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
	if v4 := udpLocalIPv4For("10.0.2.2:53"); v4 != nil && v4[0] == 10 && v4[1] == 0 && v4[2] == 2 {
		return true
	}
	return false
}

func connectLAN(ctx context.Context, opts Options) (Channel, error) {
	mcastAddr, port, err := parseLANURL(opts.URL)
	if err != nil {
		return nil, err
	}
	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		return nil, err
	}
	beaconKey := deriveLANBeaconKey(opts.Room, opts.Token)

	uc, err := bindLANUnicastSocket()
	if err != nil {
		clear(beaconKey)
		return nil, fmt.Errorf("bind lan unicast socket: %w", err)
	}
	uport := uint16(uc.LocalAddr().(*net.UDPAddr).Port)

	ifaces, _ := net.Interfaces()
	var mdnsConn *net.UDPConn
	lc := net.ListenConfig{Control: setLANReuseSockOpt}
	if pc, err := lc.ListenPacket(ctx, "udp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port))); err == nil {
		if udpConn, ok := pc.(*net.UDPConn); ok {
			_ = udpConn.SetReadBuffer(256 * 1024)
			pconn := ipv4.NewPacketConn(udpConn)
			_ = pconn.SetMulticastLoopback(true)
			groupAddr := &net.UDPAddr{IP: mcastAddr.IP}
			for _, iface := range ifaces {
				if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 {
					continue
				}
				if iface.Flags&net.FlagLoopback == 0 && !isLANInterface(iface) {
					continue
				}
				ifaceCopy := iface
				_ = pconn.JoinGroup(&ifaceCopy, groupAddr)
			}
			mdnsConn = udpConn
		} else {
			_ = pc.Close()
		}
	}

	var mcastConns []*net.UDPConn
	joinedAny := false
	for _, iface := range ifaces {
		if !isLANInterface(iface) || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		ifaceCopy := iface
		if mcConn, err := net.ListenMulticastUDP("udp4", &ifaceCopy, mcastAddr); err == nil {
			_ = mcConn.SetReadBuffer(256 * 1024)
			mcastConns = append(mcastConns, mcConn)
			joinedAny = true
		}
	}
	if !joinedAny {
		if mcConn, err := net.ListenMulticastUDP("udp4", nil, mcastAddr); err == nil {
			_ = mcConn.SetReadBuffer(256 * 1024)
			mcastConns = append(mcastConns, mcConn)
		}
	}

	if len(mcastConns) == 0 && mdnsConn == nil {
		// Unicast local/QEMU discovery on uc still keeps LAN signaling usable.
		mdnsConn = nil
	}

	lctx, cancel := context.WithCancel(context.Background())
	ch := &lanChannel{
		codec:           c,
		beaconKey:       beaconKey,
		mcast:           mcastAddr,
		port:            port,
		instance:        processMDNSInstance,
		mdnsConn:        mdnsConn,
		mcastConns:      mcastConns,
		unicast:         uc,
		uport:           uport,
		recvCh:          make(chan Message, 128),
		peers:           make(map[string]time.Time),
		ownCookies:      make(map[string]time.Time),
		lastBeaconReply: make(map[string]time.Time),
		seen:            make(map[string]time.Time),
		ctx:             lctx,
		cancel:          cancel,
	}

	if mdnsConn != nil {
		ch.wg.Add(1)
		go ch.readMDNSLoop(mdnsConn)
	}
	for _, mc := range mcastConns {
		ch.wg.Add(1)
		go ch.readMDNSLoop(mc)
	}
	ch.wg.Add(1)
	go ch.readUnicastLoop()
	ch.wg.Add(1)
	go ch.beaconLoop()

	go func() {
		ch.wg.Wait()
		clear(ch.beaconKey)
		close(ch.recvCh)
	}()

	return ch, nil
}

func (l *lanChannel) recordOwnCookie(cookie string) {
	now := time.Now()
	l.cookieMu.Lock()
	for k, ts := range l.ownCookies {
		if now.Sub(ts) > 2*time.Minute {
			delete(l.ownCookies, k)
		}
	}
	l.ownCookies[cookie] = now
	l.cookieMu.Unlock()
}

func (l *lanChannel) isOwnCookie(cookie string) bool {
	l.cookieMu.Lock()
	_, ok := l.ownCookies[cookie]
	l.cookieMu.Unlock()
	return ok
}

func (l *lanChannel) addPeer(addr string) {
	l.peerMu.Lock()
	l.peers[addr] = time.Now()
	l.peerMu.Unlock()
}

func (l *lanChannel) activePeers() []*net.UDPAddr {
	now := time.Now()
	l.peerMu.Lock()
	var out []*net.UDPAddr
	for addr, ts := range l.peers {
		if now.Sub(ts) > lanPeerTTL {
			delete(l.peers, addr)
			continue
		}
		if ua, err := net.ResolveUDPAddr("udp4", addr); err == nil {
			out = append(out, ua)
		}
	}
	l.peerMu.Unlock()
	return out
}

func (l *lanChannel) buildBeaconPacket() []byte {
	rpBA := randomHex(8)
	day := time.Now().UTC().Format("2006-01-02")
	rpHA := computeBeaconTag(l.beaconKey, day, rpBA)
	l.recordOwnCookie(rpBA)
	return encodeMDNSBeacon(l.instance, l.uport, rpBA, rpHA)
}

func (l *lanChannel) sendBeacon() {
	pkt := l.buildBeaconPacket()

	// 1. Send multicast explicitly out each physical LAN interface so third-party TUN adapters
	//    cannot swallow 224.0.0.251:5353 beacons.
	sentAnyIface := false
	if ifaces, err := net.Interfaces(); err == nil {
		pconn := ipv4.NewPacketConn(l.unicast)
		_ = pconn.SetMulticastLoopback(true)
		for _, iface := range ifaces {
			if !isLANInterface(iface) || iface.Flags&net.FlagMulticast == 0 {
				continue
			}
			ifaceCopy := iface
			if pconn.SetMulticastInterface(&ifaceCopy) == nil {
				if _, err := l.unicast.WriteToUDP(pkt, l.mcast); err == nil {
					sentAnyIface = true
				}
			}
		}
	}
	if !sentAnyIface {
		if l.mdnsConn != nil {
			_, _ = l.mdnsConn.WriteToUDP(pkt, l.mcast)
		} else {
			_, _ = l.unicast.WriteToUDP(pkt, l.mcast)
		}
	}

	// 2. Unicast discovery probes on loopback (co-hosted Desktop <-> iOS Simulator).
	for _, p := range lanDiscoveryPorts {
		if p == int(l.uport) {
			continue
		}
		_, _ = l.unicast.WriteToUDP(pkt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p})
	}

	// 3. Unicast discovery probes across QEMU SLIRP host gateway (Android AVD 10.0.2.15 -> 10.0.2.2).
	if hasQEMUGuestIPv4() {
		for _, p := range lanDiscoveryPorts {
			_, _ = l.unicast.WriteToUDP(pkt, &net.UDPAddr{IP: net.IPv4(10, 0, 2, 2), Port: p})
		}
	}
}

func jitterDuration(minMs, maxMs int64) time.Duration {
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	nBig, err := rand.Int(rand.Reader, big.NewInt(maxMs-minMs+1))
	if err != nil {
		return time.Duration(minMs) * time.Millisecond
	}
	return time.Duration(minMs+nBig.Int64()) * time.Millisecond
}

func (l *lanChannel) beaconLoop() {
	defer l.wg.Done()
	l.sendBeacon()

	select {
	case <-l.ctx.Done():
		return
	case <-time.After(jitterDuration(800, 2200)):
	}
	l.sendBeacon()

	for {
		wait := jitterDuration(5000, 9000)
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(wait):
			l.sendBeacon()
		}
	}
}

func (l *lanChannel) readMDNSLoop(mc *net.UDPConn) {
	defer l.wg.Done()
	buf := make([]byte, 8192)
	for {
		n, src, err := mc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if src == nil || src.IP == nil {
			continue
		}
		srvPort, rpBA, rpHA, ok := parseMDNSBeacon(buf[:n])
		if !ok || l.isOwnCookie(rpBA) {
			continue
		}
		if !verifyBeaconTag(l.beaconKey, rpBA, rpHA) {
			continue
		}
		srcV4 := src.IP.To4()
		if srcV4 == nil {
			continue
		}
		peerAddr := net.JoinHostPort(srcV4.String(), strconv.Itoa(int(srvPort)))
		l.addPeer(peerAddr)
	}
}

func (l *lanChannel) maybeReplyBeacon(src *net.UDPAddr) {
	if src == nil || src.IP == nil || src.Port <= 0 {
		return
	}
	key := src.String()
	now := time.Now()
	l.replyMu.Lock()
	if ts, ok := l.lastBeaconReply[key]; ok && now.Sub(ts) < 2*time.Second {
		l.replyMu.Unlock()
		return
	}
	if len(l.lastBeaconReply) > 64 {
		for k, ts := range l.lastBeaconReply {
			if now.Sub(ts) > 30*time.Second {
				delete(l.lastBeaconReply, k)
			}
		}
	}
	l.lastBeaconReply[key] = now
	l.replyMu.Unlock()

	pkt := l.buildBeaconPacket()
	_, _ = l.unicast.WriteToUDP(pkt, src)
}

func (l *lanChannel) readUnicastLoop() {
	defer l.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, src, err := l.unicast.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]
		env, err := openLANUnicast(l.codec.key, []byte(l.codec.topic), pkt)
		if err != nil {
			// Accept unicast mDNS discovery probes on the unicast socket (used across loopback & QEMU SLIRP).
			if srvPort, rpBA, rpHA, ok := parseMDNSBeacon(pkt); ok && !l.isOwnCookie(rpBA) && verifyBeaconTag(l.beaconKey, rpBA, rpHA) {
				if src != nil && src.IP != nil && src.Port > 0 {
					if srcV4 := src.IP.To4(); srcV4 != nil {
						l.addPeer(net.JoinHostPort(srcV4.String(), strconv.Itoa(src.Port)))
						if !srcV4.IsLoopback() && srvPort > 0 && int(srvPort) != src.Port {
							l.addPeer(net.JoinHostPort(srcV4.String(), strconv.Itoa(int(srvPort))))
						}
						l.maybeReplyBeacon(src)
					}
				}
			}
			continue
		}
		if env.S == l.codec.senderID || l.isDuplicate(pkt) {
			continue
		}
		// Reverse peer learning: even if multicast was dropped one-way,
		// receiving a valid encrypted unicast learns the sender's address.
		if src != nil && src.IP != nil && src.Port > 0 {
			if srcV4 := src.IP.To4(); srcV4 != nil {
				l.addPeer(net.JoinHostPort(srcV4.String(), strconv.Itoa(src.Port)))
			}
		}
		select {
		case l.recvCh <- env.M:
		default:
		}
	}
}

func (l *lanChannel) isDuplicate(pkt []byte) bool {
	const lanReplayTTL = 200 * time.Second
	const lanReplayMax = 2048

	sum := sha256.Sum256(pkt)
	key := hex.EncodeToString(sum[:16])
	now := time.Now()

	l.dedupMu.Lock()
	defer l.dedupMu.Unlock()
	if ts, exists := l.seen[key]; exists && now.Sub(ts) <= lanReplayTTL {
		return true
	}
	if len(l.seen) >= 256 {
		for k, ts := range l.seen {
			if now.Sub(ts) > lanReplayTTL {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= lanReplayMax {
			evicted := 0
			for k := range l.seen {
				delete(l.seen, k)
				evicted++
				if evicted >= lanReplayMax/2 {
					break
				}
			}
		}
	}
	l.seen[key] = now
	return false
}

func (l *lanChannel) Send(ctx context.Context, msg Message) error {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return errors.New("lan signal channel closed")
	}

	if msg.Timestamp == 0 {
		msg.Timestamp = time.Now().Unix()
	}
	pkt, err := sealLANUnicast(l.codec.key, []byte(l.codec.topic), lanUnicastEnvelope{
		S: l.codec.senderID,
		M: msg,
	})
	if err != nil {
		return err
	}

	peers := l.activePeers()
	if len(peers) == 0 {
		l.sendBeacon()
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			peers = l.activePeers()
			if len(peers) > 0 {
				break
			}
			select {
			case <-ctx.Done():
				return nil
			case <-l.ctx.Done():
				return nil
			case <-time.After(25 * time.Millisecond):
			}
		}
	}

	for _, dst := range peers {
		_, _ = l.unicast.WriteToUDP(pkt, dst)
	}
	return nil
}

func (l *lanChannel) Receive() <-chan Message {
	return l.recvCh
}

func (l *lanChannel) RefreshNetwork() {
	l.sendBeacon()
}

func (l *lanChannel) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()

	if l.cancel != nil {
		l.cancel()
	}
	_ = l.unicast.Close()
	if l.mdnsConn != nil {
		_ = l.mdnsConn.Close()
	}
	for _, mc := range l.mcastConns {
		_ = mc.Close()
	}
	return nil
}
