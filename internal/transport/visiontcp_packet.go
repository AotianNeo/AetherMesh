package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10

	visionTCPHeaderLen        = 20
	VisionTCPMaxDatagram      = 1340
	visionTCPWindowSize       = 65535
	visionTCPDatagramQueueCap = 4096
	visionTCPHalfOpenTTL      = 10 * time.Second
	visionTCPIdleTimeout      = 45 * time.Second
)

// TCPPacket represents a parsed IPv4/IPv6 TCP segment without IP header.
type TCPPacket struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	DataOff uint8
	Flags   uint8
	Window  uint16
	Urgent  uint16
	Options []byte
	Payload []byte
}

func normalizeVisionIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

// ComputeTCPChecksum computes the TCP checksum using RFC 793 (IPv4) or RFC 8200 (IPv6) pseudo-header.
func ComputeTCPChecksum(srcIP, dstIP net.IP, tcpSegment []byte) uint16 {
	var sum uint32
	s4 := srcIP.To4()
	d4 := dstIP.To4()
	if s4 != nil && d4 != nil {
		sum += uint32(s4[0])<<8 | uint32(s4[1])
		sum += uint32(s4[2])<<8 | uint32(s4[3])
		sum += uint32(d4[0])<<8 | uint32(d4[1])
		sum += uint32(d4[2])<<8 | uint32(d4[3])
		sum += uint32(6) // IPPROTO_TCP
		sum += uint32(len(tcpSegment))
	} else if s4 == nil && d4 == nil {
		s16 := srcIP.To16()
		d16 := dstIP.To16()
		if s16 == nil || d16 == nil {
			return 0
		}
		for i := 0; i < 16; i += 2 {
			sum += uint32(s16[i])<<8 | uint32(s16[i+1])
			sum += uint32(d16[i])<<8 | uint32(d16[i+1])
		}
		tcpLen := uint32(len(tcpSegment))
		sum += tcpLen >> 16
		sum += tcpLen & 0xffff
		sum += uint32(6) // Next Header = IPPROTO_TCP
	} else {
		return 0
	}

	for i := 0; i+1 < len(tcpSegment); i += 2 {
		sum += uint32(tcpSegment[i])<<8 | uint32(tcpSegment[i+1])
	}
	if len(tcpSegment)%2 == 1 {
		sum += uint32(tcpSegment[len(tcpSegment)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// BuildTCPPacket encodes a TCP segment with valid options padding and IPv4/IPv6 checksum.
func BuildTCPPacket(srcIP, dstIP net.IP, p TCPPacket) []byte {
	opts := p.Options
	if pad := len(opts) % 4; pad != 0 {
		opts = append(append([]byte(nil), opts...), make([]byte, 4-pad)...)
	}
	hdrLen := visionTCPHeaderLen + len(opts)
	seg := make([]byte, hdrLen+len(p.Payload))
	binary.BigEndian.PutUint16(seg[0:2], p.SrcPort)
	binary.BigEndian.PutUint16(seg[2:4], p.DstPort)
	binary.BigEndian.PutUint32(seg[4:8], p.Seq)
	binary.BigEndian.PutUint32(seg[8:12], p.Ack)
	seg[12] = uint8(hdrLen/4) << 4
	seg[13] = p.Flags
	win := p.Window
	if win == 0 {
		win = visionTCPWindowSize
	}
	binary.BigEndian.PutUint16(seg[14:16], win)
	binary.BigEndian.PutUint16(seg[18:20], p.Urgent)
	copy(seg[visionTCPHeaderLen:hdrLen], opts)
	copy(seg[hdrLen:], p.Payload)
	binary.BigEndian.PutUint16(seg[16:18], ComputeTCPChecksum(srcIP, dstIP, seg))
	return seg
}

// ParseTCPPacket decodes a raw TCP segment (starting at TCP header).
func ParseTCPPacket(raw []byte) (TCPPacket, error) {
	if len(raw) < visionTCPHeaderLen {
		return TCPPacket{}, fmt.Errorf("tcp packet too short: %d", len(raw))
	}
	hdrLen := int(raw[12]>>4) * 4
	if hdrLen < visionTCPHeaderLen || hdrLen > len(raw) {
		return TCPPacket{}, fmt.Errorf("invalid tcp header length: %d", hdrLen)
	}
	return TCPPacket{
		SrcPort: binary.BigEndian.Uint16(raw[0:2]),
		DstPort: binary.BigEndian.Uint16(raw[2:4]),
		Seq:     binary.BigEndian.Uint32(raw[4:8]),
		Ack:     binary.BigEndian.Uint32(raw[8:12]),
		DataOff: uint8(hdrLen / 4),
		Flags:   raw[13],
		Window:  binary.BigEndian.Uint16(raw[14:16]),
		Urgent:  binary.BigEndian.Uint16(raw[18:20]),
		Options: append([]byte(nil), raw[visionTCPHeaderLen:hdrLen]...),
		Payload: append([]byte(nil), raw[hdrLen:]...),
	}, nil
}

// parseLinuxRawIPv4TCPPacket extracts IPv4 addresses and the TCP segment from a raw
// IPv4 socket frame, guarding against GRO/LRO hardware offloads that set totalLen == 0
// or malformed IPv4 header lengths.
func parseLinuxRawIPv4TCPPacket(buf []byte) (srcIP, dstIP net.IP, pkt TCPPacket, ok bool) {
	n := len(buf)
	if n < 40 {
		return nil, nil, TCPPacket{}, false
	}
	if buf[0]>>4 != 4 {
		return nil, nil, TCPPacket{}, false
	}
	ihl := int(buf[0]&0x0f) * 4
	if ihl < 20 || ihl+visionTCPHeaderLen > n {
		return nil, nil, TCPPacket{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if totalLen == 0 || totalLen > n {
		totalLen = n
	}
	if totalLen < ihl+visionTCPHeaderLen {
		return nil, nil, TCPPacket{}, false
	}
	srcIP = net.IPv4(buf[12], buf[13], buf[14], buf[15]).To4()
	dstIP = net.IPv4(buf[16], buf[17], buf[18], buf[19]).To4()
	p, err := ParseTCPPacket(buf[ihl:totalLen])
	if err != nil {
		return nil, nil, TCPPacket{}, false
	}
	return srcIP, dstIP, p, true
}

// synTCPOptions builds standard MSS=1180 + NOP + WindowScale=7 TCP SYN options (8 bytes).
func synTCPOptions() []byte {
	return []byte{
		0x02, 0x04, 0x04, 0x9c, // MSS = 1180
		0x01,             // NOP
		0x03, 0x03, 0x07, // Window scale = 7
	}
}

func randomUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func randomKeepaliveDuration() time.Duration {
	var b [2]byte
	_, _ = rand.Read(b[:])
	ms := 12000 + int(binary.BigEndian.Uint16(b[:]))%6001 // 12s..18s
	return time.Duration(ms) * time.Millisecond
}

// PacketIO abstracts raw IP/TCP segment I/O for VisionTCP datagram connections.
type PacketIO interface {
	SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error
	LocalIP() net.IP
	LocalPort() uint16
	Close() error
}

type boundPacketIO struct {
	PacketIO
	localIP net.IP
}

func (b *boundPacketIO) LocalIP() net.IP { return b.localIP }

var _ net.Conn = (*VisionTCPConn)(nil)

// VisionTCPConn is a stateless per-peer datagram net.Conn wrapped in raw TCP headers.
// It performs only the 3-way handshake, rolling Seq/Ack maintenance, and 0-byte NAT keepalives.
// Reliability, ordering, fragmentation, and congestion control belong strictly to upper layers.
type VisionTCPConn struct {
	io         PacketIO
	remoteIP   net.IP
	remotePort uint16
	isClient   bool
	onClose    func()

	mu            sync.Mutex
	synSeq        uint32
	tcpSeq        uint32
	tcpAck        uint32
	established   bool
	closed        bool
	halfOpenTimer *time.Timer
	handshakeCh   chan struct{}
	handshakeOnce sync.Once

	rxCh         chan []byte
	lastRecvNano atomic.Int64

	deadlineMu         sync.Mutex
	readDeadline       time.Time
	writeDeadline      time.Time
	readDeadlineNotify chan struct{}

	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewVisionTCPConn initializes a stateless VisionTCP datagram connection.
// Call DialHandshake (client) or AcceptSYN (server) next.
func NewVisionTCPConn(pio PacketIO, remoteIP net.IP, remotePort uint16, isClient bool, onClose func()) *VisionTCPConn {
	c := &VisionTCPConn{
		io:                 pio,
		remoteIP:           normalizeVisionIP(remoteIP),
		remotePort:         remotePort,
		isClient:           isClient,
		onClose:            onClose,
		tcpSeq:             randomUint32(),
		handshakeCh:        make(chan struct{}),
		rxCh:               make(chan []byte, visionTCPDatagramQueueCap),
		readDeadlineNotify: make(chan struct{}),
		doneCh:             make(chan struct{}),
	}
	c.lastRecvNano.Store(time.Now().UnixNano())
	return c
}

func (c *VisionTCPConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: c.io.LocalIP(), Port: int(c.io.LocalPort())}
}

func (c *VisionTCPConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: c.remoteIP, Port: int(c.remotePort)}
}

func (c *VisionTCPConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *VisionTCPConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	old := c.readDeadlineNotify
	c.readDeadlineNotify = make(chan struct{})
	c.deadlineMu.Unlock()
	close(old)
	return nil
}

func (c *VisionTCPConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return nil
}

func (c *VisionTCPConn) sendTCPWithSeqAck(flags uint8, opts, payload []byte, seq, ack uint32) error {
	pkt := BuildTCPPacket(c.io.LocalIP(), c.remoteIP, TCPPacket{
		SrcPort: c.io.LocalPort(),
		DstPort: c.remotePort,
		Seq:     seq,
		Ack:     ack,
		Flags:   flags,
		Window:  visionTCPWindowSize,
		Options: opts,
		Payload: payload,
	})
	return c.io.SendPacket(c.remoteIP, c.remotePort, pkt)
}

// DialHandshake performs client-side VisionTCP 3-way handshake (SYN -> SYN-ACK -> ACK).
func (c *VisionTCPConn) DialHandshake(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	synSeq := c.tcpSeq
	c.synSeq = synSeq
	c.tcpSeq++
	c.mu.Unlock()

	for attempt := 0; attempt < 6; attempt++ {
		if err := c.sendTCPWithSeqAck(FlagSYN, synTCPOptions(), nil, synSeq, 0); err != nil {
			_ = c.Close()
			return err
		}
		timer := time.NewTimer(350 * time.Millisecond)
		select {
		case <-c.handshakeCh:
			timer.Stop()
			go c.keepaliveLoop()
			return nil
		case <-ctx.Done():
			timer.Stop()
			_ = c.Close()
			return ctx.Err()
		case <-c.doneCh:
			timer.Stop()
			return net.ErrClosed
		case <-timer.C:
		}
	}
	_ = c.Close()
	return fmt.Errorf("visiontcp handshake timeout with %s", net.JoinHostPort(c.remoteIP.String(), strconv.Itoa(int(c.remotePort))))
}

// AcceptSYN handles an incoming SYN on the server side and replies with SYN-ACK.
func (c *VisionTCPConn) AcceptSYN(syn TCPPacket) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	synSeq := c.tcpSeq
	c.synSeq = synSeq
	c.tcpSeq++
	c.tcpAck = syn.Seq + 1
	ack := c.tcpAck
	c.halfOpenTimer = time.AfterFunc(visionTCPHalfOpenTTL, func() {
		c.mu.Lock()
		est := c.established
		c.mu.Unlock()
		if !est {
			_ = c.Close()
		}
	})
	c.mu.Unlock()

	if err := c.sendTCPWithSeqAck(FlagSYN|FlagACK, synTCPOptions(), nil, synSeq, ack); err != nil {
		_ = c.Close()
		return err
	}
	go c.keepaliveLoop()
	return nil
}

// HandlePacket processes an incoming parsed TCPPacket belonging to this peer.
func (c *VisionTCPConn) HandlePacket(p TCPPacket) {
	if p.Flags&FlagRST != 0 {
		// VisionTCP never emits RST; ignore stray OS-kernel RSTs.
		return
	}
	c.lastRecvNano.Store(time.Now().UnixNano())

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}

	if c.isClient && !c.established && (p.Flags&(FlagSYN|FlagACK)) == (FlagSYN|FlagACK) {
		c.tcpAck = p.Seq + 1
		c.established = true
		c.handshakeOnce.Do(func() { close(c.handshakeCh) })
		seq := c.tcpSeq
		ack := c.tcpAck
		c.mu.Unlock()
		_ = c.sendTCPWithSeqAck(FlagACK, nil, nil, seq, ack)
		return
	}

	if !c.isClient && !c.established {
		if p.Flags&FlagSYN != 0 && p.Flags&FlagACK == 0 {
			// Retransmitted SYN before final ACK: re-emit SYN-ACK with the same synSeq.
			c.tcpAck = p.Seq + 1
			synSeq := c.synSeq
			ack := c.tcpAck
			c.mu.Unlock()
			_ = c.sendTCPWithSeqAck(FlagSYN|FlagACK, synTCPOptions(), nil, synSeq, ack)
			return
		}
		if p.Flags&FlagACK != 0 {
			c.established = true
			if c.halfOpenTimer != nil {
				c.halfOpenTimer.Stop()
				c.halfOpenTimer = nil
			}
			c.handshakeOnce.Do(func() { close(c.handshakeCh) })
		}
	}

	if len(p.Payload) > 0 {
		nextAck := p.Seq + uint32(len(p.Payload))
		if int32(nextAck-c.tcpAck) > 0 {
			c.tcpAck = nextAck
		}
	}
	seq := c.tcpSeq
	ack := c.tcpAck
	est := c.established
	c.mu.Unlock()

	if p.Flags&FlagFIN != 0 {
		_ = c.sendTCPWithSeqAck(FlagACK, nil, nil, seq, ack)
		_ = c.Close()
		return
	}

	if len(p.Payload) == 0 {
		// Reply once to a standard RFC 1122 0-byte keepalive probe (Seq == rcv_nxt - 1)
		// without advancing tcpSeq. Our reply uses Seq == tcpSeq so it never loops.
		if est && p.Flags == FlagACK && p.Seq == ack-1 {
			_ = c.sendTCPWithSeqAck(FlagACK, nil, nil, seq, ack)
		}
		return
	}

	dgram := make([]byte, len(p.Payload))
	copy(dgram, p.Payload)
	select {
	case c.rxCh <- dgram:
	default:
		// Tail-drop when receive queue is full; upper-layer transport handles recovery.
	}
}

func (c *VisionTCPConn) keepaliveLoop() {
	timer := time.NewTimer(randomKeepaliveDuration())
	defer timer.Stop()
	for {
		select {
		case <-c.doneCh:
			return
		case <-timer.C:
			c.mu.Lock()
			sendProbe := c.established && !c.closed
			seq := c.tcpSeq - 1
			ack := c.tcpAck
			c.mu.Unlock()
			if sendProbe {
				lastRecv := time.Unix(0, c.lastRecvNano.Load())
				if time.Since(lastRecv) > visionTCPIdleTimeout {
					_ = c.Close()
					return
				}
				// Standard RFC 1122 0-byte keepalive probe: does not advance tcpSeq.
				_ = c.sendTCPWithSeqAck(FlagACK, nil, nil, seq, ack)
			}
			timer.Reset(randomKeepaliveDuration())
		}
	}
}

func copyDatagram(dst, src []byte) (int, error) {
	n := copy(dst, src)
	if len(dst) < len(src) {
		return n, io.ErrShortBuffer
	}
	return n, nil
}

// Read returns one discrete datagram received over VisionTCP.
func (c *VisionTCPConn) Read(b []byte) (int, error) {
	select {
	case dgram := <-c.rxCh:
		return copyDatagram(b, dgram)
	default:
	}

	for {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			select {
			case dgram := <-c.rxCh:
				return copyDatagram(b, dgram)
			default:
				return 0, io.EOF
			}
		}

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
			case dgram := <-c.rxCh:
				timer.Stop()
				return copyDatagram(b, dgram)
			case <-c.doneCh:
				timer.Stop()
				select {
				case dgram := <-c.rxCh:
					return copyDatagram(b, dgram)
				default:
					return 0, io.EOF
				}
			case <-notify:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		}

		select {
		case dgram := <-c.rxCh:
			return copyDatagram(b, dgram)
		case <-c.doneCh:
			select {
			case dgram := <-c.rxCh:
				return copyDatagram(b, dgram)
			default:
				return 0, io.EOF
			}
		case <-notify:
			continue
		}
	}
}

// Write transmits one discrete datagram verbatim inside a raw TCP PSH|ACK segment.
func (c *VisionTCPConn) Write(b []byte) (int, error) {
	c.deadlineMu.Lock()
	wd := c.writeDeadline
	c.deadlineMu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}
	if len(b) > VisionTCPMaxDatagram {
		return 0, syscall.EMSGSIZE
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		c.mu.Unlock()
		return 0, nil
	}
	seq := c.tcpSeq
	ack := c.tcpAck
	c.tcpSeq += uint32(len(b))
	c.mu.Unlock()

	if err := c.sendTCPWithSeqAck(FlagPSH|FlagACK, nil, b, seq, ack); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Close tears down this VisionTCP datagram connection without blocking.
func (c *VisionTCPConn) Close() error {
	closedNow := false
	c.closeOnce.Do(func() {
		closedNow = true
		c.mu.Lock()
		wasEst := c.established
		seq := c.tcpSeq
		ack := c.tcpAck
		c.closed = true
		if c.halfOpenTimer != nil {
			c.halfOpenTimer.Stop()
			c.halfOpenTimer = nil
		}
		c.mu.Unlock()
		if wasEst {
			_ = c.sendTCPWithSeqAck(FlagFIN|FlagACK, nil, nil, seq, ack)
		}
		close(c.doneCh)
	})
	if closedNow {
		if c.onClose != nil {
			c.onClose()
		}
		if c.isClient {
			_ = c.io.Close()
		}
	}
	return nil
}

type visionAddressedDatagram struct {
	data []byte
	addr net.Addr
}

var _ net.PacketConn = (*VisionTCPPacketConn)(nil)

// VisionTCPPacketConn implements standard net.PacketConn by multiplexing stateless
// VisionTCPConn datagram peers over raw TCP headers.
type VisionTCPPacketConn struct {
	localAddr net.Addr
	acceptFn  func() (*VisionTCPConn, error)
	dialFn    func(ctx context.Context, addr string) (*VisionTCPConn, error)
	closeFn   func() error

	mu     sync.Mutex
	peers  map[string]*VisionTCPConn
	closed bool

	rxCh chan visionAddressedDatagram

	deadlineMu         sync.Mutex
	readDeadline       time.Time
	writeDeadline      time.Time
	readDeadlineNotify chan struct{}

	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewVisionTCPPacketConn constructs a net.PacketConn over VisionTCP accept/dial hooks.
func NewVisionTCPPacketConn(
	localAddr net.Addr,
	acceptFn func() (*VisionTCPConn, error),
	dialFn func(ctx context.Context, addr string) (*VisionTCPConn, error),
	closeFn func() error,
) *VisionTCPPacketConn {
	pc := &VisionTCPPacketConn{
		localAddr:          localAddr,
		acceptFn:           acceptFn,
		dialFn:             dialFn,
		closeFn:            closeFn,
		peers:              make(map[string]*VisionTCPConn),
		rxCh:               make(chan visionAddressedDatagram, 512),
		readDeadlineNotify: make(chan struct{}),
		doneCh:             make(chan struct{}),
	}
	if acceptFn != nil {
		go pc.acceptLoop()
	}
	return pc
}

func (p *VisionTCPPacketConn) acceptLoop() {
	for {
		conn, err := p.acceptFn()
		if err != nil {
			select {
			case <-p.doneCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		p.attachPeer(conn)
	}
}

func (p *VisionTCPPacketConn) attachPeer(conn *VisionTCPConn) {
	if conn == nil {
		return
	}
	key := conn.RemoteAddr().String()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	if prev, ok := p.peers[key]; ok && prev != conn {
		_ = prev.Close()
	}
	p.peers[key] = conn
	p.mu.Unlock()

	go p.pumpPeer(key, conn)
}

func (p *VisionTCPPacketConn) pumpPeer(key string, conn *VisionTCPConn) {
	buf := make([]byte, VisionTCPMaxDatagram)
	defer func() {
		p.mu.Lock()
		if p.peers[key] == conn {
			delete(p.peers, key)
		}
		p.mu.Unlock()
		_ = conn.Close()
	}()
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		cp := make([]byte, n)
		copy(cp, buf[:n])
		select {
		case p.rxCh <- visionAddressedDatagram{data: cp, addr: conn.RemoteAddr()}:
		case <-p.doneCh:
			return
		default:
			// Drop on full queue just like a kernel UDP socket buffer.
		}
	}
}

func (p *VisionTCPPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case item := <-p.rxCh:
		n, err := copyDatagram(b, item.data)
		return n, item.addr, err
	default:
	}

	for {
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return 0, nil, net.ErrClosed
		}

		p.deadlineMu.Lock()
		rd := p.readDeadline
		notify := p.readDeadlineNotify
		p.deadlineMu.Unlock()

		if !rd.IsZero() {
			rem := time.Until(rd)
			if rem <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case item := <-p.rxCh:
				timer.Stop()
				n, err := copyDatagram(b, item.data)
				return n, item.addr, err
			case <-p.doneCh:
				timer.Stop()
				return 0, nil, net.ErrClosed
			case <-notify:
				timer.Stop()
				continue
			case <-timer.C:
				return 0, nil, os.ErrDeadlineExceeded
			}
		}

		select {
		case item := <-p.rxCh:
			n, err := copyDatagram(b, item.data)
			return n, item.addr, err
		case <-p.doneCh:
			return 0, nil, net.ErrClosed
		case <-notify:
			continue
		}
	}
}

func (p *VisionTCPPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("visiontcp nil remote address")
	}
	p.deadlineMu.Lock()
	wd := p.writeDeadline
	p.deadlineMu.Unlock()
	if !wd.IsZero() && !time.Now().Before(wd) {
		return 0, os.ErrDeadlineExceeded
	}

	key := addr.String()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return 0, net.ErrClosed
	}
	peer := p.peers[key]
	p.mu.Unlock()

	if peer == nil {
		if p.dialFn == nil {
			return 0, fmt.Errorf("visiontcp unknown peer %s", key)
		}
		timeout := 3 * time.Second
		if !wd.IsZero() {
			if rem := time.Until(wd); rem < timeout {
				timeout = rem
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		conn, err := p.dialFn(ctx, key)
		cancel()
		if err != nil {
			return 0, err
		}
		p.attachPeer(conn)
		peer = conn
	}
	return peer.Write(b)
}

func (p *VisionTCPPacketConn) LocalAddr() net.Addr {
	return p.localAddr
}

func (p *VisionTCPPacketConn) SetDeadline(t time.Time) error {
	_ = p.SetReadDeadline(t)
	_ = p.SetWriteDeadline(t)
	return nil
}

func (p *VisionTCPPacketConn) SetReadDeadline(t time.Time) error {
	p.deadlineMu.Lock()
	p.readDeadline = t
	old := p.readDeadlineNotify
	p.readDeadlineNotify = make(chan struct{})
	p.deadlineMu.Unlock()
	close(old)
	return nil
}

func (p *VisionTCPPacketConn) SetWriteDeadline(t time.Time) error {
	p.deadlineMu.Lock()
	p.writeDeadline = t
	p.deadlineMu.Unlock()
	return nil
}

func (p *VisionTCPPacketConn) Close() error {
	var peers []*VisionTCPConn
	var closeErr error
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.closed = true
		peers = make([]*VisionTCPConn, 0, len(p.peers))
		for k, c := range p.peers {
			peers = append(peers, c)
			delete(p.peers, k)
		}
		p.mu.Unlock()
		close(p.doneCh)
		if p.closeFn != nil {
			closeErr = p.closeFn()
		}
	})
	for _, c := range peers {
		_ = c.Close()
	}
	return closeErr
}

var errVisionTCPClosed = errors.New("visiontcp session closed")
