package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10

	visionTCPHeaderLen  = 20
	visionTCPSegmentMax = 1140 // Keep total IPv4+TCP+ARQ well under 1200B PPPoE/tunnel MTU
	arqHeaderLen        = 12   // type(1) + flags(1) + seq(4) + ack(4) + dataLen(2)
	arqMagicFlag        = 0xA0
	arqDataPacket       = 1
	arqAckPacket        = 2

	visionTCPInitialRTO   = 450 * time.Millisecond
	visionTCPMaxRTO       = 2500 * time.Millisecond
	visionTCPMaxRetries   = 14
	visionTCPKeepalive    = 15 * time.Second
	visionTCPWindowSize   = 65535
	visionTCPMaxInflight  = 32
	visionTCPMaxReorder   = 256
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

// synTCPOptions builds standard MSS=1180 + NOP + WindowScale=7 TCP SYN options (8 bytes).
func synTCPOptions() []byte {
	return []byte{
		0x02, 0x04, 0x04, 0x9c, // MSS = 1180
		0x01,                   // NOP
		0x03, 0x03, 0x07,       // Window scale = 7
	}
}

func randomUint32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

// PacketIO abstracts raw IP/TCP segment I/O for VisionTCP sessions.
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

type visionTCPInflight struct {
	seq     uint32
	tcpSeq  uint32
	payload []byte // ARQ-wrapped segment payload
	sentAt  time.Time
	rto     time.Duration
	retries int
}

// VisionTCPSession implements FrameConn over VisionTCP 3-way handshake + lightweight ARQ.
type VisionTCPSession struct {
	io         PacketIO
	remoteIP   net.IP
	remotePort uint16
	isClient   bool

	mu            sync.Mutex
	tcpSeq        uint32
	tcpAck        uint32
	established   bool
	closed        bool
	handshakeCh   chan struct{}
	handshakeOnce sync.Once

	// ARQ send state
	nextSendSeq uint32
	sendUnacked uint32
	inflight    map[uint32]*visionTCPInflight
	sendSpaceCh chan struct{}

	// ARQ receive state
	nextRecvSeq uint32
	reorderBuf  map[uint32][]byte
	rxRawBuf    []byte
	streamBuf   bytes.Buffer
	recvNotify  chan struct{}
	readMu      sync.Mutex
	writeMu     sync.Mutex

	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewVisionTCPSession initializes a VisionTCP session. Call DialHandshake or AcceptSYN next.
func NewVisionTCPSession(pio PacketIO, remoteIP net.IP, remotePort uint16, isClient bool) *VisionTCPSession {
	return &VisionTCPSession{
		io:          pio,
		remoteIP:    normalizeVisionIP(remoteIP),
		remotePort:  remotePort,
		isClient:    isClient,
		tcpSeq:      randomUint32(),
		handshakeCh: make(chan struct{}),
		inflight:    make(map[uint32]*visionTCPInflight),
		sendSpaceCh: make(chan struct{}, 1),
		reorderBuf:  make(map[uint32][]byte),
		recvNotify:  make(chan struct{}, 1),
		doneCh:      make(chan struct{}),
	}
}

func (s *VisionTCPSession) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: s.io.LocalIP(), Port: int(s.io.LocalPort())}
}

func (s *VisionTCPSession) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: s.remoteIP, Port: int(s.remotePort)}
}

func (s *VisionTCPSession) TransportName() string {
	return "visiontcp"
}

func (s *VisionTCPSession) sendTCP(flags uint8, opts, payload []byte) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	seq := s.tcpSeq
	ack := s.tcpAck
	if flags&FlagSYN != 0 {
		s.tcpSeq++
	} else if len(payload) > 0 {
		s.tcpSeq += uint32(len(payload))
	}
	s.mu.Unlock()

	pkt := BuildTCPPacket(s.io.LocalIP(), s.remoteIP, TCPPacket{
		SrcPort: s.io.LocalPort(),
		DstPort: s.remotePort,
		Seq:     seq,
		Ack:     ack,
		Flags:   flags,
		Window:  visionTCPWindowSize,
		Options: opts,
		Payload: payload,
	})
	return s.io.SendPacket(s.remoteIP, s.remotePort, pkt)
}

func (s *VisionTCPSession) sendTCPWithSeq(flags uint8, opts, payload []byte, fixedSeq uint32) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	ack := s.tcpAck
	s.mu.Unlock()

	pkt := BuildTCPPacket(s.io.LocalIP(), s.remoteIP, TCPPacket{
		SrcPort: s.io.LocalPort(),
		DstPort: s.remotePort,
		Seq:     fixedSeq,
		Ack:     ack,
		Flags:   flags,
		Window:  visionTCPWindowSize,
		Options: opts,
		Payload: payload,
	})
	return s.io.SendPacket(s.remoteIP, s.remotePort, pkt)
}

// DialHandshake performs client-side VisionTCP 3-way handshake (SYN -> SYN-ACK -> ACK).
func (s *VisionTCPSession) DialHandshake(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	synSeq := s.tcpSeq
	s.tcpSeq++
	s.mu.Unlock()

	for attempt := 0; attempt < 6; attempt++ {
		if err := s.sendTCPWithSeq(FlagSYN, synTCPOptions(), nil, synSeq); err != nil {
			_ = s.Close()
			return err
		}
		select {
		case <-s.handshakeCh:
			go s.maintenanceLoop()
			return nil
		case <-ctx.Done():
			_ = s.Close()
			return ctx.Err()
		case <-s.doneCh:
			return net.ErrClosed
		case <-time.After(350 * time.Millisecond):
		}
	}
	_ = s.Close()
	return fmt.Errorf("visiontcp handshake timeout with %s", net.JoinHostPort(s.remoteIP.String(), strconv.Itoa(int(s.remotePort))))
}

// AcceptSYN handles an incoming SYN on the server side and replies with SYN-ACK.
func (s *VisionTCPSession) AcceptSYN(syn TCPPacket) error {
	s.mu.Lock()
	s.tcpAck = syn.Seq + 1
	s.mu.Unlock()
	if err := s.sendTCP(FlagSYN|FlagACK, synTCPOptions(), nil); err != nil {
		return err
	}
	go s.maintenanceLoop()
	return nil
}

// HandlePacket processes an incoming parsed TCPPacket belonging to this session.
func (s *VisionTCPSession) HandlePacket(p TCPPacket) {
	if p.Flags&FlagRST != 0 {
		// VisionTCP never emits RST; ignore stray OS-kernel RSTs.
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}

	if s.isClient && !s.established && (p.Flags&(FlagSYN|FlagACK)) == (FlagSYN|FlagACK) {
		s.tcpAck = p.Seq + 1
		s.established = true
		s.handshakeOnce.Do(func() { close(s.handshakeCh) })
		s.mu.Unlock()
		_ = s.sendTCP(FlagACK, nil, nil)
		return
	}

	if !s.isClient && !s.established {
		if p.Flags&FlagSYN != 0 {
			// Retransmitted SYN before ACK
			s.tcpAck = p.Seq + 1
			s.mu.Unlock()
			_ = s.sendTCP(FlagSYN|FlagACK, synTCPOptions(), nil)
			return
		}
		if p.Flags&FlagACK != 0 {
			s.established = true
			s.handshakeOnce.Do(func() { close(s.handshakeCh) })
		}
	}

	if len(p.Payload) > 0 {
		nextAck := p.Seq + uint32(len(p.Payload))
		if int32(nextAck-s.tcpAck) > 0 {
			s.tcpAck = nextAck
		}
	}
	s.mu.Unlock()

	if p.Flags&FlagFIN != 0 {
		_ = s.sendTCP(FlagACK, nil, nil)
		_ = s.Close()
		return
	}

	if len(p.Payload) < 1 {
		return
	}

	// Fast path: aligned single-frame segment on unbuffered connection (common on raw/direct links).
	s.mu.Lock()
	unbuffered := len(s.rxRawBuf) == 0
	s.mu.Unlock()
	if unbuffered && len(p.Payload) >= arqHeaderLen && p.Payload[1] == arqMagicFlag {
		dataLen := int(binary.BigEndian.Uint16(p.Payload[10:12]))
		if arqHeaderLen+dataLen == len(p.Payload) {
			pktType := p.Payload[0]
			seq := binary.BigEndian.Uint32(p.Payload[2:6])
			ack := binary.BigEndian.Uint32(p.Payload[6:10])
			s.processARQFrame(pktType, seq, ack, p.Payload[arqHeaderLen:])
			return
		}
	}

	// Coalesced/split stream reassembly path (handles GRO/LRO or user-space TUN TCP stacks).
	type parsedARQ struct {
		pktType byte
		seq     uint32
		ack     uint32
		data    []byte
	}
	var frames []parsedARQ

	s.mu.Lock()
	if len(s.rxRawBuf)+len(p.Payload) > 64*1024 {
		s.rxRawBuf = s.rxRawBuf[:0]
	}
	s.rxRawBuf = append(s.rxRawBuf, p.Payload...)
	for len(s.rxRawBuf) >= arqHeaderLen {
		if s.rxRawBuf[1] != arqMagicFlag || (s.rxRawBuf[0] != arqDataPacket && s.rxRawBuf[0] != arqAckPacket) {
			// Re-sync forward to next candidate magic byte at offset 1.
			nextSync := -1
			for i := 1; i+1 < len(s.rxRawBuf); i++ {
				if s.rxRawBuf[i+1] == arqMagicFlag && (s.rxRawBuf[i] == arqDataPacket || s.rxRawBuf[i] == arqAckPacket) {
					nextSync = i
					break
				}
			}
			if nextSync < 0 {
				if len(s.rxRawBuf) > 1 {
					s.rxRawBuf = s.rxRawBuf[len(s.rxRawBuf)-1:]
				}
				break
			}
			s.rxRawBuf = s.rxRawBuf[nextSync:]
			if len(s.rxRawBuf) < arqHeaderLen {
				break
			}
		}
		dataLen := int(binary.BigEndian.Uint16(s.rxRawBuf[10:12]))
		totalLen := arqHeaderLen + dataLen
		if dataLen > visionTCPSegmentMax+64 {
			s.rxRawBuf = s.rxRawBuf[1:]
			continue
		}
		if len(s.rxRawBuf) < totalLen {
			break
		}
		pktType := s.rxRawBuf[0]
		seq := binary.BigEndian.Uint32(s.rxRawBuf[2:6])
		ack := binary.BigEndian.Uint32(s.rxRawBuf[6:10])
		data := make([]byte, dataLen)
		copy(data, s.rxRawBuf[arqHeaderLen:totalLen])
		frames = append(frames, parsedARQ{pktType: pktType, seq: seq, ack: ack, data: data})
		rem := len(s.rxRawBuf) - totalLen
		if rem > 0 {
			copy(s.rxRawBuf, s.rxRawBuf[totalLen:])
		}
		s.rxRawBuf = s.rxRawBuf[:rem]
	}
	s.mu.Unlock()

	for _, f := range frames {
		s.processARQFrame(f.pktType, f.seq, f.ack, f.data)
	}
}

func (s *VisionTCPSession) processARQFrame(pktType byte, seq, ack uint32, data []byte) {
	s.applyRemoteAck(ack)

	if pktType == arqDataPacket {
		s.mu.Lock()
		if seq == s.nextRecvSeq {
			s.streamBuf.Write(data)
			s.nextRecvSeq++
			for {
				buffered, ok := s.reorderBuf[s.nextRecvSeq]
				if !ok {
					break
				}
				delete(s.reorderBuf, s.nextRecvSeq)
				s.streamBuf.Write(buffered)
				s.nextRecvSeq++
			}
			select {
			case s.recvNotify <- struct{}{}:
			default:
			}
		} else if seq > s.nextRecvSeq && len(s.reorderBuf) < visionTCPMaxReorder {
			if _, exists := s.reorderBuf[seq]; !exists {
				cp := make([]byte, len(data))
				copy(cp, data)
				s.reorderBuf[seq] = cp
			}
		}
		ackToSend := s.nextRecvSeq
		s.mu.Unlock()

		var ackPayload [arqHeaderLen]byte
		ackPayload[0] = arqAckPacket
		ackPayload[1] = arqMagicFlag
		binary.BigEndian.PutUint32(ackPayload[6:10], ackToSend)
		_ = s.sendTCP(FlagACK, nil, ackPayload[:])
	}
}

func (s *VisionTCPSession) applyRemoteAck(ack uint32) {
	s.mu.Lock()
	if ack > s.sendUnacked {
		for seq := s.sendUnacked; seq < ack; seq++ {
			delete(s.inflight, seq)
		}
		s.sendUnacked = ack
		select {
		case s.sendSpaceCh <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}

func randomKeepaliveDuration() time.Duration {
	var b [2]byte
	_, _ = rand.Read(b[:])
	ms := 10000 + int(binary.BigEndian.Uint16(b[:]))%10001 // 10s..20s
	return time.Duration(ms) * time.Millisecond
}

func (s *VisionTCPSession) maintenanceLoop() {
	retransmitTick := time.NewTicker(40 * time.Millisecond)
	keepaliveTimer := time.NewTimer(randomKeepaliveDuration())
	defer retransmitTick.Stop()
	defer keepaliveTimer.Stop()

	for {
		select {
		case <-s.doneCh:
			return
		case now := <-retransmitTick.C:
			type resendItem struct {
				tcpSeq  uint32
				payload []byte
			}
			var toResend []resendItem
			var fatal bool
			s.mu.Lock()
			for _, item := range s.inflight {
				if now.Sub(item.sentAt) >= item.rto {
					if item.retries >= visionTCPMaxRetries {
						fatal = true
						break
					}
					item.retries++
					item.sentAt = now
					item.rto *= 2
					if item.rto > visionTCPMaxRTO {
						item.rto = visionTCPMaxRTO
					}
					toResend = append(toResend, resendItem{tcpSeq: item.tcpSeq, payload: item.payload})
				}
			}
			s.mu.Unlock()
			if fatal {
				_ = s.Close()
				return
			}
			for _, item := range toResend {
				_ = s.sendTCPWithSeq(FlagPSH|FlagACK, nil, item.payload, item.tcpSeq)
			}
		case <-keepaliveTimer.C:
			s.mu.Lock()
			ackVal := s.nextRecvSeq
			est := s.established
			s.mu.Unlock()
			if est {
				var ackPayload [arqHeaderLen]byte
				ackPayload[0] = arqAckPacket
				ackPayload[1] = arqMagicFlag
				binary.BigEndian.PutUint32(ackPayload[6:10], ackVal)
				_ = s.sendTCP(FlagACK, nil, ackPayload[:])
			}
			keepaliveTimer.Reset(randomKeepaliveDuration())
		}
	}
}

func (s *VisionTCPSession) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.streamBuf.Len() > 0 {
			n, err := s.streamBuf.Read(p)
			s.mu.Unlock()
			return n, err
		}
		if s.closed {
			s.mu.Unlock()
			return 0, io.EOF
		}
		s.mu.Unlock()

		select {
		case <-s.recvNotify:
		case <-s.doneCh:
			s.mu.Lock()
			if s.streamBuf.Len() > 0 {
				n, err := s.streamBuf.Read(p)
				s.mu.Unlock()
				return n, err
			}
			s.mu.Unlock()
			return 0, io.EOF
		}
	}
}

func (s *VisionTCPSession) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > visionTCPSegmentMax {
			chunkLen = visionTCPSegmentMax
		}
		chunk := p[:chunkLen]
		p = p[chunkLen:]

		for {
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return total, net.ErrClosed
			}
			if len(s.inflight) < visionTCPMaxInflight {
				seq := s.nextSendSeq
				s.nextSendSeq++
				ackVal := s.nextRecvSeq

				pkt := make([]byte, arqHeaderLen+len(chunk))
				pkt[0] = arqDataPacket
				pkt[1] = arqMagicFlag
				binary.BigEndian.PutUint32(pkt[2:6], seq)
				binary.BigEndian.PutUint32(pkt[6:10], ackVal)
				binary.BigEndian.PutUint16(pkt[10:12], uint16(len(chunk)))
				copy(pkt[arqHeaderLen:], chunk)

				tcpSeq := s.tcpSeq
				s.tcpSeq += uint32(len(pkt))

				s.inflight[seq] = &visionTCPInflight{
					seq:     seq,
					tcpSeq:  tcpSeq,
					payload: pkt,
					sentAt:  time.Now(),
					rto:     visionTCPInitialRTO,
				}
				s.mu.Unlock()

				if err := s.sendTCPWithSeq(FlagPSH|FlagACK, nil, pkt, tcpSeq); err != nil {
					return total, err
				}
				total += chunkLen
				break
			}
			s.mu.Unlock()

			select {
			case <-s.sendSpaceCh:
			case <-s.doneCh:
				return total, net.ErrClosed
			}
		}
	}
	return total, nil
}

func (s *VisionTCPSession) ReadFrame() ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	return readLenFrame(s)
}

func (s *VisionTCPSession) WriteFrame(data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	msg := make([]byte, 4+len(data))
	copy(msg[:4], hdr[:])
	copy(msg[4:], data)
	_, err := s.Write(msg)
	return err
}

func (s *VisionTCPSession) Close() error {
	closedNow := false
	s.closeOnce.Do(func() {
		closedNow = true
		s.mu.Lock()
		wasEst := s.established
		seq := s.tcpSeq
		ack := s.tcpAck
		s.closed = true
		s.mu.Unlock()
		if wasEst {
			// Best-effort FIN without blocking
			pkt := BuildTCPPacket(s.io.LocalIP(), s.remoteIP, TCPPacket{
				SrcPort: s.io.LocalPort(),
				DstPort: s.remotePort,
				Seq:     seq,
				Ack:     ack,
				Flags:   FlagFIN | FlagACK,
				Window:  visionTCPWindowSize,
			})
			_ = s.io.SendPacket(s.remoteIP, s.remotePort, pkt)
		}
		close(s.doneCh)
	})
	if closedNow && s.isClient {
		_ = s.io.Close()
	}
	return nil
}

var errVisionTCPClosed = errors.New("visiontcp session closed")
