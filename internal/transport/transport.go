package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// Mode selects the transport preference for mesh neighbor links.
type Mode string

const (
	ModeAuto      Mode = "auto"      // Real TCP direct (with Natter/UPnP/IPv6) -> Dual-stack UDP/TCP hole punch fallback
	ModeVisionTCP Mode = "visiontcp" // Legacy alias normalized to ModeAuto
	ModeTCP       Mode = "tcp"       // Real TCP direct link only
	ModeWebRTC    Mode = "webrtc"    // P2P hole-punch only (UDP-Punch + Real TCP-Punch)
)

const (
	MaxFrameBytes      = 16 * 1024 * 1024
	linkMagic          = "AEM1"
	maxRouteIDLen      = 128
	defaultDialTimeout = 3 * time.Second
)

var (
	preferredPhysIfMu sync.RWMutex
	preferredPhysIf   string
)

// SetPreferredPhysicalInterface records the OS-reported active non-VPN physical
// network interface (e.g., "rmnet_data3" on 5G or "wlan0" on Wi-Fi) so raw-socket
// transports bypass VPN TUN overlays and Android's empty main routing table.
func SetPreferredPhysicalInterface(name string) {
	preferredPhysIfMu.Lock()
	preferredPhysIf = strings.TrimSpace(name)
	preferredPhysIfMu.Unlock()
}

// PreferredPhysicalInterface returns the last OS-reported active physical interface.
func PreferredPhysicalInterface() string {
	preferredPhysIfMu.RLock()
	defer preferredPhysIfMu.RUnlock()
	return preferredPhysIf
}

var ErrVisionTCPNotSupported = errors.New("visiontcp raw-socket transport has been retired in favor of Real TCP + UDP/TCP hole punching")

// VisionTCPSupported reports false (raw-socket VisionTCP was retired in favor of zero-privilege Real TCP + Natter/UPnP + dual-stack punching).
func VisionTCPSupported() bool { return false }

// VisionTCPv6Supported reports false (raw-socket VisionTCP was retired).
func VisionTCPv6Supported() bool { return false }

// VisionTCPPrivilegeHint returns empty string since zero-privilege transports require no root elevation.
func VisionTCPPrivilegeHint() string { return "" }

// NormalizeMode normalizes a transport mode string, defaulting to ModeAuto.
func NormalizeMode(raw string) Mode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto", "visiontcp", "vision-tcp", "ftcp":
		return ModeAuto
	case "tcp":
		return ModeTCP
	case "webrtc", "p2p":
		return ModeWebRTC
	default:
		return ModeAuto
	}
}

// FrameConn represents a framed, ordered transport connection carrying RPC/Mesh packets.
type FrameConn interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	TransportName() string // "visiontcp" or "tcp"
	Close() error
}

// DialOptions configures outbound transport dialing.
type DialOptions struct {
	Mode          Mode
	LocalRouteID  string
	VisionTCPPort int
	Timeout       time.Duration
	LinkKey       []byte // Optional shared key for stealth authenticated handshake
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func writeLenFrame(w io.Writer, data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if len(data) == 0 {
		return writeAll(w, hdr[:])
	}
	bufs := net.Buffers{hdr[:], data}
	for len(bufs) > 0 {
		n, err := bufs.WriteTo(w)
		if err != nil {
			return err
		}
		if n <= 0 && len(bufs) > 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readLenFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrameBytes {
		return nil, fmt.Errorf("frame exceeds max size: %d > %d", n, MaxFrameBytes)
	}
	if n == 0 {
		return []byte{}, nil
	}
	const chunkCap = 64 * 1024
	if n <= chunkCap {
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	// Read large frames incrementally so unauthenticated probes claiming up to MaxFrameBytes
	// cannot force a 16 MiB upfront allocation before sending payload bytes.
	buf := make([]byte, 0, chunkCap)
	rem := int(n)
	tmp := make([]byte, chunkCap)
	for rem > 0 {
		step := rem
		if step > chunkCap {
			step = chunkCap
		}
		if _, err := io.ReadFull(r, tmp[:step]); err != nil {
			return nil, err
		}
		buf = append(buf, tmp[:step]...)
		rem -= step
	}
	return buf, nil
}

func exchangeRouteID(ctx context.Context, conn FrameConn, localRouteID string) (string, error) {
	if len(localRouteID) > maxRouteIDLen {
		return "", fmt.Errorf("local route id too long")
	}
	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		defer func() {
			if stop != nil {
				stop()
			}
		}()
	}
	hello := append([]byte(linkMagic), []byte(localRouteID)...)
	if err := conn.WriteFrame(hello); err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	peerHello, err := conn.ReadFrame()
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", err
	}
	if stop != nil && !stop() {
		_ = conn.Close()
		return "", ctx.Err()
	}
	stop = nil
	if len(peerHello) < len(linkMagic) || string(peerHello[:len(linkMagic)]) != linkMagic {
		return "", fmt.Errorf("invalid transport handshake magic")
	}
	remoteID := string(peerHello[len(linkMagic):])
	if remoteID == "" || len(remoteID) > maxRouteIDLen {
		return "", fmt.Errorf("invalid remote route id length: %d", len(remoteID))
	}
	return remoteID, nil
}

// DialAuto establishes a direct Real TCP link with stealth authenticated handshake.
func DialAuto(ctx context.Context, tcpAddr, _ string, opts DialOptions) (FrameConn, string, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = defaultDialTimeout
	}
	if tcpAddr == "" {
		return nil, "", fmt.Errorf("no tcp target address available")
	}
	return DialTCP(ctx, tcpAddr, opts)
}

const (
	maxInboundHandshakes  = 64
	maxInboundPerIPPerMin = 60
)

// Server accepts inbound Real TCP links on a Mesh node (zero root required).
type Server struct {
	tcpLn   net.Listener
	tcpPort int
	localID string
	onLink  func(remoteRouteID string, conn FrameConn)

	linkKeyMu    sync.RWMutex
	linkKeys     [][]byte
	replayCache  *nonceReplayCache
	handshakeSem chan struct{}
	ipRateMu     sync.Mutex
	ipHits       map[string][]time.Time

	closeOnce sync.Once
	doneCh    chan struct{}
}

// SetLinkKey enables authenticated zero-plaintext stealth handshakes on inbound connections.
func (s *Server) SetLinkKey(key []byte) {
	if len(key) > 0 {
		s.SetLinkKeys([][]byte{key})
	} else {
		s.SetLinkKeys(nil)
	}
}

// SetLinkKeys configures multiple accepted link keys (e.g., owner + trusted friends)
// for authenticated zero-plaintext stealth handshakes on inbound connections.
func (s *Server) SetLinkKeys(keys [][]byte) {
	var copied [][]byte
	for _, k := range keys {
		if len(k) > 0 {
			copied = append(copied, append([]byte(nil), k...))
		}
	}
	s.linkKeyMu.Lock()
	s.linkKeys = copied
	s.linkKeyMu.Unlock()
}

func (s *Server) getLinkKeys() [][]byte {
	s.linkKeyMu.RLock()
	defer s.linkKeyMu.RUnlock()
	return s.linkKeys
}

func (s *Server) allowInboundIP(addr net.Addr) bool {
	if addr == nil {
		return true
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)
	s.ipRateMu.Lock()
	defer s.ipRateMu.Unlock()
	if len(s.ipHits) > 1024 {
		for k, times := range s.ipHits {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(s.ipHits, k)
			}
		}
	}
	prev := s.ipHits[host]
	kept := prev[:0]
	for _, t := range prev {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= maxInboundPerIPPerMin {
		s.ipHits[host] = kept
		return false
	}
	s.ipHits[host] = append(kept, now)
	return true
}

// Listen starts a SO_REUSEPORT Real TCP listener (zero root required).
func Listen(tcpAddr, _ string, localRouteID string, mode Mode, onLink func(remoteRouteID string, conn FrameConn)) (*Server, error) {
	mode = NormalizeMode(string(mode))
	if mode == ModeWebRTC {
		return nil, fmt.Errorf("direct transport server disabled in webrtc mode")
	}
	if tcpAddr == "" {
		tcpAddr = ":0"
	}
	lc := net.ListenConfig{Control: ReusePortControl}
	ln, err := lc.Listen(context.Background(), "tcp", tcpAddr)
	if err != nil {
		return nil, err
	}
	tcpPort := 0
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		tcpPort = ta.Port
	}

	s := &Server{
		tcpLn:        ln,
		tcpPort:      tcpPort,
		localID:      localRouteID,
		onLink:       onLink,
		replayCache:  newNonceReplayCache(),
		handshakeSem: make(chan struct{}, maxInboundHandshakes),
		ipHits:       make(map[string][]time.Time),
		doneCh:       make(chan struct{}),
	}

	go s.acceptTCPLoop()
	return s, nil
}

func (s *Server) TCPPort() int       { return s.tcpPort }
func (s *Server) VisionTCPPort() int { return 0 }

func (s *Server) acceptTCPLoop() {
	for {
		c, err := s.tcpLn.Accept()
		if err != nil {
			select {
			case <-s.doneCh:
				return
			default:
				continue
			}
		}
		go s.handleInbound(wrapTCPConn(c))
	}
}

func (s *Server) handleInbound(conn FrameConn) {
	if !s.allowInboundIP(conn.RemoteAddr()) {
		_ = conn.Close()
		return
	}
	select {
	case s.handshakeSem <- struct{}{}:
		defer func() { <-s.handshakeSem }()
	default:
		_ = conn.Close()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	var (
		remoteID string
		err      error
	)
	if keys := s.getLinkKeys(); len(keys) > 0 {
		remoteID, err = exchangeRouteIDStealthMulti(ctx, conn, s.localID, keys, s.replayCache)
	} else {
		remoteID, err = exchangeRouteID(ctx, conn, s.localID)
	}
	cancel()
	if err != nil {
		_ = conn.Close()
		return
	}
	if s.onLink != nil {
		s.onLink(remoteID, conn)
	} else {
		_ = conn.Close()
	}
}

func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.doneCh)
		if s.tcpLn != nil {
			err = s.tcpLn.Close()
		}
	})
	return err
}
