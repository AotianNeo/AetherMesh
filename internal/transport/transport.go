package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mode selects the transport preference for mesh neighbor links.
type Mode string

const (
	ModeAuto    Mode = "auto"    // VisionTCP first -> Real TCP fallback -> WebRTC fallback
	ModeVisionTCP Mode = "visiontcp" // VisionTCP only (with Real TCP fallback on unsupported peers unless strict)
	ModeTCP     Mode = "tcp"     // Real TCP direct link only
	ModeWebRTC  Mode = "webrtc"  // Legacy WebRTC DataChannel only
)

const (
	MaxFrameBytes       = 16 * 1024 * 1024
	linkMagic           = "AEM1"
	maxRouteIDLen       = 128
	defaultDialTimeout  = 3 * time.Second
	defaultVisionTCPDelay = 2500 * time.Millisecond
)

var ErrVisionTCPNotSupported = errors.New("visiontcp not supported on this platform or privilege level")

// NormalizeMode normalizes a transport mode string, defaulting to ModeAuto.
func NormalizeMode(raw string) Mode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return ModeAuto
	case "visiontcp", "vision-tcp", "ftcp":
		return ModeVisionTCP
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
	Mode         Mode
	LocalRouteID string
	VisionTCPPort  int
	Timeout      time.Duration
}

func writeLenFrame(w io.Writer, data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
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
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func exchangeRouteID(conn FrameConn, localRouteID string) (string, error) {
	if len(localRouteID) > maxRouteIDLen {
		return "", fmt.Errorf("local route id too long")
	}
	hello := append([]byte(linkMagic), []byte(localRouteID)...)
	if err := conn.WriteFrame(hello); err != nil {
		return "", err
	}
	peerHello, err := conn.ReadFrame()
	if err != nil {
		return "", err
	}
	if len(peerHello) < len(linkMagic) || string(peerHello[:len(linkMagic)]) != linkMagic {
		return "", fmt.Errorf("invalid transport handshake magic")
	}
	remoteID := string(peerHello[len(linkMagic):])
	if remoteID == "" || len(remoteID) > maxRouteIDLen {
		return "", fmt.Errorf("invalid remote route id length: %d", len(remoteID))
	}
	return remoteID, nil
}

// DialAuto dials VisionTCP first (when supported and visionTCPAddr is provided),
// automatically falling back to Real TCP on unsupported platforms or dial failure.
func DialAuto(ctx context.Context, tcpAddr, visionTCPAddr string, opts DialOptions) (FrameConn, string, error) {
	mode := NormalizeMode(string(opts.Mode))
	if opts.Timeout <= 0 {
		opts.Timeout = defaultDialTimeout
	}

	if (mode == ModeAuto || mode == ModeVisionTCP) && visionTCPAddr != "" && VisionTCPSupported() {
		ftTimeout := opts.Timeout
		if ftTimeout > defaultVisionTCPDelay {
			ftTimeout = defaultVisionTCPDelay
		}
		ftCtx, cancel := context.WithTimeout(ctx, ftTimeout)
		conn, remoteID, err := DialVisionTCP(ftCtx, visionTCPAddr, opts.LocalRouteID)
		cancel()
		if err == nil {
			return conn, remoteID, nil
		}
		if mode == ModeVisionTCP && !errors.Is(err, ErrVisionTCPNotSupported) && tcpAddr == "" {
			return nil, "", err
		}
		log.Printf("[transport] VisionTCP dial %s failed (%v), falling back to Real TCP %s", visionTCPAddr, err, tcpAddr)
	}

	if tcpAddr == "" {
		if mode == ModeVisionTCP {
			return nil, "", ErrVisionTCPNotSupported
		}
		return nil, "", fmt.Errorf("no tcp target address available")
	}
	return DialTCP(ctx, tcpAddr, opts)
}

// Server accepts inbound VisionTCP and Real TCP links on a Mesh node.
type Server struct {
	tcpLn       net.Listener
	fakeLn      *VisionTCPListener
	tcpPort     int
	visionTCPPort int
	localID     string
	onLink      func(remoteRouteID string, conn FrameConn)

	closeOnce sync.Once
	doneCh    chan struct{}
}

// Listen starts Real TCP and (when supported and enabled) VisionTCP listeners.
func Listen(tcpAddr, visionTCPAddr, localRouteID string, mode Mode, onLink func(remoteRouteID string, conn FrameConn)) (*Server, error) {
	mode = NormalizeMode(string(mode))
	if mode == ModeWebRTC {
		return nil, fmt.Errorf("direct transport server disabled in webrtc mode")
	}
	if tcpAddr == "" {
		tcpAddr = ":0"
	}
	ln, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		return nil, err
	}
	tcpPort := 0
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		tcpPort = ta.Port
	}

	s := &Server{
		tcpLn:   ln,
		tcpPort: tcpPort,
		localID: localRouteID,
		onLink:  onLink,
		doneCh:  make(chan struct{}),
	}

	if (mode == ModeAuto || mode == ModeVisionTCP) && VisionTCPSupported() {
		if visionTCPAddr == "" {
			// Default to an ephemeral port or tcpPort+1 if explicit port was used.
			if tcpPort > 0 && !strings.HasSuffix(tcpAddr, ":0") && tcpPort < 65535 {
				visionTCPAddr = net.JoinHostPort("", strconv.Itoa(tcpPort+1))
			} else {
				visionTCPAddr = ":0"
			}
		}
		fl, ferr := ListenVisionTCP(visionTCPAddr)
		if ferr != nil {
			log.Printf("[transport] VisionTCP listen (%s) unavailable (%v); serving Real TCP on :%d", visionTCPAddr, ferr, tcpPort)
		} else {
			s.fakeLn = fl
			s.visionTCPPort = int(fl.Port())
			go s.acceptFakeLoop()
		}
	}

	go s.acceptTCPLoop()
	return s, nil
}

func (s *Server) TCPPort() int     { return s.tcpPort }
func (s *Server) VisionTCPPort() int { return s.visionTCPPort }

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

func (s *Server) acceptFakeLoop() {
	for {
		c, err := s.fakeLn.Accept()
		if err != nil {
			select {
			case <-s.doneCh:
				return
			default:
				continue
			}
		}
		go s.handleInbound(c)
	}
}

func (s *Server) handleInbound(conn FrameConn) {
	remoteID, err := exchangeRouteID(conn, s.localID)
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
		if s.fakeLn != nil {
			_ = s.fakeLn.Close()
		}
	})
	return err
}
