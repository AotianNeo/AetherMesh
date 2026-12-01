//go:build darwin

package transport

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// VisionTCPSupported returns true when running as root on macOS with raw TCP socket capability.
func VisionTCPSupported() bool {
	if os.Geteuid() != 0 {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return true
}

// VisionTCPv6Supported returns true when running as root on macOS with IPv6 raw TCP socket capability.
func VisionTCPv6Supported() bool {
	if os.Geteuid() != 0 {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return true
}

// VisionTCPPrivilegeHint explains how to enable native VisionTCP when running without root on macOS.
func VisionTCPPrivilegeHint() string {
	if VisionTCPSupported() {
		return ""
	}
	return "VisionTCP requires root privileges on macOS (currently using Real TCP fallback). Run with sudo to enable native VisionTCP."
}

type darwinRawSocketIO struct {
	fd        int
	isV6      bool
	manageRST bool
	localIP   net.IP
	localPort uint16
	pfAnchor  string

	mu        sync.Mutex
	sessions  map[string]*VisionTCPSession
	acceptCh  chan *VisionTCPSession
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newDarwinRawSocketIO(localIP net.IP, port uint16, isV6 bool, manageRST bool, sharedAcceptCh chan *VisionTCPSession) (*darwinRawSocketIO, error) {
	family := syscall.AF_INET
	if isV6 {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open darwin raw tcp socket: %w", err)
	}
	if port == 0 {
		netw, laddr := "udp4", "0.0.0.0:0"
		if isV6 {
			netw, laddr = "udp6", "[::]:0"
		}
		pc, perr := net.ListenPacket(netw, laddr)
		if perr != nil {
			_ = syscall.Close(fd)
			return nil, perr
		}
		port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		_ = pc.Close()
	}

	var normLocal net.IP
	if isV6 {
		normLocal = localIP.To16()
		if normLocal == nil || localIP.To4() != nil {
			normLocal = net.IPv6zero
		}
	} else {
		normLocal = localIP.To4()
		if normLocal == nil {
			normLocal = net.IPv4zero.To4()
		}
	}

	acceptCh := sharedAcceptCh
	if acceptCh == nil {
		acceptCh = make(chan *VisionTCPSession, 64)
	}

	ioObj := &darwinRawSocketIO{
		fd:        fd,
		isV6:      isV6,
		manageRST: manageRST,
		localIP:   normLocal,
		localPort: port,
		pfAnchor:  fmt.Sprintf("com.apple/aethermesh_vtcp_%d", port),
		sessions:  make(map[string]*VisionTCPSession),
		acceptCh:  acceptCh,
		doneCh:    make(chan struct{}),
	}
	if manageRST {
		ioObj.installRSTSuppression()
	}
	go ioObj.readLoop()
	return ioObj, nil
}

func (d *darwinRawSocketIO) LocalIP() net.IP     { return d.localIP }
func (d *darwinRawSocketIO) LocalPort() uint16 { return d.localPort }

func (d *darwinRawSocketIO) SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error {
	if d.isV6 {
		if dstIP == nil || dstIP.To4() != nil {
			return fmt.Errorf("visiontcp ipv6 socket requires ipv6 address")
		}
		d16 := dstIP.To16()
		if d16 == nil {
			return fmt.Errorf("visiontcp invalid ipv6 address")
		}
		var sa syscall.SockaddrInet6
		// Port must be 0 on AF_INET6 SOCK_RAW sockets on macOS to avoid EINVAL; destination port is in the TCP header.
		sa.Port = 0
		copy(sa.Addr[:], d16)
		return syscall.Sendto(d.fd, tcpSegment, 0, &sa)
	}
	d4 := dstIP.To4()
	if d4 == nil {
		return fmt.Errorf("visiontcp requires ipv4 address")
	}
	var sa syscall.SockaddrInet4
	sa.Port = int(dstPort)
	copy(sa.Addr[:], d4)
	return syscall.Sendto(d.fd, tcpSegment, 0, &sa)
}

func (d *darwinRawSocketIO) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(d.fd, buf, 0)
		if err != nil {
			select {
			case <-d.doneCh:
				return
			default:
				continue
			}
		}

		var (
			srcIP     net.IP
			sessLocal net.IP
			pkt       TCPPacket
			perr      error
		)
		if d.isV6 {
			// On AF_INET6 SOCK_RAW IPPROTO_TCP, XNU delivers the TCP segment starting at byte 0.
			if n < visionTCPHeaderLen {
				continue
			}
			sa6, ok := from.(*syscall.SockaddrInet6)
			if !ok {
				continue
			}
			srcIP = make(net.IP, net.IPv6len)
			copy(srcIP, sa6.Addr[:])
			pkt, perr = ParseTCPPacket(buf[:n])
			if perr != nil || pkt.DstPort != d.localPort {
				continue
			}
			sessLocal = outboundLocalIP(srcIP)
		} else {
			if n < 40 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || ihl+visionTCPHeaderLen > n {
				continue
			}
			srcIP = net.IPv4(buf[12], buf[13], buf[14], buf[15]).To4()
			dstIP := net.IPv4(buf[16], buf[17], buf[18], buf[19]).To4()
			// Use actual bytes received (n) rather than buf[2:4] because BSD raw sockets convert ip_len to host byte order.
			pkt, perr = ParseTCPPacket(buf[ihl:n])
			if perr != nil || pkt.DstPort != d.localPort {
				continue
			}
			if dstIP != nil && !dstIP.IsUnspecified() {
				sessLocal = dstIP
			} else {
				sessLocal = outboundLocalIP(srcIP)
			}
		}

		key := net.JoinHostPort(srcIP.String(), strconv.Itoa(int(pkt.SrcPort)))
		d.mu.Lock()
		if d.sessions == nil {
			d.mu.Unlock()
			return
		}
		sess := d.sessions[key]
		d.mu.Unlock()
		if sess != nil {
			sess.HandlePacket(pkt)
			continue
		}
		if pkt.Flags&FlagSYN != 0 && pkt.Flags&FlagACK == 0 {
			pio := &boundPacketIO{PacketIO: d, localIP: sessLocal}
			ns := NewVisionTCPSession(pio, srcIP, pkt.SrcPort, false)
			d.mu.Lock()
			if d.sessions != nil && len(d.sessions) < 256 {
				d.sessions[key] = ns
			} else {
				ns = nil
			}
			d.mu.Unlock()
			if ns != nil {
				if err := ns.AcceptSYN(pkt); err == nil {
					select {
					case d.acceptCh <- ns:
					default:
						_ = ns.Close()
					}
				}
			}
		}
	}
}

func (d *darwinRawSocketIO) installRSTSuppression() {
	pfctl, err := exec.LookPath("pfctl")
	if err != nil {
		return
	}
	_ = exec.Command(pfctl, "-e").Run()
	rule := fmt.Sprintf("block drop out quick proto tcp from any port %d flags R/R\n", d.localPort)
	cmd := exec.Command(pfctl, "-a", d.pfAnchor, "-f", "-")
	cmd.Stdin = strings.NewReader(rule)
	_ = cmd.Run()
}

func (d *darwinRawSocketIO) removeRSTSuppression() {
	if pfctl, err := exec.LookPath("pfctl"); err == nil {
		_ = exec.Command(pfctl, "-a", d.pfAnchor, "-F", "rules").Run()
	}
}

func (d *darwinRawSocketIO) Close() error {
	d.closeOnce.Do(func() {
		close(d.doneCh)
		if d.manageRST {
			d.removeRSTSuppression()
		}
		_ = syscall.Close(d.fd)
		d.mu.Lock()
		sessions := make([]*VisionTCPSession, 0, len(d.sessions))
		for _, s := range d.sessions {
			sessions = append(sessions, s)
		}
		d.sessions = nil
		d.mu.Unlock()
		for _, s := range sessions {
			_ = s.Close()
		}
	})
	return nil
}

// VisionTCPListener accepts inbound dual-stack IPv4/IPv6 VisionTCP connections on macOS.
type VisionTCPListener struct {
	raw4      *darwinRawSocketIO
	raw6      *darwinRawSocketIO
	port      uint16
	acceptCh  chan *VisionTCPSession
	doneCh    chan struct{}
	closeOnce sync.Once
}

func (f *VisionTCPListener) Port() uint16 { return f.port }

func (f *VisionTCPListener) Accept() (FrameConn, error) {
	select {
	case s := <-f.acceptCh:
		return s, nil
	case <-f.doneCh:
		return nil, net.ErrClosed
	}
}

func (f *VisionTCPListener) Close() error {
	f.closeOnce.Do(func() {
		close(f.doneCh)
		if f.raw4 != nil {
			_ = f.raw4.Close()
		}
		if f.raw6 != nil {
			_ = f.raw6.Close()
		}
	})
	return nil
}

// ListenVisionTCP starts a macOS dual-stack raw-socket VisionTCP listener.
func ListenVisionTCP(addr string) (*VisionTCPListener, error) {
	if !VisionTCPSupported() && !VisionTCPv6Supported() {
		return nil, ErrVisionTCPNotSupported
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, _ := strconv.Atoi(portStr)
	host = strings.Trim(host, "[]")
	parsedIP := net.ParseIP(host)
	acceptCh := make(chan *VisionTCPSession, 64)

	// Explicit IPv6-only bind address (not unspecified "::")
	if parsedIP != nil && parsedIP.To4() == nil && !parsedIP.IsUnspecified() {
		if !VisionTCPv6Supported() {
			return nil, ErrVisionTCPNotSupported
		}
		raw6, err := newDarwinRawSocketIO(parsedIP, uint16(p), true, true, acceptCh)
		if err != nil {
			return nil, err
		}
		return &VisionTCPListener{
			raw6:     raw6,
			port:     raw6.LocalPort(),
			acceptCh: acceptCh,
			doneCh:   make(chan struct{}),
		}, nil
	}

	var (
		raw4 *darwinRawSocketIO
		raw6 *darwinRawSocketIO
		port = uint16(p)
	)
	if VisionTCPSupported() {
		v4IP := parsedIP
		if v4IP == nil || v4IP.To4() == nil {
			v4IP = outboundLocalIP(net.IPv4(8, 8, 8, 8))
		}
		raw4, err = newDarwinRawSocketIO(v4IP, port, false, true, acceptCh)
		if err != nil {
			return nil, err
		}
		port = raw4.LocalPort()
	}

	wantV6 := parsedIP == nil || parsedIP.IsUnspecified()
	if wantV6 && VisionTCPv6Supported() {
		v6IP := net.IPv6zero
		if raw4 == nil {
			v6IP = outboundLocalIP(net.ParseIP("2001:4860:4860::8888"))
		}
		if r6, err6 := newDarwinRawSocketIO(v6IP, port, true, raw4 == nil, acceptCh); err6 == nil {
			raw6 = r6
			port = r6.LocalPort()
		} else if raw4 == nil {
			return nil, err6
		}
	}

	if raw4 == nil && raw6 == nil {
		return nil, ErrVisionTCPNotSupported
	}

	return &VisionTCPListener{
		raw4:     raw4,
		raw6:     raw6,
		port:     port,
		acceptCh: acceptCh,
		doneCh:   make(chan struct{}),
	}, nil
}

// DialVisionTCP opens an outbound VisionTCP connection on macOS and exchanges RouteIDs.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

func resolveVisionTargetIP(ctx context.Context, host string) (net.IP, bool, error) {
	clean := strings.Trim(host, "[]")
	if idx := strings.IndexByte(clean, '%'); idx >= 0 {
		clean = clean[:idx]
	}
	if ip := net.ParseIP(clean); ip != nil {
		norm := normalizeVisionIP(ip)
		return norm, norm.To4() == nil, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", clean)
	if err != nil || len(ips) == 0 {
		return nil, false, fmt.Errorf("resolve visiontcp host %s: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, false, nil
		}
	}
	v6 := ips[0].To16()
	return v6, true, nil
}

// DialVisionTCPWithKey opens an outbound IPv4 or IPv6 VisionTCP connection on macOS with optional stealth LinkKey.
func DialVisionTCPWithKey(ctx context.Context, addr, localRouteID string, linkKey []byte) (FrameConn, string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", fmt.Errorf("invalid visiontcp port: %s", portStr)
	}
	dstIP, isV6, err := resolveVisionTargetIP(ctx, host)
	if err != nil {
		return nil, "", err
	}
	if isV6 {
		if !VisionTCPv6Supported() {
			return nil, "", ErrVisionTCPNotSupported
		}
	} else if !VisionTCPSupported() {
		return nil, "", ErrVisionTCPNotSupported
	}

	localIP := outboundLocalIP(dstIP)
	raw, err := newDarwinRawSocketIO(localIP, 0, isV6, true, nil)
	if err != nil {
		return nil, "", err
	}
	sess := NewVisionTCPSession(raw, dstIP, uint16(port), true)
	key := net.JoinHostPort(dstIP.String(), strconv.Itoa(port))
	raw.mu.Lock()
	raw.sessions[key] = sess
	raw.mu.Unlock()

	if err := sess.DialHandshake(ctx); err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	var remoteID string
	if len(linkKey) > 0 {
		remoteID, err = exchangeRouteIDStealth(ctx, sess, localRouteID, linkKey, false, nil)
	} else {
		remoteID, err = exchangeRouteID(ctx, sess, localRouteID)
	}
	if err != nil {
		_ = sess.Close()
		_ = raw.Close()
		return nil, "", err
	}
	return sess, remoteID, nil
}

func outboundLocalIP(dst net.IP) net.IP {
	if dst != nil && dst.To4() == nil {
		if dst.IsLoopback() {
			return net.IPv6loopback
		}
		c, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: dst.To16(), Port: 80})
		if err != nil {
			return net.IPv6loopback
		}
		defer c.Close()
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP.To16() != nil && ua.IP.To4() == nil {
			return ua.IP.To16()
		}
		return net.IPv6loopback
	}
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: dst, Port: 80})
	if err != nil {
		return net.IPv4(127, 0, 0, 1).To4()
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP.To4() != nil {
		return ua.IP.To4()
	}
	return net.IPv4(127, 0, 0, 1).To4()
}
