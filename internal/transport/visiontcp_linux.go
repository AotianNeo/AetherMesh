//go:build linux

package transport

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// VisionTCPSupported returns true when running as root on Linux with raw TCP socket capability.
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

// VisionTCPv6Supported returns true when running as root on Linux with IPv6 raw TCP socket capability.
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

// VisionTCPPrivilegeHint explains how to enable native VisionTCP when running without root on Linux.
func VisionTCPPrivilegeHint() string {
	if VisionTCPSupported() {
		return ""
	}
	return "VisionTCP requires root/CAP_NET_RAW privileges on Linux (currently using Real TCP fallback). Run with sudo to enable native VisionTCP."
}

type linuxRawSocketIO struct {
	fd        int
	isV6      bool
	manageRST bool
	localIP   net.IP
	localPort uint16
	rstTag    string
	nftTable  string

	mu        sync.Mutex
	sessions  map[string]*VisionTCPSession
	acceptCh  chan *VisionTCPSession
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newLinuxRawSocketIO(localIP net.IP, port uint16, isV6 bool, manageRST bool, sharedAcceptCh chan *VisionTCPSession) (*linuxRawSocketIO, error) {
	family := syscall.AF_INET
	if isV6 {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open raw tcp socket: %w", err)
	}
	if port == 0 {
		// Pick an ephemeral high port via UDP bind probe so the kernel does not use it.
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

	ioObj := &linuxRawSocketIO{
		fd:        fd,
		isV6:      isV6,
		manageRST: manageRST,
		localIP:   normLocal,
		localPort: port,
		rstTag:    fmt.Sprintf("aethermesh-visiontcp-%d", port),
		nftTable:  fmt.Sprintf("aethermesh_vtcp_%d", port),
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

func (l *linuxRawSocketIO) LocalIP() net.IP     { return l.localIP }
func (l *linuxRawSocketIO) LocalPort() uint16 { return l.localPort }

func (l *linuxRawSocketIO) SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error {
	if l.isV6 {
		if dstIP == nil || dstIP.To4() != nil {
			return fmt.Errorf("visiontcp ipv6 socket requires ipv6 address")
		}
		d16 := dstIP.To16()
		if d16 == nil {
			return fmt.Errorf("visiontcp invalid ipv6 address")
		}
		var sa syscall.SockaddrInet6
		// Port must be 0 on AF_INET6 SOCK_RAW sockets on Linux to avoid EINVAL; destination port is in the TCP header.
		sa.Port = 0
		copy(sa.Addr[:], d16)
		return syscall.Sendto(l.fd, tcpSegment, 0, &sa)
	}
	d4 := dstIP.To4()
	if d4 == nil {
		return fmt.Errorf("visiontcp requires ipv4 address")
	}
	var sa syscall.SockaddrInet4
	sa.Port = int(dstPort)
	copy(sa.Addr[:], d4)
	return syscall.Sendto(l.fd, tcpSegment, 0, &sa)
}

func (l *linuxRawSocketIO) readLoop() {
	buf := make([]byte, 4096)
	for {
		n, from, err := syscall.Recvfrom(l.fd, buf, 0)
		if err != nil {
			select {
			case <-l.doneCh:
				return
			default:
				continue
			}
		}

		var (
			srcIP    net.IP
			sessLocal net.IP
			pkt      TCPPacket
			perr     error
		)
		if l.isV6 {
			// On AF_INET6 SOCK_RAW IPPROTO_TCP, Linux delivers the TCP segment starting at byte 0.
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
			if perr != nil || pkt.DstPort != l.localPort {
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
			totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
			if totalLen > n {
				totalLen = n
			}
			srcIP = net.IPv4(buf[12], buf[13], buf[14], buf[15]).To4()
			dstIP := net.IPv4(buf[16], buf[17], buf[18], buf[19]).To4()
			pkt, perr = ParseTCPPacket(buf[ihl:totalLen])
			if perr != nil || pkt.DstPort != l.localPort {
				continue
			}
			if dstIP != nil && !dstIP.IsUnspecified() {
				sessLocal = dstIP
			} else {
				sessLocal = outboundLocalIP(srcIP)
			}
		}

		key := net.JoinHostPort(srcIP.String(), strconv.Itoa(int(pkt.SrcPort)))
		l.mu.Lock()
		if l.sessions == nil {
			l.mu.Unlock()
			return
		}
		sess := l.sessions[key]
		l.mu.Unlock()
		if sess != nil {
			sess.HandlePacket(pkt)
			continue
		}
		if pkt.Flags&FlagSYN != 0 && pkt.Flags&FlagACK == 0 {
			pio := &boundPacketIO{PacketIO: l, localIP: sessLocal}
			ns := NewVisionTCPSession(pio, srcIP, pkt.SrcPort, false)
			l.mu.Lock()
			if l.sessions != nil && len(l.sessions) < 256 {
				l.sessions[key] = ns
			} else {
				ns = nil
			}
			l.mu.Unlock()
			if ns != nil {
				if err := ns.AcceptSYN(pkt); err == nil {
					select {
					case l.acceptCh <- ns:
					default:
						_ = ns.Close()
					}
				}
			}
		}
	}
}

func (l *linuxRawSocketIO) installRSTSuppression() {
	portStr := strconv.Itoa(int(l.localPort))
	if path, err := exec.LookPath("nft"); err == nil && l.nftTable != "" {
		script := fmt.Sprintf(
			"table inet %s {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\ttcp dport %s notrack\n\t}\n\tchain output_raw {\n\t\ttype filter hook output priority raw; policy accept;\n\t\ttcp sport %s notrack\n\t}\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n\t\ttcp sport %s tcp flags & rst == rst drop\n\t}\n}\n",
			l.nftTable, portStr, portStr, portStr,
		)
		cmd := exec.Command(path, "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if cmd.Run() == nil {
			return
		}
	}
	if path, err := exec.LookPath("iptables"); err == nil {
		_ = exec.Command(path, "-I", "OUTPUT", "1", "-p", "tcp", "--sport", portStr,
			"--tcp-flags", "RST", "RST", "-m", "comment", "--comment", l.rstTag, "-j", "DROP").Run()
	}
	if path, err := exec.LookPath("ip6tables"); err == nil {
		_ = exec.Command(path, "-I", "OUTPUT", "1", "-p", "tcp", "--sport", portStr,
			"--tcp-flags", "RST", "RST", "-m", "comment", "--comment", l.rstTag, "-j", "DROP").Run()
	}
}

func (l *linuxRawSocketIO) removeRSTSuppression() {
	portStr := strconv.Itoa(int(l.localPort))
	if path, err := exec.LookPath("nft"); err == nil && l.nftTable != "" {
		_ = exec.Command(path, "delete", "table", "inet", l.nftTable).Run()
	}
	if path, err := exec.LookPath("iptables"); err == nil {
		_ = exec.Command(path, "-D", "OUTPUT", "-p", "tcp", "--sport", portStr,
			"--tcp-flags", "RST", "RST", "-m", "comment", "--comment", l.rstTag, "-j", "DROP").Run()
	}
	if path, err := exec.LookPath("ip6tables"); err == nil {
		_ = exec.Command(path, "-D", "OUTPUT", "-p", "tcp", "--sport", portStr,
			"--tcp-flags", "RST", "RST", "-m", "comment", "--comment", l.rstTag, "-j", "DROP").Run()
	}
}

func (l *linuxRawSocketIO) Close() error {
	var sessions []*VisionTCPSession
	l.closeOnce.Do(func() {
		close(l.doneCh)
		if l.manageRST {
			l.removeRSTSuppression()
		}
		_ = syscall.Close(l.fd)
		l.mu.Lock()
		sessions = make([]*VisionTCPSession, 0, len(l.sessions))
		for _, s := range l.sessions {
			sessions = append(sessions, s)
		}
		l.sessions = nil
		l.mu.Unlock()
	})
	for _, s := range sessions {
		_ = s.Close()
	}
	return nil
}

// VisionTCPListener accepts inbound dual-stack IPv4/IPv6 VisionTCP connections on Linux.
type VisionTCPListener struct {
	raw4      *linuxRawSocketIO
	raw6      *linuxRawSocketIO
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

// ListenVisionTCP starts a Linux dual-stack raw-socket VisionTCP listener.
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
		raw6, err := newLinuxRawSocketIO(parsedIP, uint16(p), true, true, acceptCh)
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
		raw4 *linuxRawSocketIO
		raw6 *linuxRawSocketIO
		port = uint16(p)
	)
	if VisionTCPSupported() {
		v4IP := parsedIP
		if v4IP == nil || v4IP.To4() == nil {
			v4IP = outboundLocalIP(net.IPv4(8, 8, 8, 8))
		}
		raw4, err = newLinuxRawSocketIO(v4IP, port, false, true, acceptCh)
		if err != nil {
			return nil, err
		}
		port = raw4.LocalPort()
	}

	// Best-effort IPv6 raw listener on the same port when dual-stack bind is allowed.
	wantV6 := parsedIP == nil || parsedIP.IsUnspecified()
	if wantV6 && VisionTCPv6Supported() {
		v6IP := net.IPv6zero
		if raw4 == nil {
			v6IP = outboundLocalIP(net.ParseIP("2001:4860:4860::8888"))
		}
		if r6, err6 := newLinuxRawSocketIO(v6IP, port, true, raw4 == nil, acceptCh); err6 == nil {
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

// DialVisionTCP opens an outbound VisionTCP connection on Linux and exchanges RouteIDs.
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

// DialVisionTCPWithKey opens an outbound IPv4 or IPv6 VisionTCP connection on Linux with optional stealth LinkKey.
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
	raw, err := newLinuxRawSocketIO(localIP, 0, isV6, true, nil)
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
