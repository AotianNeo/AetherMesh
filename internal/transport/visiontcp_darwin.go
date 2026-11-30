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

// VisionTCPPrivilegeHint explains how to enable native VisionTCP when running without root on macOS.
func VisionTCPPrivilegeHint() string {
	if VisionTCPSupported() {
		return ""
	}
	return "VisionTCP requires root privileges on macOS (currently using Real TCP fallback). Run with sudo to enable native VisionTCP."
}

type darwinRawSocketIO struct {
	fd        int
	localIP   net.IP
	localPort uint16
	pfAnchor  string

	mu        sync.Mutex
	sessions  map[string]*VisionTCPSession
	acceptCh  chan *VisionTCPSession
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newDarwinRawSocketIO(localIP net.IP, port uint16) (*darwinRawSocketIO, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open darwin raw tcp socket: %w", err)
	}
	if port == 0 {
		pc, perr := net.ListenPacket("udp4", "0.0.0.0:0")
		if perr != nil {
			_ = syscall.Close(fd)
			return nil, perr
		}
		port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		_ = pc.Close()
	}

	l4 := localIP.To4()
	if l4 == nil {
		l4 = net.IPv4(0, 0, 0, 0).To4()
	}

	ioObj := &darwinRawSocketIO{
		fd:        fd,
		localIP:   l4,
		localPort: port,
		pfAnchor:  fmt.Sprintf("com.apple/aethermesh_vtcp_%d", port),
		sessions:  make(map[string]*VisionTCPSession),
		acceptCh:  make(chan *VisionTCPSession, 64),
		doneCh:    make(chan struct{}),
	}
	ioObj.installRSTSuppression()
	go ioObj.readLoop()
	return ioObj, nil
}

func (d *darwinRawSocketIO) LocalIP() net.IP     { return d.localIP }
func (d *darwinRawSocketIO) LocalPort() uint16 { return d.localPort }

func (d *darwinRawSocketIO) SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error {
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
		n, _, err := syscall.Recvfrom(d.fd, buf, 0)
		if err != nil {
			select {
			case <-d.doneCh:
				return
			default:
				continue
			}
		}
		if n < 40 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || ihl+visionTCPHeaderLen > n {
			continue
		}
		srcIP := net.IPv4(buf[12], buf[13], buf[14], buf[15]).To4()
		// Use actual bytes received (n) rather than buf[2:4] because BSD raw sockets convert ip_len to host byte order.
		pkt, perr := ParseTCPPacket(buf[ihl:n])
		if perr != nil || pkt.DstPort != d.localPort {
			continue
		}
		key := fmt.Sprintf("%s:%d", srcIP.String(), pkt.SrcPort)
		d.mu.Lock()
		sess := d.sessions[key]
		d.mu.Unlock()
		if sess != nil {
			sess.HandlePacket(pkt)
			continue
		}
		if pkt.Flags&FlagSYN != 0 && pkt.Flags&FlagACK == 0 {
			ns := NewVisionTCPSession(d, srcIP, pkt.SrcPort, false)
			d.mu.Lock()
			if len(d.sessions) < 256 {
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
		d.removeRSTSuppression()
		_ = syscall.Close(d.fd)
		d.mu.Lock()
		sessions := d.sessions
		d.sessions = nil
		d.mu.Unlock()
		for _, s := range sessions {
			_ = s.Close()
		}
	})
	return nil
}

// VisionTCPListener accepts inbound VisionTCP connections on macOS.
type VisionTCPListener struct {
	raw *darwinRawSocketIO
}

func (f *VisionTCPListener) Port() uint16 { return f.raw.LocalPort() }

func (f *VisionTCPListener) Accept() (FrameConn, error) {
	select {
	case s := <-f.raw.acceptCh:
		return s, nil
	case <-f.raw.doneCh:
		return nil, net.ErrClosed
	}
}

func (f *VisionTCPListener) Close() error { return f.raw.Close() }

// ListenVisionTCP starts a macOS raw-socket VisionTCP listener.
func ListenVisionTCP(addr string) (*VisionTCPListener, error) {
	if !VisionTCPSupported() {
		return nil, ErrVisionTCPNotSupported
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host)
	if ip == nil {
		ip = outboundLocalIP(net.IPv4(8, 8, 8, 8))
	}
	raw, err := newDarwinRawSocketIO(ip, uint16(p))
	if err != nil {
		return nil, err
	}
	return &VisionTCPListener{raw: raw}, nil
}

// DialVisionTCP opens an outbound VisionTCP connection on macOS and exchanges RouteIDs.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

// DialVisionTCPWithKey opens an outbound VisionTCP connection on macOS with optional stealth LinkKey.
func DialVisionTCPWithKey(ctx context.Context, addr, localRouteID string, linkKey []byte) (FrameConn, string, error) {
	if !VisionTCPSupported() {
		return nil, "", ErrVisionTCPNotSupported
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", fmt.Errorf("invalid visiontcp port: %s", portStr)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return nil, "", fmt.Errorf("resolve visiontcp host %s: %w", host, err)
	}
	dstIP := ips[0].To4()
	localIP := outboundLocalIP(dstIP)
	raw, err := newDarwinRawSocketIO(localIP, 0)
	if err != nil {
		return nil, "", err
	}
	sess := NewVisionTCPSession(raw, dstIP, uint16(port), true)
	key := fmt.Sprintf("%s:%d", dstIP.String(), port)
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
