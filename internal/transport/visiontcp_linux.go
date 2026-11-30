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

// VisionTCPPrivilegeHint explains how to enable native VisionTCP when running without root on Linux.
func VisionTCPPrivilegeHint() string {
	if VisionTCPSupported() {
		return ""
	}
	return "VisionTCP requires root/CAP_NET_RAW privileges on Linux (currently using Real TCP fallback). Run with sudo to enable native VisionTCP."
}

type linuxRawSocketIO struct {
	fd        int
	localIP   net.IP
	localPort uint16
	rstTag    string
	nftTable  string

	mu        sync.Mutex
	sessions  map[string]*VisionTCPSession
	acceptCh  chan *VisionTCPSession
	closed    bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func newLinuxRawSocketIO(localIP net.IP, port uint16) (*linuxRawSocketIO, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open raw tcp socket: %w", err)
	}
	if port == 0 {
		// Pick an ephemeral high port via UDP bind probe so the kernel does not use it.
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

	ioObj := &linuxRawSocketIO{
		fd:        fd,
		localIP:   l4,
		localPort: port,
		rstTag:    fmt.Sprintf("aethermesh-visiontcp-%d", port),
		nftTable:  fmt.Sprintf("aethermesh_vtcp_%d", port),
		sessions:  make(map[string]*VisionTCPSession),
		acceptCh:  make(chan *VisionTCPSession, 64),
		doneCh:    make(chan struct{}),
	}
	ioObj.installRSTSuppression()
	go ioObj.readLoop()
	return ioObj, nil
}

func (l *linuxRawSocketIO) LocalIP() net.IP     { return l.localIP }
func (l *linuxRawSocketIO) LocalPort() uint16 { return l.localPort }

func (l *linuxRawSocketIO) SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error {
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
		n, _, err := syscall.Recvfrom(l.fd, buf, 0)
		if err != nil {
			select {
			case <-l.doneCh:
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
		totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
		if totalLen > n {
			totalLen = n
		}
		srcIP := net.IPv4(buf[12], buf[13], buf[14], buf[15]).To4()
		pkt, perr := ParseTCPPacket(buf[ihl:totalLen])
		if perr != nil || pkt.DstPort != l.localPort {
			continue
		}
		key := fmt.Sprintf("%s:%d", srcIP.String(), pkt.SrcPort)
		l.mu.Lock()
		sess := l.sessions[key]
		l.mu.Unlock()
		if sess != nil {
			sess.HandlePacket(pkt)
			continue
		}
		if pkt.Flags&FlagSYN != 0 && pkt.Flags&FlagACK == 0 {
			ns := NewVisionTCPSession(l, srcIP, pkt.SrcPort, false)
			l.mu.Lock()
			if len(l.sessions) < 256 {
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
			"table inet %s {\n\tchain output {\n\t\ttype filter hook output priority 0; policy accept;\n\t\ttcp sport %s tcp flags & rst == rst drop\n\t}\n}\n",
			l.nftTable, portStr,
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
}

func (l *linuxRawSocketIO) Close() error {
	l.closeOnce.Do(func() {
		close(l.doneCh)
		l.removeRSTSuppression()
		_ = syscall.Close(l.fd)
		l.mu.Lock()
		sessions := l.sessions
		l.sessions = nil
		l.mu.Unlock()
		for _, s := range sessions {
			_ = s.Close()
		}
	})
	return nil
}

// VisionTCPListener accepts inbound VisionTCP connections on Linux.
type VisionTCPListener struct {
	raw *linuxRawSocketIO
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

// ListenVisionTCP starts a Linux raw-socket VisionTCP listener.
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
	raw, err := newLinuxRawSocketIO(ip, uint16(p))
	if err != nil {
		return nil, err
	}
	return &VisionTCPListener{raw: raw}, nil
}

// DialVisionTCP opens an outbound VisionTCP connection on Linux and exchanges RouteIDs.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

// DialVisionTCPWithKey opens an outbound VisionTCP connection on Linux with optional stealth LinkKey.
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
	raw, err := newLinuxRawSocketIO(localIP, 0)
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
