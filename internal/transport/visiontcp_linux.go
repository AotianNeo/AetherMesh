//go:build linux

package transport

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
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
	fd              int
	isV6            bool
	manageRST       bool
	localIP         net.IP
	localPort       uint16
	rstTag          string
	nftTable        string
	rstUsedComment4 bool
	rstUsedComment6 bool
	rstUsedWait4    bool
	rstUsedWait6    bool

	mu        sync.Mutex
	sessions  map[string]*VisionTCPConn
	acceptCh  chan *VisionTCPConn
	closeOnce sync.Once
	doneCh    chan struct{}
}

func isLinuxVirtualTunnelInterface(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "meta") ||
		strings.HasPrefix(lower, "wg") ||
		strings.HasPrefix(lower, "tailscale") ||
		strings.HasPrefix(lower, "ppp") ||
		strings.HasPrefix(lower, "docker") ||
		strings.HasPrefix(lower, "veth") ||
		strings.HasPrefix(lower, "br-") ||
		strings.HasPrefix(lower, "virbr") ||
		strings.HasPrefix(lower, "cni") ||
		strings.HasPrefix(lower, "flannel") ||
		strings.HasPrefix(lower, "dummy") ||
		strings.HasPrefix(lower, "ifb") ||
		strings.HasPrefix(lower, "sit") ||
		strings.HasPrefix(lower, "ip6tnl") ||
		strings.HasPrefix(lower, "ip6gre") ||
		lower == "lo"
}

func isLinuxBenchmarkTUNIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func findLinuxInterfaceByIP(target net.IP) (string, bool) {
	if target == nil || target.IsUnspecified() {
		return "", false
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, ifc := range ifaces {
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.Equal(target) {
				return ifc.Name, true
			}
		}
	}
	return "", false
}

func pickLinuxUsableAddrOnInterface(ifName string, isV6 bool) net.IP {
	ifc, err := net.InterfaceByName(ifName)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return nil
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || isLinuxBenchmarkTUNIP(ip) {
			continue
		}
		if isV6 {
			if ip.To4() == nil && ip.IsGlobalUnicast() {
				return ip.To16()
			}
		} else if v4 := ip.To4(); v4 != nil {
			return v4
		}
	}
	return nil
}

func linuxDefaultPhysicalIPv4Interface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ifName := fields[0]
		dest := fields[1]
		flagsHex := fields[3]
		if dest != "00000000" || isLinuxVirtualTunnelInterface(ifName) {
			continue
		}
		if flags, err := strconv.ParseUint(flagsHex, 16, 32); err == nil && flags&0x1 == 0 {
			continue
		}
		return ifName
	}
	return ""
}

func linuxPhysicalIfacePriority(name string) int {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "wlan") || strings.HasPrefix(lower, "wifi"):
		return 100
	case strings.HasPrefix(lower, "eth") || strings.HasPrefix(lower, "en"):
		return 90
	case strings.HasPrefix(lower, "rmnet") || strings.HasPrefix(lower, "ccmni") || strings.HasPrefix(lower, "wwan"):
		return 80
	case strings.HasPrefix(lower, "v4-"):
		return 70
	default:
		return 50
	}
}

func linuxFallbackPhysicalInterface(isV6 bool) (net.IP, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, ""
	}
	bestPrio := -1
	var bestIP net.IP
	var bestName string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isLinuxVirtualTunnelInterface(ifc.Name) {
			continue
		}
		ip := pickLinuxUsableAddrOnInterface(ifc.Name, isV6)
		if ip == nil {
			continue
		}
		prio := linuxPhysicalIfacePriority(ifc.Name)
		if prio > bestPrio {
			bestPrio = prio
			bestIP = ip
			bestName = ifc.Name
		}
	}
	return bestIP, bestName
}

func selectLinuxPhysicalEgress(dst net.IP, isV6 bool) (net.IP, string) {
	if dst != nil && dst.IsLoopback() {
		if isV6 {
			return net.IPv6loopback, ""
		}
		return net.IPv4(127, 0, 0, 1).To4(), ""
	}
	if prefIf := PreferredPhysicalInterface(); prefIf != "" && !isLinuxVirtualTunnelInterface(prefIf) {
		if physIP := pickLinuxUsableAddrOnInterface(prefIf, isV6); physIP != nil {
			return physIP, prefIf
		}
	}
	candIP := outboundLocalIP(dst)
	if candIP != nil && !candIP.IsLoopback() && !isLinuxBenchmarkTUNIP(candIP) {
		if ifName, ok := findLinuxInterfaceByIP(candIP); ok && !isLinuxVirtualTunnelInterface(ifName) {
			return candIP, ""
		}
	}
	if !isV6 {
		if defIf := linuxDefaultPhysicalIPv4Interface(); defIf != "" {
			if physIP := pickLinuxUsableAddrOnInterface(defIf, false); physIP != nil {
				return physIP, defIf
			}
		}
	}
	if physIP, physIf := linuxFallbackPhysicalInterface(isV6); physIP != nil {
		return physIP, physIf
	}
	return candIP, ""
}

func tuneLinuxRawSocketBuffers(fd int) {
	sizes := []int{8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024}
	for _, opt := range []int{syscall.SO_RCVBUF, syscall.SO_SNDBUF} {
		for _, sz := range sizes {
			if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, opt, sz) == nil {
				break
			}
		}
	}
}

func newLinuxRawSocketIO(localIP net.IP, port uint16, boundIf string, isV6 bool, manageRST bool, sharedAcceptCh chan *VisionTCPConn) (*linuxRawSocketIO, error) {
	family := syscall.AF_INET
	if isV6 {
		family = syscall.AF_INET6
	}
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("open raw tcp socket: %w", err)
	}
	tuneLinuxRawSocketBuffers(fd)
	if boundIf != "" {
		if berr := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, boundIf); berr != nil {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("bind raw tcp socket to %s: %w", boundIf, berr)
		}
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
		acceptCh = make(chan *VisionTCPConn, 64)
	}

	ioObj := &linuxRawSocketIO{
		fd:        fd,
		isV6:      isV6,
		manageRST: manageRST,
		localIP:   normLocal,
		localPort: port,
		rstTag:    fmt.Sprintf("aethermesh-visiontcp-%d", port),
		nftTable:  fmt.Sprintf("aethermesh_vtcp_%d", port),
		sessions:  make(map[string]*VisionTCPConn),
		acceptCh:  acceptCh,
		doneCh:    make(chan struct{}),
	}
	if manageRST {
		ioObj.installRSTSuppression()
	}
	go ioObj.readLoop()
	return ioObj, nil
}

func (l *linuxRawSocketIO) removeSession(key string, conn *VisionTCPConn) {
	l.mu.Lock()
	if l.sessions != nil && l.sessions[key] == conn {
		delete(l.sessions, key)
	}
	l.mu.Unlock()
}

func (l *linuxRawSocketIO) LocalIP() net.IP   { return l.localIP }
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
	buf := make([]byte, 65536)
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
			srcIP     net.IP
			sessLocal net.IP
			pkt       TCPPacket
			perr      error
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
			var dstIP net.IP
			var ok bool
			srcIP, dstIP, pkt, ok = parseLinuxRawIPv4TCPPacket(buf[:n])
			if !ok || pkt.DstPort != l.localPort {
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
			var ns *VisionTCPConn
			ns = NewVisionTCPConn(pio, srcIP, pkt.SrcPort, false, func() {
				l.removeSession(key, ns)
			})
			l.mu.Lock()
			if l.sessions != nil && l.sessions[key] == nil && len(l.sessions) < 256 {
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

func findLinuxFirewallBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/system/bin", "/system/xbin", "/sbin", "/usr/sbin", "/usr/bin"} {
		cand := dir + "/" + name
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return ""
}

func installIptablesRSTRule(bin, portStr, tag string) (usedComment bool, usedWait bool) {
	if bin == "" {
		return false, false
	}
	attempts := []struct {
		args    []string
		comment bool
		wait    bool
	}{
		{
			args:    []string{"-w", "-I", "OUTPUT", "1", "-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST", "-m", "comment", "--comment", tag, "-j", "DROP"},
			comment: true,
			wait:    true,
		},
		{
			args:    []string{"-w", "-I", "OUTPUT", "1", "-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST", "-j", "DROP"},
			comment: false,
			wait:    true,
		},
		{
			args:    []string{"-I", "OUTPUT", "1", "-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST", "-j", "DROP"},
			comment: false,
			wait:    false,
		},
	}
	for _, a := range attempts {
		if exec.Command(bin, a.args...).Run() == nil {
			return a.comment, a.wait
		}
	}
	return false, false
}

func removeIptablesRSTRule(bin, portStr, tag string, usedComment, usedWait bool) {
	if bin == "" {
		return
	}
	var args []string
	if usedWait {
		args = append(args, "-w")
	}
	args = append(args, "-D", "OUTPUT", "-p", "tcp", "--sport", portStr, "--tcp-flags", "RST", "RST")
	if usedComment {
		args = append(args, "-m", "comment", "--comment", tag)
	}
	args = append(args, "-j", "DROP")
	_ = exec.Command(bin, args...).Run()
}

func (l *linuxRawSocketIO) installRSTSuppression() {
	portStr := strconv.Itoa(int(l.localPort))
	if path := findLinuxFirewallBin("nft"); path != "" && l.nftTable != "" {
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
	if path := findLinuxFirewallBin("iptables"); path != "" {
		l.rstUsedComment4, l.rstUsedWait4 = installIptablesRSTRule(path, portStr, l.rstTag)
	}
	if path := findLinuxFirewallBin("ip6tables"); path != "" {
		l.rstUsedComment6, l.rstUsedWait6 = installIptablesRSTRule(path, portStr, l.rstTag)
	}
}

func (l *linuxRawSocketIO) removeRSTSuppression() {
	portStr := strconv.Itoa(int(l.localPort))
	if path := findLinuxFirewallBin("nft"); path != "" && l.nftTable != "" {
		_ = exec.Command(path, "delete", "table", "inet", l.nftTable).Run()
	}
	if path := findLinuxFirewallBin("iptables"); path != "" {
		removeIptablesRSTRule(path, portStr, l.rstTag, l.rstUsedComment4, l.rstUsedWait4)
	}
	if path := findLinuxFirewallBin("ip6tables"); path != "" {
		removeIptablesRSTRule(path, portStr, l.rstTag, l.rstUsedComment6, l.rstUsedWait6)
	}
}

func (l *linuxRawSocketIO) Close() error {
	var sessions []*VisionTCPConn
	l.closeOnce.Do(func() {
		close(l.doneCh)
		if l.manageRST {
			l.removeRSTSuppression()
		}
		_ = syscall.Close(l.fd)
		l.mu.Lock()
		sessions = make([]*VisionTCPConn, 0, len(l.sessions))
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
	acceptCh  chan *VisionTCPConn
	doneCh    chan struct{}
	closeOnce sync.Once
}

func (f *VisionTCPListener) Port() uint16 { return f.port }

// AcceptConn returns the next raw stateless VisionTCPConn datagram connection.
func (f *VisionTCPListener) AcceptConn() (*VisionTCPConn, error) {
	select {
	case s := <-f.acceptCh:
		return s, nil
	case <-f.doneCh:
		return nil, net.ErrClosed
	}
}

// Accept returns the next VisionTCP connection upgraded with an SCTP FrameConn.
func (f *VisionTCPListener) Accept() (FrameConn, error) {
	rawConn, err := f.AcceptConn()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	fc, err := acceptSCTPFrameConn(ctx, rawConn, rawConn.LocalAddr(), rawConn.RemoteAddr())
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return fc, nil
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
	acceptCh := make(chan *VisionTCPConn, 64)

	// Explicit IPv6-only bind address (not unspecified "::")
	if parsedIP != nil && parsedIP.To4() == nil && !parsedIP.IsUnspecified() {
		if !VisionTCPv6Supported() {
			return nil, ErrVisionTCPNotSupported
		}
		raw6, err := newLinuxRawSocketIO(parsedIP, uint16(p), "", true, true, acceptCh)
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
			v4IP, _ = selectLinuxPhysicalEgress(net.IPv4(8, 8, 8, 8), false)
		}
		raw4, err = newLinuxRawSocketIO(v4IP, port, "", false, true, acceptCh)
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
		if r6, err6 := newLinuxRawSocketIO(v6IP, port, "", true, raw4 == nil, acceptCh); err6 == nil {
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

// ListenVisionTCPPacketConn exposes a standard net.PacketConn over Linux VisionTCP.
func ListenVisionTCPPacketConn(addr string) (*VisionTCPPacketConn, error) {
	ln, err := ListenVisionTCP(addr)
	if err != nil {
		return nil, err
	}
	var ip net.IP = net.IPv4zero.To4()
	if ln.raw4 != nil {
		ip = ln.raw4.LocalIP()
	} else if ln.raw6 != nil {
		ip = ln.raw6.LocalIP()
	}
	laddr := &net.TCPAddr{IP: ip, Port: int(ln.Port())}
	return NewVisionTCPPacketConn(laddr, ln.AcceptConn, DialVisionTCPConn, ln.Close), nil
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

// DialVisionTCPConn opens an outbound stateless VisionTCPConn datagram connection on Linux.
func DialVisionTCPConn(ctx context.Context, addr string) (*VisionTCPConn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid visiontcp port: %s", portStr)
	}
	dstIP, isV6, err := resolveVisionTargetIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if isV6 {
		if !VisionTCPv6Supported() {
			return nil, ErrVisionTCPNotSupported
		}
	} else if !VisionTCPSupported() {
		return nil, ErrVisionTCPNotSupported
	}

	localIP, boundIf := selectLinuxPhysicalEgress(dstIP, isV6)
	raw, err := newLinuxRawSocketIO(localIP, 0, boundIf, isV6, true, nil)
	if err != nil {
		return nil, err
	}

	key := net.JoinHostPort(dstIP.String(), strconv.Itoa(port))
	var conn *VisionTCPConn
	conn = NewVisionTCPConn(raw, dstIP, uint16(port), true, func() {
		raw.removeSession(key, conn)
	})
	raw.mu.Lock()
	raw.sessions[key] = conn
	raw.mu.Unlock()

	if err := conn.DialHandshake(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

// DialVisionTCP opens an outbound VisionTCP connection on Linux and exchanges RouteIDs.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

// DialVisionTCPWithKey opens an outbound IPv4 or IPv6 VisionTCP connection on Linux with optional stealth LinkKey.
func DialVisionTCPWithKey(ctx context.Context, addr, localRouteID string, linkKey []byte) (FrameConn, string, error) {
	rawConn, err := DialVisionTCPConn(ctx, addr)
	if err != nil {
		return nil, "", err
	}

	var dgramConn net.Conn = rawConn
	if len(linkKey) > 0 {
		sc, serr := newClientStealthDatagramConn(rawConn, linkKey)
		if serr != nil {
			_ = rawConn.Close()
			return nil, "", serr
		}
		dgramConn = sc
	}

	fc, err := dialSCTPFrameConn(ctx, dgramConn, rawConn.LocalAddr(), rawConn.RemoteAddr())
	if err != nil {
		_ = rawConn.Close()
		return nil, "", err
	}

	var remoteID string
	if len(linkKey) > 0 {
		remoteID, err = exchangeRouteIDStealth(ctx, fc, localRouteID, linkKey, false, nil)
	} else {
		remoteID, err = exchangeRouteID(ctx, fc, localRouteID)
	}
	if err != nil {
		_ = fc.Close()
		return nil, "", err
	}
	return fc, remoteID, nil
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
