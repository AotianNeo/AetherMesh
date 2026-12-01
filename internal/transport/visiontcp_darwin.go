//go:build darwin

package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

func bpfAvailable() bool {
	for i := 0; i < 64; i++ {
		fd, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err == nil {
			_ = syscall.Close(fd)
			return true
		}
		if errors.Is(err, syscall.EBUSY) {
			continue
		}
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOENT) {
			return false
		}
	}
	return false
}

// VisionTCPSupported returns true when running as root on macOS with raw TCP send and BPF capture access.
func VisionTCPSupported() bool {
	if os.Geteuid() != 0 {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return bpfAvailable()
}

// VisionTCPv6Supported returns true when running as root on macOS with IPv6 raw TCP send and BPF capture access.
func VisionTCPv6Supported() bool {
	if os.Geteuid() != 0 {
		return false
	}
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	return bpfAvailable()
}

// VisionTCPPrivilegeHint explains how to enable native VisionTCP when running without root on macOS.
func VisionTCPPrivilegeHint() string {
	if VisionTCPSupported() {
		return ""
	}
	return "VisionTCP requires root privileges (BPF + raw socket) on macOS (currently using Real TCP fallback). Run with sudo to enable native VisionTCP."
}

type darwinBPFReader struct {
	fd     int
	bufLen int
	dlt    uint32
}

type darwinRawSocketIO struct {
	fd4       int
	fd6       int
	bpfs      []darwinBPFReader
	localIP4  net.IP
	localIP6  net.IP
	localPort uint16
	pfAnchor  string
	manageRST bool

	mu        sync.Mutex
	sessions  map[string]*VisionTCPConn
	acceptCh  chan *VisionTCPConn
	closeOnce sync.Once
	doneCh    chan struct{}
}

func bpfIoctl(fd int, req uintptr, ptr unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(ptr))
	if errno != 0 {
		return errno
	}
	return nil
}

func isVirtualTunnelInterfaceName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "utun") ||
		strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "ppp") ||
		strings.HasPrefix(lower, "wg") ||
		strings.HasPrefix(lower, "tailscale") ||
		strings.HasPrefix(lower, "gif") ||
		strings.HasPrefix(lower, "stf")
}

func isBenchmarkTUNIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

func findInterfaceByIP(target net.IP) (string, bool) {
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

func pickUsableAddrOnInterface(ifName string, isV6 bool) net.IP {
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
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		if isBenchmarkTUNIP(ip) {
			continue
		}
		if isV6 {
			if ip.To4() == nil && ip.IsGlobalUnicast() {
				return ip.To16()
			}
		} else {
			if v4 := ip.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func darwinDefaultRouteInterface(isV6 bool) string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	args := []string{"-n", "get", "default"}
	if isV6 {
		args = []string{"-n", "get", "-inet6", "default"}
	}
	out, err := exec.CommandContext(ctx, "/sbin/route", args...).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "interface:") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "interface:"))
		}
	}
	return ""
}

func selectDarwinPhysicalEgress(dst net.IP, isV6 bool) (net.IP, string, error) {
	if dst != nil && dst.IsLoopback() {
		if isV6 {
			return net.IPv6loopback, "lo0", nil
		}
		return net.IPv4(127, 0, 0, 1).To4(), "lo0", nil
	}

	candIP := outboundLocalIP(dst)
	if candIP != nil && !candIP.IsLoopback() && !isBenchmarkTUNIP(candIP) {
		if ifName, ok := findInterfaceByIP(candIP); ok && !isVirtualTunnelInterfaceName(ifName) {
			return candIP, ifName, nil
		}
	}

	if defIf := darwinDefaultRouteInterface(isV6); defIf != "" && !isVirtualTunnelInterfaceName(defIf) {
		if physIP := pickUsableAddrOnInterface(defIf, isV6); physIP != nil {
			return physIP, defIf, nil
		}
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagRunning == 0 {
				continue
			}
			if !strings.HasPrefix(ifc.Name, "en") || isVirtualTunnelInterfaceName(ifc.Name) {
				continue
			}
			if physIP := pickUsableAddrOnInterface(ifc.Name, isV6); physIP != nil {
				return physIP, ifc.Name, nil
			}
		}
	}
	return nil, "", ErrVisionTCPNotSupported
}

func selectDarwinBPFInterfaces(targetIP net.IP, boundIf string) []string {
	if boundIf != "" && !isVirtualTunnelInterfaceName(boundIf) {
		return []string{boundIf}
	}
	if targetIP != nil && !targetIP.IsUnspecified() {
		if targetIP.IsLoopback() {
			return []string{"lo0"}
		}
		if ifName, ok := findInterfaceByIP(targetIP); ok && !isVirtualTunnelInterfaceName(ifName) {
			return []string{ifName}
		}
	}

	out := []string{"lo0"}
	seen := map[string]struct{}{"lo0": {}}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	var enIfaces, otherIfaces []string
	for _, ifc := range ifaces {
		if len(out)+len(enIfaces)+len(otherIfaces) >= 8 {
			break
		}
		if _, ok := seen[ifc.Name]; ok {
			continue
		}
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagRunning == 0 {
			continue
		}
		if isVirtualTunnelInterfaceName(ifc.Name) ||
			strings.HasPrefix(ifc.Name, "awdl") ||
			strings.HasPrefix(ifc.Name, "llw") ||
			strings.HasPrefix(ifc.Name, "anpi") ||
			strings.HasPrefix(ifc.Name, "ap") {
			continue
		}
		addrs, aerr := ifc.Addrs()
		if aerr != nil {
			continue
		}
		hasUsableAddr := false
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || isBenchmarkTUNIP(ip) {
				continue
			}
			if v4 := ip.To4(); v4 != nil || (ip.To16() != nil && ip.IsGlobalUnicast()) {
				hasUsableAddr = true
				break
			}
		}
		if !hasUsableAddr {
			continue
		}
		seen[ifc.Name] = struct{}{}
		if strings.HasPrefix(ifc.Name, "en") {
			enIfaces = append(enIfaces, ifc.Name)
		} else {
			otherIfaces = append(otherIfaces, ifc.Name)
		}
	}
	out = append(out, enIfaces...)
	out = append(out, otherIfaces...)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func buildTCPDstPortBPF(dlt uint32, dstPort uint16) []syscall.BpfInsn {
	var off uint32
	switch dlt {
	case syscall.DLT_EN10MB:
		off = 14
	case syscall.DLT_NULL:
		off = 4
	case syscall.DLT_RAW:
		off = 0
	default:
		return nil
	}
	return []syscall.BpfInsn{
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: off},
		{Code: syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K, K: 0xf0},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 6, K: 0x40},
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: off + 9},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 10, K: 6},
		{Code: syscall.BPF_LDX | syscall.BPF_B | syscall.BPF_MSH, K: off},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_IND, K: off + 2},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 6, Jf: 7, K: uint32(dstPort)},
		{Code: syscall.BPF_JMP | syscall.BPF_JA, K: 6},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 5, K: 0x60},
		{Code: syscall.BPF_LD | syscall.BPF_B | syscall.BPF_ABS, K: off + 6},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 3, K: 6},
		{Code: syscall.BPF_LD | syscall.BPF_H | syscall.BPF_ABS, K: off + 42},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 0, Jf: 1, K: uint32(dstPort)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffff},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: 0},
	}
}

func openDarwinBPF(ifName string, dstPort uint16) (darwinBPFReader, error) {
	fd := -1
	var openErr error
	for i := 0; i < 256; i++ {
		f, err := syscall.Open(fmt.Sprintf("/dev/bpf%d", i), syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err == nil {
			fd = f
			break
		}
		openErr = err
		if errors.Is(err, syscall.EBUSY) {
			continue
		}
		if errors.Is(err, syscall.ENOENT) {
			break
		}
		return darwinBPFReader{}, fmt.Errorf("open /dev/bpf%d: %w", i, err)
	}
	if fd < 0 {
		return darwinBPFReader{}, fmt.Errorf("no free /dev/bpf device: %w", openErr)
	}

	closeOnErr := func(err error) (darwinBPFReader, error) {
		_ = syscall.Close(fd)
		return darwinBPFReader{}, err
	}

	reqLen := uint32(32768)
	_ = bpfIoctl(fd, syscall.BIOCSBLEN, unsafe.Pointer(&reqLen))

	var ifreq [32]byte
	copy(ifreq[:15], ifName)
	if err := bpfIoctl(fd, syscall.BIOCSETIF, unsafe.Pointer(&ifreq[0])); err != nil {
		return closeOnErr(fmt.Errorf("BIOCSETIF %s: %w", ifName, err))
	}

	var bufLen uint32
	if err := bpfIoctl(fd, syscall.BIOCGBLEN, unsafe.Pointer(&bufLen)); err != nil || bufLen < 4096 {
		bufLen = 32768
	}

	imm := uint32(1)
	_ = bpfIoctl(fd, syscall.BIOCIMMEDIATE, unsafe.Pointer(&imm))

	seeSent := uint32(0)
	if ifName == "lo0" {
		seeSent = 1
	}
	_ = bpfIoctl(fd, syscall.BIOCSSEESENT, unsafe.Pointer(&seeSent))

	tv := syscall.Timeval{Sec: 0, Usec: 200000}
	_ = bpfIoctl(fd, syscall.BIOCSRTIMEOUT, unsafe.Pointer(&tv))

	var dlt uint32
	if err := bpfIoctl(fd, syscall.BIOCGDLT, unsafe.Pointer(&dlt)); err != nil {
		dlt = syscall.DLT_EN10MB
	}

	if insns := buildTCPDstPortBPF(dlt, dstPort); len(insns) > 0 {
		prog := syscall.BpfProgram{
			Len:   uint32(len(insns)),
			Insns: &insns[0],
		}
		_ = bpfIoctl(fd, syscall.BIOCSETF, unsafe.Pointer(&prog))
	}

	return darwinBPFReader{fd: fd, bufLen: int(bufLen), dlt: dlt}, nil
}

func newDarwinRawSocketIO(localIP4, localIP6 net.IP, port uint16, targetIP net.IP, boundIf string, wantV4, wantV6, manageRST bool) (*darwinRawSocketIO, error) {
	fd4, fd6 := -1, -1
	if wantV4 {
		f, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
		if err != nil {
			return nil, fmt.Errorf("open darwin raw tcp socket: %w", err)
		}
		fd4 = f
	}
	if wantV6 {
		f, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
		if err != nil {
			if fd4 < 0 {
				return nil, fmt.Errorf("open darwin raw ipv6 tcp socket: %w", err)
			}
		} else {
			fd6 = f
		}
	}

	cleanupFds := func() {
		if fd4 >= 0 {
			_ = syscall.Close(fd4)
		}
		if fd6 >= 0 {
			_ = syscall.Close(fd6)
		}
	}

	if boundIf != "" && boundIf != "lo0" {
		ifc, err := net.InterfaceByName(boundIf)
		if err != nil {
			cleanupFds()
			return nil, fmt.Errorf("lookup physical interface %s: %w", boundIf, err)
		}
		if fd4 >= 0 {
			if err := syscall.SetsockoptInt(fd4, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifc.Index); err != nil {
				cleanupFds()
				return nil, fmt.Errorf("bind raw ipv4 socket to %s: %w", boundIf, err)
			}
		}
		if fd6 >= 0 {
			const ipv6BoundIf = 125 // IPV6_BOUND_IF on Darwin XNU
			if err := syscall.SetsockoptInt(fd6, syscall.IPPROTO_IPV6, ipv6BoundIf, ifc.Index); err != nil {
				cleanupFds()
				return nil, fmt.Errorf("bind raw ipv6 socket to %s: %w", boundIf, err)
			}
		}
	}

	if port == 0 {
		netw, laddr := "udp4", "0.0.0.0:0"
		if fd4 < 0 && fd6 >= 0 {
			netw, laddr = "udp6", "[::]:0"
		}
		pc, perr := net.ListenPacket(netw, laddr)
		if perr != nil {
			cleanupFds()
			return nil, perr
		}
		port = uint16(pc.LocalAddr().(*net.UDPAddr).Port)
		_ = pc.Close()
	}

	ifaces := selectDarwinBPFInterfaces(targetIP, boundIf)
	var bpfs []darwinBPFReader
	for _, ifName := range ifaces {
		r, berr := openDarwinBPF(ifName, port)
		if berr == nil {
			bpfs = append(bpfs, r)
		}
	}
	if len(bpfs) == 0 {
		cleanupFds()
		return nil, fmt.Errorf("open darwin bpf readers for port %d failed (interfaces=%v)", port, ifaces)
	}

	var norm4, norm6 net.IP
	if localIP4 != nil {
		norm4 = localIP4.To4()
	}
	if localIP6 != nil && localIP6.To4() == nil {
		norm6 = localIP6.To16()
	}

	ioObj := &darwinRawSocketIO{
		fd4:       fd4,
		fd6:       fd6,
		bpfs:      bpfs,
		localIP4:  norm4,
		localIP6:  norm6,
		localPort: port,
		pfAnchor:  fmt.Sprintf("com.apple/aethermesh_vtcp_%d", port),
		manageRST: manageRST,
		sessions:  make(map[string]*VisionTCPConn),
		acceptCh:  make(chan *VisionTCPConn, 64),
		doneCh:    make(chan struct{}),
	}
	if manageRST {
		ioObj.installRSTSuppression()
	}
	for _, b := range bpfs {
		go ioObj.readBPFLoop(b)
	}
	return ioObj, nil
}

func (d *darwinRawSocketIO) removeSession(key string, conn *VisionTCPConn) {
	d.mu.Lock()
	if d.sessions != nil && d.sessions[key] == conn {
		delete(d.sessions, key)
	}
	d.mu.Unlock()
}

func (d *darwinRawSocketIO) LocalIP() net.IP {
	if d.localIP4 != nil {
		return d.localIP4
	}
	if d.localIP6 != nil {
		return d.localIP6
	}
	return net.IPv4zero.To4()
}

func (d *darwinRawSocketIO) LocalPort() uint16 { return d.localPort }

func (d *darwinRawSocketIO) SendPacket(dstIP net.IP, dstPort uint16, tcpSegment []byte) error {
	if dstIP == nil {
		return fmt.Errorf("visiontcp nil dst ip")
	}
	if d4 := dstIP.To4(); d4 != nil {
		if d.fd4 < 0 {
			return fmt.Errorf("visiontcp ipv4 socket not open")
		}
		var sa syscall.SockaddrInet4
		sa.Port = int(dstPort)
		copy(sa.Addr[:], d4)
		return syscall.Sendto(d.fd4, tcpSegment, 0, &sa)
	}
	if d.fd6 < 0 {
		return fmt.Errorf("visiontcp ipv6 socket not open")
	}
	d16 := dstIP.To16()
	if d16 == nil {
		return fmt.Errorf("visiontcp invalid ipv6 address")
	}
	var sa syscall.SockaddrInet6
	// Port must be 0 on AF_INET6 SOCK_RAW sockets on macOS XNU to avoid EINVAL; destination port is in the TCP header.
	sa.Port = 0
	copy(sa.Addr[:], d16)
	return syscall.Sendto(d.fd6, tcpSegment, 0, &sa)
}

func (d *darwinRawSocketIO) readBPFLoop(r darwinBPFReader) {
	buf := make([]byte, r.bufLen)
	hdrSize := int(unsafe.Sizeof(syscall.BpfHdr{}))
	for {
		select {
		case <-d.doneCh:
			return
		default:
		}
		n, err := syscall.Read(r.fd, buf)
		if err != nil {
			select {
			case <-d.doneCh:
				return
			default:
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) {
				continue
			}
			if errors.Is(err, syscall.EBADF) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n <= 0 {
			continue
		}

		off := 0
		for off+hdrSize <= n {
			hdr := (*syscall.BpfHdr)(unsafe.Pointer(&buf[off]))
			hdrLen := int(hdr.Hdrlen)
			capLen := int(hdr.Caplen)
			if hdrLen <= 0 || off+hdrLen+capLen > n {
				break
			}
			d.handleBPFFrame(buf[off+hdrLen:off+hdrLen+capLen], r.dlt)
			step := (hdrLen + capLen + syscall.BPF_ALIGNMENT - 1) &^ (syscall.BPF_ALIGNMENT - 1)
			if step <= 0 {
				break
			}
			off += step
		}
	}
}

func (d *darwinRawSocketIO) handleBPFFrame(frame []byte, dlt uint32) {
	var ipBuf []byte
	switch dlt {
	case syscall.DLT_EN10MB:
		if len(frame) < 14 {
			return
		}
		ethType := binary.BigEndian.Uint16(frame[12:14])
		start := 14
		if ethType == 0x8100 && len(frame) >= 18 {
			ethType = binary.BigEndian.Uint16(frame[16:18])
			start = 18
		}
		if ethType != 0x0800 && ethType != 0x86dd {
			return
		}
		ipBuf = frame[start:]
	case syscall.DLT_NULL:
		if len(frame) < 4 {
			return
		}
		ipBuf = frame[4:]
	case syscall.DLT_RAW:
		ipBuf = frame
	default:
		return
	}

	if len(ipBuf) < 20 {
		return
	}

	var (
		srcIP  net.IP
		dstIP  net.IP
		tcpRaw []byte
	)
	ver := ipBuf[0] >> 4
	switch ver {
	case 4:
		if ipBuf[9] != syscall.IPPROTO_TCP {
			return
		}
		ihl := int(ipBuf[0]&0x0f) * 4
		if ihl < 20 || ihl+visionTCPHeaderLen > len(ipBuf) {
			return
		}
		totalLen := int(binary.BigEndian.Uint16(ipBuf[2:4]))
		if totalLen <= 0 || totalLen > len(ipBuf) {
			totalLen = len(ipBuf)
		}
		if totalLen < ihl+visionTCPHeaderLen {
			return
		}
		srcIP = net.IPv4(ipBuf[12], ipBuf[13], ipBuf[14], ipBuf[15]).To4()
		dstIP = net.IPv4(ipBuf[16], ipBuf[17], ipBuf[18], ipBuf[19]).To4()
		tcpRaw = ipBuf[ihl:totalLen]
	case 6:
		if len(ipBuf) < 40+visionTCPHeaderLen || ipBuf[6] != syscall.IPPROTO_TCP {
			return
		}
		payloadLen := int(binary.BigEndian.Uint16(ipBuf[4:6]))
		end := 40 + payloadLen
		if payloadLen == 0 || end > len(ipBuf) {
			end = len(ipBuf)
		}
		if end < 40+visionTCPHeaderLen {
			return
		}
		srcIP = make(net.IP, net.IPv6len)
		copy(srcIP, ipBuf[8:24])
		dstIP = make(net.IP, net.IPv6len)
		copy(dstIP, ipBuf[24:40])
		tcpRaw = ipBuf[40:end]
	default:
		return
	}

	pkt, perr := ParseTCPPacket(tcpRaw)
	if perr != nil || pkt.DstPort != d.localPort {
		return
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
		return
	}

	if pkt.Flags&FlagSYN != 0 && pkt.Flags&FlagACK == 0 {
		pio := &boundPacketIO{PacketIO: d, localIP: dstIP}
		var ns *VisionTCPConn
		ns = NewVisionTCPConn(pio, srcIP, pkt.SrcPort, false, func() {
			d.removeSession(key, ns)
		})
		d.mu.Lock()
		if d.sessions != nil && d.sessions[key] == nil && len(d.sessions) < 256 {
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
	var sessions []*VisionTCPConn
	d.closeOnce.Do(func() {
		close(d.doneCh)
		if d.manageRST {
			d.removeRSTSuppression()
		}
		if d.fd4 >= 0 {
			_ = syscall.Close(d.fd4)
		}
		if d.fd6 >= 0 {
			_ = syscall.Close(d.fd6)
		}
		for _, b := range d.bpfs {
			_ = syscall.Close(b.fd)
		}
		d.mu.Lock()
		sessions = make([]*VisionTCPConn, 0, len(d.sessions))
		for _, s := range d.sessions {
			sessions = append(sessions, s)
		}
		d.sessions = nil
		d.mu.Unlock()
	})
	for _, s := range sessions {
		_ = s.Close()
	}
	return nil
}

// VisionTCPListener accepts inbound dual-stack IPv4/IPv6 VisionTCP connections on macOS.
type VisionTCPListener struct {
	raw *darwinRawSocketIO
}

func (f *VisionTCPListener) Port() uint16 { return f.raw.LocalPort() }

// AcceptConn returns the next raw stateless VisionTCPConn datagram connection.
func (f *VisionTCPListener) AcceptConn() (*VisionTCPConn, error) {
	select {
	case s := <-f.raw.acceptCh:
		return s, nil
	case <-f.raw.doneCh:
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

func (f *VisionTCPListener) Close() error { return f.raw.Close() }

// ListenVisionTCP starts a macOS dual-stack BPF+raw-socket VisionTCP listener.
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

	var (
		local4, local6 net.IP
		targetIP       net.IP
		wantV4         = VisionTCPSupported()
		wantV6         = VisionTCPv6Supported()
	)
	if parsedIP != nil && !parsedIP.IsUnspecified() {
		targetIP = normalizeVisionIP(parsedIP)
		if targetIP.To4() != nil {
			wantV6 = false
			local4 = targetIP.To4()
		} else {
			if !VisionTCPv6Supported() {
				return nil, ErrVisionTCPNotSupported
			}
			wantV4 = false
			local6 = targetIP.To16()
		}
	} else {
		if wantV4 {
			if ip4, _, perr := selectDarwinPhysicalEgress(net.IPv4(8, 8, 8, 8), false); perr == nil {
				local4 = ip4
			} else {
				local4 = outboundLocalIP(net.IPv4(8, 8, 8, 8))
			}
		}
		if wantV6 {
			if ip6, _, perr := selectDarwinPhysicalEgress(net.ParseIP("2001:4860:4860::8888"), true); perr == nil {
				local6 = ip6
			} else {
				local6 = outboundLocalIP(net.ParseIP("2001:4860:4860::8888"))
			}
		}
	}

	raw, err := newDarwinRawSocketIO(local4, local6, uint16(p), targetIP, "", wantV4, wantV6, true)
	if err != nil {
		return nil, err
	}
	return &VisionTCPListener{raw: raw}, nil
}

// ListenVisionTCPPacketConn exposes a standard net.PacketConn over macOS VisionTCP.
func ListenVisionTCPPacketConn(addr string) (*VisionTCPPacketConn, error) {
	ln, err := ListenVisionTCP(addr)
	if err != nil {
		return nil, err
	}
	laddr := &net.TCPAddr{IP: ln.raw.LocalIP(), Port: int(ln.Port())}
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

// DialVisionTCPConn opens an outbound stateless VisionTCPConn datagram connection on macOS,
// binding the raw socket directly to the physical egress interface when default routes point to a TUN.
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

	localIP, boundIf, err := selectDarwinPhysicalEgress(dstIP, isV6)
	if err != nil {
		return nil, err
	}
	var local4, local6 net.IP
	if isV6 {
		local6 = localIP
	} else {
		local4 = localIP
	}
	raw, err := newDarwinRawSocketIO(local4, local6, 0, localIP, boundIf, !isV6, isV6, true)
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

// DialVisionTCP opens an outbound VisionTCP connection on macOS and exchanges RouteIDs.
func DialVisionTCP(ctx context.Context, addr, localRouteID string) (FrameConn, string, error) {
	return DialVisionTCPWithKey(ctx, addr, localRouteID, nil)
}

// DialVisionTCPWithKey opens an outbound IPv4 or IPv6 VisionTCP connection on macOS with optional stealth LinkKey.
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
