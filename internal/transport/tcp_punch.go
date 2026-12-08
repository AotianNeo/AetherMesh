package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	tcpPunchMagicClient = "AETP1-C"
	tcpPunchMagicServer = "AETP1-S"
	tcpPunchPhase2Delay = 1800 * time.Millisecond
)

// TCPPuncher implements a zero-privilege (no root required) Real TCP NAT hole puncher:
//   - Phase 1: Asymmetric stepped short-TTL (2..5) SYN NAT pre-warming on the passive side
//     combined with standard 3-way handshake from the active side (avoids RST poisoning).
//   - Phase 2: Automatic fallback to symmetric Simultaneous Open for strict stateful NATs
//     that enforce SYN_SENT initial-sequence-number consistency.
//   - Every established TCP connection is upgraded to an authenticated XChaCha20-Poly1305
//     encrypted FrameConn before winning the punch race.
type TCPPuncher struct {
	ln        net.Listener
	localPort uint16

	mu         sync.Mutex
	candidates []string
	candSet    map[string]struct{}
	wakeCh     chan struct{}
	closed     bool
}

// NewTCPPuncher binds a SO_REUSEADDR/SO_REUSEPORT IPv4 TCP listener on localPort (0 = ephemeral).
func NewTCPPuncher(localPort uint16) (*TCPPuncher, error) {
	lc := net.ListenConfig{Control: ReusePortControl}
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(int(localPort)))
	ln, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		return nil, fmt.Errorf("tcp punch listen %s: %w", addr, err)
	}
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok || ta.Port <= 0 {
		_ = ln.Close()
		return nil, errors.New("tcp punch listener missing port")
	}
	return &TCPPuncher{
		ln:        ln,
		localPort: uint16(ta.Port),
		candSet:   make(map[string]struct{}),
		wakeCh:    make(chan struct{}, 1),
	}, nil
}

// LocalPort returns the bound local TCP port shared across STUN, short-TTL probes, and accept.
func (p *TCPPuncher) LocalPort() uint16 {
	if p == nil {
		return 0
	}
	return p.localPort
}

// LocalCandidates returns non-virtual local IPv4 host:port candidates for this puncher.
func (p *TCPPuncher) LocalCandidates() []string {
	if p == nil || p.localPort == 0 {
		return nil
	}
	return collectLocalTCPCandidates(p.localPort)
}

func collectLocalTCPCandidates(port uint16) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(ifc.Name)
		if strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun") ||
			strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tailscale") ||
			strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") ||
			strings.HasPrefix(name, "lo") {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			// Skip AetherMesh overlay (10.24.0.0/16) and Fake-IP (198.18.0.0/15).
			if (v4[0] == 10 && v4[1] == 24) || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)) {
				continue
			}
			cand := net.JoinHostPort(v4.String(), strconv.Itoa(int(port)))
			if _, dup := seen[cand]; !dup {
				seen[cand] = struct{}{}
				out = append(out, cand)
			}
		}
	}
	return out
}

// AddRemoteCandidate registers a remote IPv4 host:port candidate for hole punching.
func (p *TCPPuncher) AddRemoteCandidate(addr string) {
	if p == nil {
		return
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || ip.To4() == nil {
		return
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return
	}
	norm := net.JoinHostPort(ip.To4().String(), strconv.Itoa(portNum))

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if _, dup := p.candSet[norm]; !dup {
		p.candSet[norm] = struct{}{}
		p.candidates = append(p.candidates, norm)
		select {
		case p.wakeCh <- struct{}{}:
		default:
		}
	}
	p.mu.Unlock()
}

func (p *TCPPuncher) snapshotCandidates() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.candidates...)
}

// Close closes the underlying listener and stops any active punching.
func (p *TCPPuncher) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	ln := p.ln
	p.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

// Punch runs the 2-phase Real TCP NAT hole punching protocol (short-TTL pre-warm +
// standard handshake, then Simultaneous Open fallback) and returns the first
// AEAD-authenticated encrypted FrameConn ("tcp-punch").
func (p *TCPPuncher) Punch(ctx context.Context, isClient bool, sessionKey []byte) (FrameConn, error) {
	if p == nil || p.ln == nil {
		return nil, errors.New("tcp puncher not initialized")
	}
	if len(sessionKey) < 16 {
		return nil, errors.New("tcp punch requires >= 16-byte session key")
	}

	punchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Unblock ln.Accept when punchCtx ends by closing listener only if Close() wasn't called yet.
	// Note: accepted TCP connections stay completely independent after ln.Close()!
	stopAccept := context.AfterFunc(punchCtx, func() {
		_ = p.Close()
	})
	defer stopAccept()

	winCh := make(chan FrameConn, 4)
	var won atomic.Bool
	var wg sync.WaitGroup

	tryVerify := func(raw net.Conn) {
		if won.Load() || punchCtx.Err() != nil {
			_ = raw.Close()
			return
		}
		fc, err := upgradeAndVerifyTCPPunch(punchCtx, raw, sessionKey, isClient)
		if err != nil {
			_ = raw.Close()
			return
		}
		if won.CompareAndSwap(false, true) {
			cancel()
			winCh <- fc
		} else {
			_ = fc.Close()
		}
	}

	// 1. Always run Accept loop on our bound localPort (both roles can accept direct or
	// phase-1 standard-handshake incoming connections).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := p.ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				tryVerify(conn)
			}(c)
		}
	}()

	// 2. Outbound punching loop:
	//    - Passive side (!isClient): Phase 1 sends stepped short-TTL (2..5) SYN NAT pre-warms
	//      from localPort (immediately closing SYN_SENT without RST), then enters Phase 2
	//      Simultaneous Open normal-TTL dials after tcpPunchPhase2Delay.
	//    - Active side (isClient): Waits ~90ms for passive pre-warm, then dials candidates
	//      from localPort with normal TTL continuously across Phase 1 & Phase 2.
	wg.Add(1)
	go func() {
		defer wg.Done()
		laddr := &net.TCPAddr{IP: net.IPv4zero, Port: int(p.localPort)}
		startTime := time.Now()

		if isClient {
			select {
			case <-punchCtx.Done():
				return
			case <-time.After(90 * time.Millisecond):
			}
		}

		shortTTLs := []int{2, 3, 4, 5}
		round := 0
		for {
			if won.Load() || punchCtx.Err() != nil {
				return
			}
			cands := p.snapshotCandidates()
			if len(cands) == 0 {
				select {
				case <-punchCtx.Done():
					return
				case <-p.wakeCh:
					continue
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}

			elapsed := time.Since(startTime)
			if !isClient && elapsed < tcpPunchPhase2Delay {
				// Phase 1 passive: stepped short-TTL SYN NAT pinhole pre-warming.
				ttl := shortTTLs[round%len(shortTTLs)]
				for _, cand := range cands {
					if won.Load() || punchCtx.Err() != nil {
						return
					}
					wg.Add(1)
					go func(target string, hopTTL int) {
						defer wg.Done()
						// Short 130ms timeout closes SYN_SENT cleanly without emitting RST.
						// If target is on LAN/loopback and actually connects, verify & use it!
						dCtx, dCancel := context.WithTimeout(punchCtx, 130*time.Millisecond)
						defer dCancel()
						d := net.Dialer{
							LocalAddr: laddr,
							Control:   SetSocketTTLControl(hopTTL),
						}
						if c, err := d.DialContext(dCtx, "tcp4", target); err == nil {
							tryVerify(c)
						}
					}(cand, ttl)
				}
			} else {
				// Active side (Phase 1+2) or Passive side (Phase 2 Simultaneous Open fallback).
				for _, cand := range cands {
					if won.Load() || punchCtx.Err() != nil {
						return
					}
					wg.Add(1)
					go func(target string) {
						defer wg.Done()
						dCtx, dCancel := context.WithTimeout(punchCtx, 1200*time.Millisecond)
						defer dCancel()
						d := net.Dialer{
							LocalAddr: laddr,
							KeepAlive: 15 * time.Second,
							Control:   ReusePortDialControl,
						}
						if c, err := d.DialContext(dCtx, "tcp4", target); err == nil {
							tryVerify(c)
						}
					}(cand)
				}
			}

			round++
			waitDur := 260 * time.Millisecond
			if !isClient && elapsed < tcpPunchPhase2Delay {
				waitDur = 180 * time.Millisecond
			}
			select {
			case <-punchCtx.Done():
				return
			case <-p.wakeCh:
			case <-time.After(waitDur):
			}
		}
	}()

	var winner FrameConn
	select {
	case winner = <-winCh:
		cancel()
	case <-ctx.Done():
		cancel()
	}

	wg.Wait()
	// Drain any secondary connection that won right before cancel.
	for {
		select {
		case extra := <-winCh:
			if extra != nil && extra != winner {
				_ = extra.Close()
			}
		default:
			if winner != nil {
				return winner, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errors.New("tcp hole punching failed")
		}
	}
}

// encryptedStreamFrameConn wraps a Real TCP net.Conn with directional XChaCha20-Poly1305
// AEAD framing so punched Real TCP links have the exact same PFS confidentiality and
// authentication guarantees as UDP-punch and VisionTCP-punch links.
type encryptedStreamFrameConn struct {
	conn          net.Conn
	br            *bufio.Reader
	transportName string

	sendAEAD   cipher.AEAD
	recvAEAD   cipher.AEAD
	sendPrefix [12]byte
	sendSeq    uint64
	sendDir    byte
	recvDir    byte

	writeMu sync.Mutex
	readMu  sync.Mutex
}

func deriveTCPPunchAEAD(sessionKey []byte, domain string) (cipher.AEAD, error) {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(sessionKey)
	key := h.Sum(nil)
	return chacha20poly1305.NewX(key)
}

// WrapEncryptedStreamFrameConn wraps a raw TCP net.Conn in an AEAD-encrypted FrameConn.
func WrapEncryptedStreamFrameConn(conn net.Conn, sessionKey []byte, isClient bool, transportName string) (FrameConn, error) {
	if conn == nil {
		return nil, errors.New("nil tcp conn")
	}
	if len(sessionKey) < 16 {
		return nil, errors.New("session key must be at least 16 bytes")
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
	c2s, err := deriveTCPPunchAEAD(sessionKey, "aethermesh-tcppunch-c2s-v1")
	if err != nil {
		return nil, err
	}
	s2c, err := deriveTCPPunchAEAD(sessionKey, "aethermesh-tcppunch-s2c-v1")
	if err != nil {
		return nil, err
	}
	if transportName == "" {
		transportName = "tcp-punch"
	}
	fc := &encryptedStreamFrameConn{
		conn:          conn,
		br:            bufio.NewReaderSize(conn, tcpReaderBufBytes),
		transportName: transportName,
	}
	if _, err := rand.Read(fc.sendPrefix[:]); err != nil {
		return nil, err
	}
	if isClient {
		fc.sendAEAD = c2s
		fc.recvAEAD = s2c
		fc.sendDir = 0x01
		fc.recvDir = 0x02
	} else {
		fc.sendAEAD = s2c
		fc.recvAEAD = c2s
		fc.sendDir = 0x02
		fc.recvDir = 0x01
	}
	return fc, nil
}

func upgradeAndVerifyTCPPunch(ctx context.Context, raw net.Conn, sessionKey []byte, isClient bool) (FrameConn, error) {
	fc, err := WrapEncryptedStreamFrameConn(raw, sessionKey, isClient, "tcp-punch")
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = raw.SetDeadline(deadline)

	var stop func() bool
	if ctx != nil {
		stop = context.AfterFunc(ctx, func() {
			_ = raw.Close()
		})
		defer func() {
			if stop != nil {
				stop()
			}
		}()
	}

	sendMagic := tcpPunchMagicClient
	wantMagic := tcpPunchMagicServer
	if !isClient {
		sendMagic = tcpPunchMagicServer
		wantMagic = tcpPunchMagicClient
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- fc.WriteFrame([]byte(sendMagic))
	}()

	got, rerr := fc.ReadFrame()
	werr := <-errCh
	if rerr != nil {
		return nil, rerr
	}
	if werr != nil {
		return nil, werr
	}
	if !bytes.Equal(got, []byte(wantMagic)) {
		return nil, errors.New("tcp punch auth magic mismatch")
	}
	if stop != nil && !stop() {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	stop = nil
	_ = raw.SetDeadline(time.Time{})
	return fc, nil
}

func (c *encryptedStreamFrameConn) WriteFrame(data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.sendSeq++
	var nonce [chacha20poly1305.NonceSizeX]byte
	copy(nonce[0:12], c.sendPrefix[:])
	binary.BigEndian.PutUint64(nonce[12:20], c.sendSeq)
	nonce[20] = c.sendDir

	out := make([]byte, len(nonce), len(nonce)+len(data)+c.sendAEAD.Overhead())
	copy(out, nonce[:])
	out = c.sendAEAD.Seal(out, nonce[:], data, nil)
	return writeLenFrame(c.conn, out)
}

func (c *encryptedStreamFrameConn) ReadFrame() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	raw, err := readLenFrame(c.br)
	if err != nil {
		return nil, err
	}
	if len(raw) < chacha20poly1305.NonceSizeX+c.recvAEAD.Overhead() {
		return nil, errors.New("encrypted tcp frame too short")
	}
	nonce := raw[:chacha20poly1305.NonceSizeX]
	if nonce[20] != c.recvDir {
		return nil, errors.New("encrypted tcp frame direction mismatch")
	}
	plain, err := c.recvAEAD.Open(nil, nonce, raw[chacha20poly1305.NonceSizeX:], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt tcp frame: %w", err)
	}
	return plain, nil
}

func (c *encryptedStreamFrameConn) LocalAddr() net.Addr   { return c.conn.LocalAddr() }
func (c *encryptedStreamFrameConn) RemoteAddr() net.Addr  { return c.conn.RemoteAddr() }
func (c *encryptedStreamFrameConn) TransportName() string { return c.transportName }
func (c *encryptedStreamFrameConn) Close() error          { return c.conn.Close() }
