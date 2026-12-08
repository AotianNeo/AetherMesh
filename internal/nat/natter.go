package nat

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"aethermesh/internal/transport"
)

const (
	defaultNatterKeepaliveInterval = 25 * time.Second
	defaultNatterRetryInterval     = 90 * time.Second
	defaultNatterSymRetryInterval  = 4 * time.Minute
)

// Default RFC 5389 TCP-capable STUN servers verified to return XOR-MAPPED-ADDRESS over TCP.
var DefaultNatterSTUNServers = []string{
	"stun.voip.blackberry.com:3478",
	"fwa.lifesizecloud.com:3478",
	"stun.freeswitch.org:3478",
	"turn.cloudflare.com:3478",
	"stun.hot-chilli.net:3478",
}

// Default HTTP/1.1 keepalive targets (domestic-first for direct ISP WAN NAT pinholing).
var DefaultNatterKeepaliveTargets = []string{
	"connect.rom.miui.com:80",
	"www.baidu.com:80",
	"captive.apple.com:80",
	"www.cloudflare.com:80",
}

// NatterConfig configures Natter-style NAT1 (Full Cone / Endpoint-Independent Mapping)
// persistent TCP port exposure sharing the exact local port of a SO_REUSEPORT listener.
type NatterConfig struct {
	LocalPort           int
	STUNServers         []string
	KeepaliveTargets    []string
	KeepaliveInterval   time.Duration
	RequireDualSTUN     bool // When true (default in Manager), verifies consistent mapping across 2 STUN servers
	AllowPrivateForTest bool
	OnChange            func(publicAddr string)
}

// Natter maintains a persistent outbound TCP keepalive connection bound to the exact
// same local TCP port as the Mesh DirectListener, keeping NAT1 (Full Cone) port mappings
// permanently alive so remote peers (even behind Symmetric NAT) can connect directly.
type Natter struct {
	cfg NatterConfig

	mu          sync.RWMutex
	publicAddr  string
	natType     string // "unknown", "eim-nat1", "symmetric"
	keepaliveTo string

	cancel    context.CancelFunc
	doneCh    chan struct{}
	closeOnce sync.Once
}

// StartNatter starts the background Natter NAT1 keeper bound to cfg.LocalPort.
func StartNatter(parent context.Context, cfg NatterConfig) *Natter {
	if len(cfg.STUNServers) == 0 {
		cfg.STUNServers = append([]string(nil), DefaultNatterSTUNServers...)
	}
	if len(cfg.KeepaliveTargets) == 0 {
		cfg.KeepaliveTargets = append([]string(nil), DefaultNatterKeepaliveTargets...)
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = defaultNatterKeepaliveInterval
	}
	ctx, cancel := context.WithCancel(parent)
	n := &Natter{
		cfg:     cfg,
		natType: "unknown",
		cancel:  cancel,
		doneCh:  make(chan struct{}),
	}
	go n.run(ctx)
	return n
}

// PublicAddr returns the currently active Natter-exposed public IPv4:port, or "".
func (n *Natter) PublicAddr() string {
	if n == nil {
		return ""
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.publicAddr
}

// Status returns a concise diagnostic summary (natType, publicAddr, keepaliveTarget).
func (n *Natter) Status() (natType, publicAddr, keepaliveTo string) {
	if n == nil {
		return "disabled", "", ""
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.natType, n.publicAddr, n.keepaliveTo
}

// Close stops the Natter keepalive loop and releases the keepalive socket.
func (n *Natter) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() {
		n.cancel()
		<-n.doneCh
	})
	return nil
}

func (n *Natter) setState(natType, pubAddr, keepaliveTo string) {
	n.mu.Lock()
	changed := n.publicAddr != pubAddr
	n.natType = natType
	n.publicAddr = pubAddr
	n.keepaliveTo = keepaliveTo
	n.mu.Unlock()
	if changed && n.cfg.OnChange != nil {
		n.cfg.OnChange(pubAddr)
	}
}

func (n *Natter) run(ctx context.Context) {
	defer close(n.doneCh)
	if n.cfg.LocalPort <= 0 || n.cfg.LocalPort > 65535 {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		pubAddr, isSymmetric, err := n.probeMapping(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait := defaultNatterRetryInterval
			if isSymmetric {
				n.setState("symmetric", "", "")
				log.Printf("[nat:natter] local tcp:%d appears behind symmetric NAT (%v); skipping NAT1 exposure", n.cfg.LocalPort, err)
				wait = defaultNatterSymRetryInterval
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
				continue
			}
		}

		// Hold persistent HTTP keepalive from the EXACT same local TCP port so NAT1
		// keeps localPort <-> pubAddr alive indefinitely.
		conn, target, kerr := n.dialKeepalive(ctx)
		if kerr != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
				continue
			}
		}

		log.Printf("[nat:natter] NAT1 exposure active: local tcp:%d -> public %s (keepalive=%s)",
			n.cfg.LocalPort, pubAddr, target)
		n.setState("eim-nat1", pubAddr, target)

		n.holdKeepalive(ctx, conn, target, pubAddr)
		_ = conn.Close()

		if ctx.Err() != nil {
			return
		}
		// Keepalive dropped (NAT reboot/IP rotation/server idle close): brief pause then re-probe.
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (n *Natter) probeMapping(ctx context.Context) (pubAddr string, isSymmetric bool, err error) {
	type result struct {
		server string
		mapped string
	}
	var results []result
	needed := 1
	if n.cfg.RequireDualSTUN && len(n.cfg.STUNServers) >= 2 {
		needed = 2
	}

	var lastErr error
	for _, srv := range n.cfg.STUNServers {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		mapped, perr := transport.ProbePublicTCPAddrStrict(pctx, uint16(n.cfg.LocalPort), []string{srv})
		cancel()
		if perr != nil {
			lastErr = perr
			continue
		}
		if !n.cfg.AllowPrivateForTest && !isPublicHostPort(mapped) {
			lastErr = fmt.Errorf("non-public mapped addr %s", mapped)
			continue
		}
		results = append(results, result{server: srv, mapped: mapped})
		if len(results) >= needed {
			break
		}
	}

	if len(results) == 0 {
		if lastErr == nil {
			lastErr = errors.New("no tcp stun servers responded")
		}
		return "", false, lastErr
	}
	if len(results) >= 2 && results[0].mapped != results[1].mapped {
		return "", true, fmt.Errorf("mapping differs across STUN servers (%s=%s vs %s=%s)",
			results[0].server, results[0].mapped, results[1].server, results[1].mapped)
	}
	return results[0].mapped, false, nil
}

func (n *Natter) dialKeepalive(ctx context.Context) (net.Conn, string, error) {
	var lastErr error
	laddr := &net.TCPAddr{IP: net.IPv4zero, Port: n.cfg.LocalPort}
	for _, target := range n.cfg.KeepaliveTargets {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		d := net.Dialer{
			LocalAddr: laddr,
			Timeout:   4 * time.Second,
			KeepAlive: 15 * time.Second,
			Control:   transport.ReusePortDialControl,
		}
		c, err := d.DialContext(ctx, "tcp4", target)
		if err != nil {
			lastErr = err
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
			_ = tc.SetKeepAlive(true)
			_ = tc.SetKeepAlivePeriod(15 * time.Second)
		}
		return c, target, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no keepalive target reachable")
	}
	return nil, "", lastErr
}

func (n *Natter) holdKeepalive(ctx context.Context, conn net.Conn, target, currentPub string) {
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stop()

	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: AetherMesh-Natter/1.0\r\nConnection: keep-alive\r\n\r\n", host)
	br := bufio.NewReaderSize(conn, 4096)

	sendHead := func() error {
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
		if _, err := io.WriteString(conn, req); err != nil {
			return err
		}
		// Drain response headers up to blank line (\r\n) with bounded line & header size.
		const maxHeaderLines = 128
		const maxHeaderBytes = 16 * 1024
		totalBytes := 0
		foundBlank := false
		for lines := 0; lines < maxHeaderLines; lines++ {
			slice, err := br.ReadSlice('\n')
			totalBytes += len(slice)
			if totalBytes > maxHeaderBytes {
				return errors.New("natter keepalive response headers too large")
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				return errors.New("natter keepalive header line too long")
			}
			if err != nil {
				return err
			}
			if string(slice) == "\r\n" || string(slice) == "\n" {
				foundBlank = true
				break
			}
		}
		if !foundBlank {
			return errors.New("natter keepalive missing end of headers")
		}
		_ = conn.SetDeadline(time.Time{})
		return nil
	}

	if err := sendHead(); err != nil {
		return
	}

	ticker := time.NewTicker(n.cfg.KeepaliveInterval)
	defer ticker.Stop()

	// Periodically re-verify external mapping every ~10 keepalives (~4 minutes) to catch ISP IP rotation.
	ticks := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := sendHead(); err != nil {
				return
			}
			ticks++
			if ticks%10 == 0 {
				pctx, cancel := context.WithTimeout(ctx, 4*time.Second)
				mapped, perr := transport.ProbePublicTCPAddrStrict(pctx, uint16(n.cfg.LocalPort), n.cfg.STUNServers[:1])
				cancel()
				if perr == nil && mapped != "" && mapped != currentPub && (n.cfg.AllowPrivateForTest || isPublicHostPort(mapped)) {
					log.Printf("[nat:natter] external mapping rotated: %s -> %s", currentPub, mapped)
					currentPub = mapped
					n.setState("eim-nat1", mapped, target)
				}
			}
		}
	}
}
