package p2p

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
	"github.com/google/uuid"
)

const (
	connectDefaultWait = 30 * time.Second
	candBatchInterval  = 120 * time.Millisecond
)

// candidateBatcher collects Trickle candidates without blocking discovery goroutines
// and flushes them in compact encrypted batches.
type candidateBatcher struct {
	ctx       context.Context
	sigCh     signal.Channel
	sessionID string
	role      string

	mu      sync.Mutex
	ready   bool
	stopped bool
	queue   []string
	wakeCh  chan struct{}
	stopCh  chan struct{}
}

func newCandidateBatcher(ctx context.Context, sigCh signal.Channel, sessionID, role string) *candidateBatcher {
	b := &candidateBatcher{
		ctx:       ctx,
		sigCh:     sigCh,
		sessionID: sessionID,
		role:      role,
		wakeCh:    make(chan struct{}, 1),
		stopCh:    make(chan struct{}),
	}
	go b.loop()
	return b
}

func (b *candidateBatcher) Add(cand string) {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return
	}
	b.queue = append(b.queue, cand)
	b.mu.Unlock()
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
}

func (b *candidateBatcher) Start() {
	b.mu.Lock()
	b.ready = true
	b.mu.Unlock()
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
}

func (b *candidateBatcher) Stop() {
	b.mu.Lock()
	if !b.stopped {
		b.stopped = true
		close(b.stopCh)
	}
	b.mu.Unlock()
}

func (b *candidateBatcher) loop() {
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-b.stopCh:
			return
		case <-b.wakeCh:
			select {
			case <-time.After(candBatchInterval):
			case <-b.ctx.Done():
				return
			case <-b.stopCh:
				return
			}
			b.flush()
		}
	}
}

func (b *candidateBatcher) flush() {
	b.mu.Lock()
	if !b.ready || b.stopped || len(b.queue) == 0 {
		b.mu.Unlock()
		return
	}
	batch := b.queue
	b.queue = nil
	b.mu.Unlock()

	if err := b.sigCh.Send(b.ctx, signal.Message{
		SessionID:  b.sessionID,
		Role:       b.role,
		Type:       "candidates",
		Candidates: batch,
	}); err != nil && b.ctx.Err() == nil {
		log.Printf("[p2p:%s] send %d candidates error: %v", b.role, len(batch), err)
	}
}

// Tunnel wraps an established P2P (UDP-Punch, Real TCP-Punch, or direct Real TCP)
// connection and its multiplexed RPCChannel.
type Tunnel struct {
	RPC         *protocol.RPCChannel
	customInfo  *protocol.ConnInfo
	customClose func() error
	closeMu     sync.Mutex
	closed      bool
	doneCh      chan struct{}
}

// NewCustomTunnel wraps an established transport (Real TCP, TCP-Punch, UDP-Punch) as a Tunnel.
func NewCustomTunnel(rpc *protocol.RPCChannel, closeFn func() error, info protocol.ConnInfo) *Tunnel {
	if info.ICEState == "" {
		info.ICEState = "connected"
	}
	return &Tunnel{
		RPC:         rpc,
		customInfo:  &info,
		customClose: closeFn,
		doneCh:      make(chan struct{}),
	}
}

// Done returns a channel that is closed when the P2P tunnel terminates.
func (t *Tunnel) Done() <-chan struct{} {
	if t == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return t.doneCh
}

// Close tears down the RPC channel and underlying transport.
func (t *Tunnel) Close() error {
	if t == nil {
		return nil
	}
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	rpc := t.RPC
	closeFn := t.customClose
	t.closeMu.Unlock()

	if rpc != nil {
		rpc.Close()
	}
	var err error
	if closeFn != nil {
		err = closeFn()
	}
	close(t.doneCh)
	return err
}

// ConnInfo inspects the live transport and reports connection diagnostics.
func (t *Tunnel) ConnInfo() protocol.ConnInfo {
	if t == nil {
		return protocol.ConnInfo{ICEState: "disconnected"}
	}
	t.closeMu.Lock()
	defer t.closeMu.Unlock()
	if t.customInfo != nil {
		return *t.customInfo
	}
	return protocol.ConnInfo{ICEState: "disconnected"}
}

// DialOptions configures the client connecting to a remote Host.
type DialOptions struct {
	SignalURL  string
	SignalURLs []string
	Room       string
	Token      string
	ICE        ICEOptions
	Timeout    time.Duration
}

// EffectiveSignalURLs returns all configured signaling endpoints for dialing.
func (o DialOptions) EffectiveSignalURLs() []string {
	var urls []string
	seen := make(map[string]struct{})
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			urls = append(urls, u)
		}
	}
	if o.SignalURL != "" {
		add(o.SignalURL)
	}
	for _, u := range o.SignalURLs {
		add(u)
	}
	return urls
}

// DialHost performs multi-channel encrypted signaling + zero-privilege UDP & Real TCP
// NAT hole punching and returns an open encrypted P2P Tunnel.
func DialHost(ctx context.Context, opts DialOptions) (*Tunnel, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = connectDefaultWait
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	urls := opts.EffectiveSignalURLs()
	sigCh, err := signal.ConnectMulti(dialCtx, signal.MultiOptions{
		URLs:          urls,
		Room:          opts.Room,
		Token:         opts.Token,
		AutoReconnect: false,
	})
	if err != nil {
		return nil, fmt.Errorf("connect signaling: %w", err)
	}
	defer sigCh.Close()

	return dialWithSignaling(dialCtx, sigCh, uuid.NewString(), opts.ICE, false)
}

// DialWithChannel establishes a P2P Tunnel over an already-connected signaling channel.
func DialWithChannel(ctx context.Context, sigCh signal.Channel, sessionID string, ice ICEOptions) (*Tunnel, error) {
	return dialWithSignaling(ctx, sigCh, sessionID, ice, true)
}

func tcpPunchEnabled() bool {
	return strings.TrimSpace(os.Getenv("AETHERMESH_DISABLE_TCP_PUNCH")) != "1"
}

func encodeTypedCandidate(kind, addr string) string {
	b, _ := json.Marshal(struct {
		Kind string `json:"k"`
		Addr string `json:"a"`
	}{Kind: kind, Addr: addr})
	return string(b)
}

func decodeTypedCandidate(raw string) (kind, addr string, ok bool) {
	var c struct {
		Kind string `json:"k"`
		Addr string `json:"a"`
	}
	if err := json.Unmarshal([]byte(raw), &c); err == nil && c.Addr != "" {
		if c.Kind == "" {
			c.Kind = "udp"
		}
		return c.Kind, c.Addr, true
	}
	// Accept raw "udp:ip:port" or "tcp:ip:port" shorthand.
	if strings.HasPrefix(raw, "tcp:") {
		return "tcp", strings.TrimPrefix(raw, "tcp:"), true
	}
	if strings.HasPrefix(raw, "udp:") {
		return "udp", strings.TrimPrefix(raw, "udp:"), true
	}
	return "", "", false
}

func attachFrameConnToTunnel(fc transport.FrameConn, handler protocol.RequestHandler) *Tunnel {
	rpc := protocol.NewRPCChannel(func(data []byte) error {
		return fc.WriteFrame(data)
	}, handler)
	rpc.SetMaxDirectFrame(transport.MaxFrameBytes)

	info := protocol.ConnInfo{
		Transport:       fc.TransportName(),
		ICEState:        "connected",
		DirectP2P:       true,
		LocalCandidate:  fmt.Sprintf("%s (%s)", fc.LocalAddr().String(), fc.TransportName()),
		RemoteCandidate: fmt.Sprintf("%s (%s)", fc.RemoteAddr().String(), fc.TransportName()),
	}
	tun := NewCustomTunnel(rpc, fc.Close, info)

	go func() {
		defer tun.Close()
		for {
			frame, err := fc.ReadFrame()
			if err != nil {
				return
			}
			rpc.OnFrame(frame)
		}
	}()
	return tun
}

// raceDualStackPunch races pure UDP NAT hole punching (with XChaCha20-Poly1305 AEAD +
// BBR/SACK ARQ) against zero-privilege Real TCP short-TTL + Simultaneous Open hole punching.
func raceDualStackPunch(
	ctx context.Context,
	isClient bool,
	sessionKey []byte,
	udpP *udpPuncher,
	tcpP *transport.TCPPuncher,
	peerHasTCP bool,
) (transport.FrameConn, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type win struct {
		fc  transport.FrameConn
		err error
	}
	winCh := make(chan win, 2)
	var wg sync.WaitGroup

	// 1. Always run pure UDP hole punching (works everywhere, zero root needed).
	wg.Add(1)
	go func() {
		defer wg.Done()
		rawUDP, err := udpP.Punch(raceCtx)
		if err != nil {
			winCh <- win{err: fmt.Errorf("udp punch: %w", err)}
			return
		}
		enc, err := transport.WrapEncryptedDatagramConn(rawUDP, sessionKey, isClient)
		if err != nil {
			_ = rawUDP.Close()
			winCh <- win{err: err}
			return
		}
		var fc transport.FrameConn
		if isClient {
			fc, err = transport.DialARQFrameConn(raceCtx, enc, rawUDP.LocalAddr(), rawUDP.RemoteAddr(), "udp-punch")
		} else {
			fc, err = transport.AcceptARQFrameConn(raceCtx, enc, rawUDP.LocalAddr(), rawUDP.RemoteAddr(), "udp-punch")
		}
		if err != nil {
			_ = rawUDP.Close()
			winCh <- win{err: fmt.Errorf("udp arq: %w", err)}
			return
		}
		winCh <- win{fc: fc}
	}()

	// 2. When both sides advertise Real TCP punch candidates, race zero-privilege
	//    Real TCP short-TTL + Simultaneous Open hole punching concurrently.
	totalRacers := 1
	if tcpP != nil && peerHasTCP {
		totalRacers++
		wg.Add(1)
		go func() {
			defer wg.Done()
			fc, err := tcpP.Punch(raceCtx, isClient, sessionKey)
			if err != nil {
				winCh <- win{err: fmt.Errorf("tcp punch: %w", err)}
				return
			}
			winCh <- win{fc: fc}
		}()
	}

	var (
		winner  transport.FrameConn
		lastErr error
		failed  int
	)
	for failed < totalRacers {
		select {
		case res := <-winCh:
			if res.err == nil && res.fc != nil {
				winner = res.fc
				cancel()
				goto done
			}
			lastErr = res.err
			failed++
		case <-ctx.Done():
			cancel()
			lastErr = ctx.Err()
			goto done
		}
	}

done:
	wg.Wait()
	// Drain any secondary winner that raced in right before cancel and close it cleanly.
	for {
		select {
		case extra := <-winCh:
			if extra.fc != nil && extra.fc != winner {
				_ = extra.fc.Close()
			}
		default:
			if winner != nil {
				return winner, nil
			}
			if lastErr == nil {
				lastErr = errors.New("p2p hole punching failed")
			}
			return nil, lastErr
		}
	}
}

func dialWithSignaling(dialCtx context.Context, sigCh signal.Channel, sessionID string, ice ICEOptions, meshMode bool) (*Tunnel, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}

	batcher := newCandidateBatcher(dialCtx, sigCh, sessionID, "client")
	defer batcher.Stop()

	var (
		candMu        sync.Mutex
		allLocalCands []string
	)
	recordLocalCand := func(kind, addr string) {
		c := encodeTypedCandidate(kind, addr)
		candMu.Lock()
		allLocalCands = append(allLocalCands, c)
		candMu.Unlock()
		batcher.Add(c)
	}

	udpP, err := newUDPPuncher(func(cand string) {
		recordLocalCand("udp", cand)
	})
	if err != nil {
		return nil, err
	}
	defer udpP.Close()

	stunCtx, stunCancel := context.WithCancel(dialCtx)
	defer stunCancel()

	var tcpP *transport.TCPPuncher
	var tcpCands []string
	if tcpPunchEnabled() {
		if tp, terr := transport.NewTCPPuncher(0); terr == nil {
			tcpP = tp
			defer tcpP.Close()
			tcpCands = tp.LocalCandidates()
			if !ice.DisableSTUN {
				go func() {
					pctx, pcancel := context.WithTimeout(stunCtx, 3*time.Second)
					defer pcancel()
					if pubAddr, perr := transport.ProbePublicTCPAddr(pctx, tp.LocalPort(), nil); perr == nil && pubAddr != "" {
						recordLocalCand("tcp", pubAddr)
					}
				}()
			}
		}
	}

	udpP.StartSTUNDiscovery(stunCtx, ice)

	offerDesc := p2pSessionDesc{
		Version: udpPunchProtoVer,
		PubKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		Token:   udpP.TokenHex(),
		UDP:     udpP.LocalCandidates(),
		TCP:     tcpCands,
	}
	offerMsg := signal.Message{
		SessionID: sessionID,
		Role:      "client",
		Type:      "offer",
		SDP:       encodeSessionDesc(offerDesc),
	}
	if err := sigCh.Send(dialCtx, offerMsg); err != nil {
		return nil, fmt.Errorf("send encrypted p2p offer: %w", err)
	}
	batcher.Start()

	type answerInfo struct {
		desc       p2pSessionDesc
		sessionKey []byte
	}
	ansCh := make(chan answerInfo, 1)
	sigErrCh := make(chan error, 1)
	stopSig := make(chan struct{})
	defer close(stopSig)

	go func() {
		resendTicker := time.NewTicker(3 * time.Second)
		defer resendTicker.Stop()
		gotAnswer := false

		for {
			select {
			case <-stopSig:
				return
			case <-dialCtx.Done():
				return
			case <-resendTicker.C:
				if !gotAnswer {
					_ = sigCh.Send(dialCtx, offerMsg)
					candMu.Lock()
					snapshot := append([]string(nil), allLocalCands...)
					candMu.Unlock()
					if len(snapshot) > 0 {
						_ = sigCh.Send(dialCtx, signal.Message{
							SessionID:  sessionID,
							Role:       "client",
							Type:       "candidates",
							Candidates: snapshot,
						})
					}
				}
			case msg, ok := <-sigCh.Receive():
				if !ok {
					if !gotAnswer {
						sigErrCh <- errors.New("signaling channel closed before host answered")
					}
					return
				}
				if msg.SessionID != sessionID {
					continue
				}
				if !meshMode && msg.Role != "host" {
					continue
				}
				switch msg.Type {
				case "answer":
					if gotAnswer {
						continue
					}
					desc, derr := decodeSessionDesc(msg.SDP)
					if derr != nil {
						sigErrCh <- derr
						return
					}
					sessKey, punchKey, kerr := deriveP2PSessionKeys(priv, desc.PubKey, sessionID)
					if kerr != nil {
						sigErrCh <- kerr
						return
					}
					if err := udpP.SetPeerAuth(punchKey, desc.Token); err != nil {
						sigErrCh <- err
						return
					}
					for _, u := range desc.UDP {
						udpP.AddRemoteCandidate(u)
					}
					if tcpP != nil {
						for _, tc := range desc.TCP {
							tcpP.AddRemoteCandidate(tc)
						}
					}
					if extra := os.Getenv("AETHERMESH_EXTRA_PEER_IPS"); extra != "" {
						for _, ip := range strings.Split(extra, ",") {
							ip = strings.TrimSpace(ip)
							if ip != "" && len(desc.UDP) > 0 {
								if _, portStr, perr := net.SplitHostPort(desc.UDP[0]); perr == nil {
									udpP.AddRemoteCandidate(net.JoinHostPort(ip, portStr))
								}
							}
						}
					}
					gotAnswer = true
					ansCh <- answerInfo{desc: desc, sessionKey: sessKey}
				case "candidates":
					for _, raw := range msg.Candidates {
						kind, addr, ok := decodeTypedCandidate(raw)
						if !ok {
							continue
						}
						if kind == "tcp" && tcpP != nil {
							tcpP.AddRemoteCandidate(addr)
						} else if kind == "udp" {
							udpP.AddRemoteCandidate(addr)
						}
					}
				}
			}
		}
	}()

	var ans answerInfo
	select {
	case ans = <-ansCh:
	case err := <-sigErrCh:
		return nil, err
	case <-dialCtx.Done():
		return nil, fmt.Errorf("P2P answer timeout: %w", dialCtx.Err())
	}

	fc, err := raceDualStackPunch(dialCtx, true, ans.sessionKey, udpP, tcpP, len(ans.desc.TCP) > 0)
	if err != nil {
		return nil, fmt.Errorf("NAT hole-punching failed (%v); deploy a public VPS Mesh relay node for multi-hop forwarding", err)
	}
	return attachFrameConnToTunnel(fc, nil), nil
}

// HostSession represents an in-progress or active host-side P2P session
// capable of receiving Trickle UDP/Real-TCP candidates.
type HostSession struct {
	Tunnel  *Tunnel
	udpP    *udpPuncher
	tcpP    *transport.TCPPuncher
	batcher *candidateBatcher
}

// AddRemoteCandidates injects a batch of Trickle UDP/Real-TCP candidates from the client.
func (h *HostSession) AddRemoteCandidates(cands []string) {
	if h == nil {
		return
	}
	for _, raw := range cands {
		kind, addr, ok := decodeTypedCandidate(raw)
		if !ok {
			continue
		}
		if kind == "tcp" && h.tcpP != nil {
			h.tcpP.AddRemoteCandidate(addr)
		} else if kind == "udp" && h.udpP != nil {
			h.udpP.AddRemoteCandidate(addr)
		}
	}
}

// AcceptOffer accepts an incoming client offer on the Host side using zero-privilege
// UDP + Real TCP dual-stack NAT hole punching.
func AcceptOffer(
	ctx context.Context,
	offer signal.Message,
	sigCh signal.Channel,
	iceOpts ICEOptions,
	handlerFactory func(t *Tunnel) protocol.RequestHandler,
	onConnected func(t *Tunnel),
	onClosed func(t *Tunnel),
) (*HostSession, error) {
	offerDesc, err := decodeSessionDesc(offer.SDP)
	if err != nil {
		return nil, fmt.Errorf("decode client p2p offer: %w", err)
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate host x25519 key: %w", err)
	}
	sessKey, punchKey, err := deriveP2PSessionKeys(priv, offerDesc.PubKey, offer.SessionID)
	if err != nil {
		return nil, err
	}

	batcher := newCandidateBatcher(ctx, sigCh, offer.SessionID, "host")
	udpP, err := newUDPPuncher(func(cand string) {
		batcher.Add(encodeTypedCandidate("udp", cand))
	})
	if err != nil {
		batcher.Stop()
		return nil, err
	}
	if err := udpP.SetPeerAuth(punchKey, offerDesc.Token); err != nil {
		batcher.Stop()
		_ = udpP.Close()
		return nil, err
	}
	for _, u := range offerDesc.UDP {
		udpP.AddRemoteCandidate(u)
	}

	stunCtx, stunCancel := context.WithCancel(ctx)

	var tcpP *transport.TCPPuncher
	var tcpCands []string
	if tcpPunchEnabled() && len(offerDesc.TCP) > 0 {
		if tp, terr := transport.NewTCPPuncher(0); terr == nil {
			tcpP = tp
			tcpCands = tp.LocalCandidates()
			for _, tc := range offerDesc.TCP {
				tp.AddRemoteCandidate(tc)
			}
			if !iceOpts.DisableSTUN {
				go func() {
					pctx, pcancel := context.WithTimeout(stunCtx, 3*time.Second)
					defer pcancel()
					if pubAddr, perr := transport.ProbePublicTCPAddr(pctx, tp.LocalPort(), nil); perr == nil && pubAddr != "" {
						batcher.Add(encodeTypedCandidate("tcp", pubAddr))
					}
				}()
			}
		}
	}

	udpP.StartSTUNDiscovery(stunCtx, iceOpts)

	answerDesc := p2pSessionDesc{
		Version: udpPunchProtoVer,
		PubKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		Token:   udpP.TokenHex(),
		UDP:     udpP.LocalCandidates(),
		TCP:     tcpCands,
	}
	answerMsg := signal.Message{
		SessionID: offer.SessionID,
		Role:      "host",
		Type:      "answer",
		SDP:       encodeSessionDesc(answerDesc),
	}
	if err := sigCh.Send(ctx, answerMsg); err != nil {
		stunCancel()
		batcher.Stop()
		_ = udpP.Close()
		if tcpP != nil {
			_ = tcpP.Close()
		}
		return nil, fmt.Errorf("send encrypted p2p answer: %w", err)
	}
	batcher.Start()

	// Placeholder Tunnel populated once punching succeeds so callers can track Close/Done immediately.
	placeholder := &Tunnel{
		doneCh: make(chan struct{}),
	}
	sess := &HostSession{
		Tunnel:  placeholder,
		udpP:    udpP,
		tcpP:    tcpP,
		batcher: batcher,
	}

	go func() {
		punchCtx, cancel := context.WithTimeout(ctx, connectDefaultWait)
		defer cancel()
		fc, perr := raceDualStackPunch(punchCtx, false, sessKey, udpP, tcpP, len(offerDesc.TCP) > 0)
		stunCancel()
		batcher.Stop()
		if perr != nil {
			_ = udpP.Close()
			if tcpP != nil {
				_ = tcpP.Close()
			}
			_ = placeholder.Close()
			if onClosed != nil {
				onClosed(placeholder)
			}
			return
		}
		// Close whichever puncher did not detach ownership.
		_ = udpP.Close()
		if tcpP != nil {
			_ = tcpP.Close()
		}

		rpc := protocol.NewRPCChannel(func(data []byte) error {
			return fc.WriteFrame(data)
		}, handlerFactory(placeholder))
		rpc.SetMaxDirectFrame(transport.MaxFrameBytes)

		info := protocol.ConnInfo{
			Transport:       fc.TransportName(),
			ICEState:        "connected",
			DirectP2P:       true,
			LocalCandidate:  fmt.Sprintf("%s (%s)", fc.LocalAddr().String(), fc.TransportName()),
			RemoteCandidate: fmt.Sprintf("%s (%s)", fc.RemoteAddr().String(), fc.TransportName()),
		}

		placeholder.closeMu.Lock()
		if placeholder.closed {
			placeholder.closeMu.Unlock()
			_ = fc.Close()
			rpc.Close()
			if onClosed != nil {
				onClosed(placeholder)
			}
			return
		}
		placeholder.RPC = rpc
		placeholder.customInfo = &info
		placeholder.customClose = fc.Close
		placeholder.closeMu.Unlock()

		if onConnected != nil {
			onConnected(placeholder)
		}

		go func() {
			defer func() {
				_ = placeholder.Close()
				if onClosed != nil {
					onClosed(placeholder)
				}
			}()
			for {
				frame, rerr := fc.ReadFrame()
				if rerr != nil {
					return
				}
				rpc.OnFrame(frame)
			}
		}()
	}()

	return sess, nil
}
