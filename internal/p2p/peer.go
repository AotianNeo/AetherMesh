//go:build !cloudflare

package p2p

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/pion/webrtc/v4"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

const (
	dataChannelLabel   = "data"
	connectDefaultWait = 30 * time.Second
	candBatchInterval  = 150 * time.Millisecond
)

func newPeerConnection(ice ICEOptions) (*webrtc.PeerConnection, error) {
	return webrtc.NewPeerConnection(ice.toWebRTCConfig())
}

// candidateBatcher collects ICE candidates without blocking pion's ICE callback
// thread and flushes them in compact encrypted batches every 150ms.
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

func (b *candidateBatcher) Add(candJSON string) {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return
	}
	b.queue = append(b.queue, candJSON)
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

// Tunnel wraps an established P2P (WebRTC or VisionTCP/TCP) connection and its multiplexed RPCChannel.
type Tunnel struct {
	PC          *webrtc.PeerConnection
	DC          *webrtc.DataChannel
	RPC         *protocol.RPCChannel
	customInfo  *protocol.ConnInfo
	customClose func() error
	closeMu     sync.Mutex
	closed      bool
	doneCh      chan struct{}
}

// NewCustomTunnel wraps a non-WebRTC transport (such as VisionTCP or Real TCP) as a Tunnel.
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
	return t.doneCh
}

// Close tears down the RPC channel and underlying transport.
func (t *Tunnel) Close() error {
	t.closeMu.Lock()
	if t.closed {
		t.closeMu.Unlock()
		return nil
	}
	t.closed = true
	t.closeMu.Unlock()

	if t.RPC != nil {
		t.RPC.Close()
	}
	if t.DC != nil {
		_ = t.DC.Close()
	}
	var err error
	if t.PC != nil {
		err = t.PC.Close()
	}
	if t.customClose != nil {
		if cerr := t.customClose(); err == nil {
			err = cerr
		}
	}
	close(t.doneCh)
	return err
}

// ConnInfo inspects the live transport and reports the selected candidate pair.
func (t *Tunnel) ConnInfo() protocol.ConnInfo {
	if t.PC == nil {
		if t.customInfo != nil {
			return *t.customInfo
		}
		return protocol.ConnInfo{ICEState: "disconnected"}
	}
	info := protocol.ConnInfo{
		Transport: "webrtc",
		ICEState:  t.PC.ICEConnectionState().String(),
	}
	sctp := t.PC.SCTP()
	if sctp == nil {
		return info
	}
	dtls := sctp.Transport()
	if dtls == nil {
		return info
	}
	ice := dtls.ICETransport()
	if ice == nil {
		return info
	}
	pair, err := ice.GetSelectedCandidatePair()
	if err != nil || pair == nil {
		return info
	}
	if pair.Local != nil {
		info.LocalCandidate = fmt.Sprintf("%s:%d (%s)", pair.Local.Address, pair.Local.Port, pair.Local.Typ.String())
	}
	if pair.Remote != nil {
		info.RemoteCandidate = fmt.Sprintf("%s:%d (%s)", pair.Remote.Address, pair.Remote.Port, pair.Remote.Typ.String())
	}
	if pair.Local != nil && pair.Remote != nil {
		info.DirectP2P = pair.Local.Typ != webrtc.ICECandidateTypeRelay && pair.Remote.Typ != webrtc.ICECandidateTypeRelay
	}
	return info
}

// DialOptions configures the Mac/Agent client connecting to a remote Host.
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

// DialHost performs multi-channel concurrent signaling + batched Trickle ICE hole-punching
// and returns an open P2P Tunnel.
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

// DialWithChannel establishes a WebRTC P2P Tunnel over an already-connected signaling channel
// (used by the Mesh overlay to dial specific NodeIDs over a shared multi-channel signaling bus).
func DialWithChannel(ctx context.Context, sigCh signal.Channel, sessionID string, ice ICEOptions) (*Tunnel, error) {
	return dialWithSignaling(ctx, sigCh, sessionID, ice, true)
}

func dialWithSignaling(dialCtx context.Context, sigCh signal.Channel, sessionID string, ice ICEOptions, meshMode bool) (*Tunnel, error) {
	pc, err := newPeerConnection(ice)
	if err != nil {
		return nil, fmt.Errorf("create peer connection: %w", err)
	}

	batcher := newCandidateBatcher(dialCtx, sigCh, sessionID, "client")
	defer batcher.Stop()

	var (
		candMu         sync.Mutex
		localCandDiag  []string
		remoteCandDiag []string
		allLocalCands  []string
		remoteSet      bool
		pendingRemote  []webrtc.ICECandidateInit
	)

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		raw, err := json.Marshal(c.ToJSON())
		if err != nil {
			return
		}
		candStr := string(raw)
		candMu.Lock()
		localCandDiag = append(localCandDiag, fmt.Sprintf("%s:%s:%d", c.Typ.String(), c.Address, c.Port))
		allLocalCands = append(allLocalCands, candStr)
		candMu.Unlock()
		batcher.Add(candStr)
	})

	ordered := true
	dc, err := pc.CreateDataChannel(dataChannelLabel, &webrtc.DataChannelInit{
		Ordered: &ordered,
	})
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("create data channel: %w", err)
	}

	tunnel := &Tunnel{
		PC:     pc,
		DC:     dc,
		doneCh: make(chan struct{}),
	}
	rpc := protocol.NewRPCChannel(func(data []byte) error {
		return dc.Send(data)
	}, nil)
	tunnel.RPC = rpc

	openCh := make(chan struct{})
	var openOnce sync.Once
	dc.OnOpen(func() {
		openOnce.Do(func() { close(openCh) })
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		rpc.OnFrame(msg.Data)
	})
	dc.OnClose(func() {
		_ = tunnel.Close()
	})

	failCh := make(chan string, 1)
	pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState) {
		switch state {
		case webrtc.ICEConnectionStateFailed:
			select {
			case failCh <- state.String():
			default:
			}
			_ = tunnel.Close()
		case webrtc.ICEConnectionStateDisconnected, webrtc.ICEConnectionStateClosed:
			_ = tunnel.Close()
		}
	})

	offer, err := pc.CreateOffer(nil)
	if err != nil {
		_ = tunnel.Close()
		return nil, fmt.Errorf("create offer: %w", err)
	}
	if err := pc.SetLocalDescription(offer); err != nil {
		_ = tunnel.Close()
		return nil, fmt.Errorf("set local offer: %w", err)
	}

	offerMsg := signal.Message{
		SessionID: sessionID,
		Role:      "client",
		Type:      "offer",
		SDP:       offer.SDP,
	}
	if err := sigCh.Send(dialCtx, offerMsg); err != nil {
		_ = tunnel.Close()
		return nil, fmt.Errorf("send encrypted offer: %w", err)
	}
	batcher.Start()

	sigErrCh := make(chan error, 1)
	go func() {
		resendTicker := time.NewTicker(4 * time.Second)
		defer resendTicker.Stop()
		gotAnswer := false

		for {
			select {
			case <-openCh:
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
					if err := pc.SetRemoteDescription(webrtc.SessionDescription{
						Type: webrtc.SDPTypeAnswer,
						SDP:  msg.SDP,
					}); err != nil {
						sigErrCh <- fmt.Errorf("set remote answer: %w", err)
						return
					}
					gotAnswer = true
					candMu.Lock()
					remoteSet = true
					toAdd := pendingRemote
					pendingRemote = nil
					candMu.Unlock()
					for _, ci := range toAdd {
						if err := pc.AddICECandidate(ci); err != nil {
							log.Printf("[p2p:client] AddICECandidate err: %v", err)
						}
					}
					if extra := os.Getenv("AETHERMESH_EXTRA_PEER_IPS"); extra != "" {
						for i, ip := range strings.Split(extra, ",") {
							ip = strings.TrimSpace(ip)
							if ip == "" {
								continue
							}
							c := fmt.Sprintf("candidate:99990%d 1 udp 1694498815 %s 9 typ srflx raddr 0.0.0.0 rport 0", i, ip)
							_ = pc.AddICECandidate(webrtc.ICECandidateInit{Candidate: c})
						}
					}
				case "candidates":
					for _, raw := range msg.Candidates {
						var ci webrtc.ICECandidateInit
						if err := json.Unmarshal([]byte(raw), &ci); err != nil {
							continue
						}
						candMu.Lock()
						remoteCandDiag = append(remoteCandDiag, ci.Candidate)
						if !remoteSet {
							pendingRemote = append(pendingRemote, ci)
							candMu.Unlock()
						} else {
							candMu.Unlock()
		if err := pc.AddICECandidate(ci); err != nil {
		log.Printf("[p2p:client] AddICECandidate err: %v", err)
	}
						}
					}
				}
			}
		}
	}()

	select {
	case <-openCh:
		return tunnel, nil
	case err := <-sigErrCh:
		_ = tunnel.Close()
		return nil, err
	case st := <-failCh:
		candMu.Lock()
		diag := strings.Join(localCandDiag, ", ")
		candMu.Unlock()
		_ = tunnel.Close()
		return nil, fmt.Errorf("NAT hole-punching failed (ICE state=%s, local_candidates=[%s]); if both sides are behind symmetric NAT, configure a TURN server", st, diag)
	case <-dialCtx.Done():
		iceState := pc.ICEConnectionState().String()
		candMu.Lock()
		diag := strings.Join(localCandDiag, ", ")
		rdiag := strings.Join(remoteCandDiag, " | ")
		candMu.Unlock()
		_ = tunnel.Close()
		return nil, fmt.Errorf("P2P DataChannel open timeout (ICE state=%s, local_candidates=[%s], remote_candidates=[%s]): %w", iceState, diag, rdiag, dialCtx.Err())
	}
}

// HostSession represents an in-progress or active host-side P2P peer connection
// capable of receiving Trickle ICE candidates.
type HostSession struct {
	Tunnel  *Tunnel
	pc      *webrtc.PeerConnection
	batcher *candidateBatcher
}

// AddRemoteCandidates injects a batch of Trickle ICE candidates from the client.
func (h *HostSession) AddRemoteCandidates(cands []string) {
	for _, candJSON := range cands {
		var ci webrtc.ICECandidateInit
		if err := json.Unmarshal([]byte(candJSON), &ci); err != nil {
			continue
		}
		if err := h.pc.AddICECandidate(ci); err != nil {
			log.Printf("[p2p:host] AddICECandidate err: %v", err)
		}
	}
}

// AcceptOffer accepts an incoming client offer on the Host side using batched Trickle ICE.
func AcceptOffer(
	ctx context.Context,
	offer signal.Message,
	sigCh signal.Channel,
	iceOpts ICEOptions,
	handlerFactory func(t *Tunnel) protocol.RequestHandler,
	onConnected func(t *Tunnel),
	onClosed func(t *Tunnel),
) (*HostSession, error) {
	pc, err := newPeerConnection(iceOpts)
	if err != nil {
		return nil, fmt.Errorf("create host peer connection: %w", err)
	}

	tunnel := &Tunnel{
		PC:     pc,
		doneCh: make(chan struct{}),
	}

	batcher := newCandidateBatcher(ctx, sigCh, offer.SessionID, "host")

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		raw, err := json.Marshal(c.ToJSON())
		if err != nil {
			return
		}
		batcher.Add(string(raw))
	})

	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		if dc.Label() != dataChannelLabel {
			return
		}
		tunnel.DC = dc
		rpc := protocol.NewRPCChannel(func(data []byte) error {
			return dc.Send(data)
		}, handlerFactory(tunnel))
		tunnel.RPC = rpc

		dc.OnOpen(func() {
			batcher.Stop()
			if onConnected != nil {
				onConnected(tunnel)
			}
		})
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			rpc.OnFrame(msg.Data)
		})
		dc.OnClose(func() {
			_ = tunnel.Close()
		})
	})

	pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState) {
		switch state {
		case webrtc.ICEConnectionStateFailed, webrtc.ICEConnectionStateDisconnected, webrtc.ICEConnectionStateClosed:
			_ = tunnel.Close()
		}
	})

	go func() {
		<-tunnel.Done()
		batcher.Stop()
		if onClosed != nil {
			onClosed(tunnel)
		}
	}()

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  offer.SDP,
	}); err != nil {
		batcher.Stop()
		_ = tunnel.Close()
		return nil, fmt.Errorf("host set remote offer: %w", err)
	}

	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		batcher.Stop()
		_ = tunnel.Close()
		return nil, fmt.Errorf("host create answer: %w", err)
	}

	if err := pc.SetLocalDescription(answer); err != nil {
		batcher.Stop()
		_ = tunnel.Close()
		return nil, fmt.Errorf("host set local answer: %w", err)
	}

	answerMsg := signal.Message{
		SessionID: offer.SessionID,
		Role:      "host",
		Type:      "answer",
		SDP:       answer.SDP,
	}
	if err := sigCh.Send(ctx, answerMsg); err != nil {
		batcher.Stop()
		_ = tunnel.Close()
		return nil, fmt.Errorf("host send encrypted answer: %w", err)
	}
	batcher.Start()

	return &HostSession{
		Tunnel:  tunnel,
		pc:      pc,
		batcher: batcher,
	}, nil
}
