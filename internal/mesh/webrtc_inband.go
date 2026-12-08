package mesh

import (
	"context"
	"fmt"
	"log"
	"runtime"
	"strings"
	"time"

	"aethermesh/internal/executor"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/transport"
	"github.com/google/uuid"
)

const (
	webrtcBootstrapTimeout = 15 * time.Second
	webrtcSeedBaseBackoff  = 20 * time.Second
	webrtcSeedMaxBackoff   = 120 * time.Second
)

func isPunchedTransport(tr string) bool {
	return tr == "udp-punch" || tr == "visiontcp-punch" || tr == "tcp-punch" || tr == "webrtc"
}

type inBandBootstrapSignal struct {
	node     *Node
	fromNode string
	toNode   string
	bootTun  *p2p.Tunnel
	recvCh   chan signal.Message
}

func (s *inBandBootstrapSignal) Send(ctx context.Context, msg signal.Message) error {
	msg.Role = "mesh"
	msg.FromNode = s.fromNode
	msg.ToNode = s.toNode
	if msg.Timestamp == 0 {
		msg.Timestamp = time.Now().Unix()
	}
	s.node.markInBandSeen(msg)

	env := InBandSignalEnvelope{
		Msg:    msg,
		TTL:    DefaultTTL,
		Origin: s.fromNode,
	}
	var bootErr error
	if s.bootTun != nil && s.bootTun.RPC != nil {
		bootErr = s.bootTun.RPC.SendEvent(protocol.EventMeshSignal, env)
	} else {
		bootErr = fmt.Errorf("bootstrap signaling tunnel closed")
	}

	if s.node.sigCh != nil {
		_ = s.node.sigCh.Send(ctx, msg)
	}
	s.node.floodInBandSignal(msg, DefaultTTL, "")
	return bootErr
}

func (s *inBandBootstrapSignal) Receive() <-chan signal.Message {
	return s.recvCh
}

func (s *inBandBootstrapSignal) Close() error {
	return nil
}

func (n *Node) buildAnnounceSignalMessage() signal.Message {
	n.mu.RLock()
	nbrs := make([]string, 0, len(n.neighbors))
	for id := range n.neighbors {
		nbrs = append(nbrs, id)
	}
	n.mu.RUnlock()

	// Sort deterministically so announce payloads remain stable.
	for i := 1; i < len(nbrs); i++ {
		for j := i; j > 0 && nbrs[j] < nbrs[j-1]; j-- {
			nbrs[j], nbrs[j-1] = nbrs[j-1], nbrs[j]
		}
	}

	directAddrs, visionTCPPort := n.collectAdvertisedDirectAddrs()
	msg := signal.Message{
		Role:      "mesh",
		FromNode:  n.cfg.NodeID,
		Type:      "announce",
		Neighbors: nbrs,
		CanRelay:  n.cfg.CanRelay,
		Hidden:    n.cfg.HideRelay,
		Timestamp: time.Now().Unix(),
	}
	if n.hasE2E() {
		meta := leaseSetMeta{
			RealNodeID:   n.realNodeID,
			Hidden:       n.cfg.HideRelay,
			BinaryDataV1: !n.disableBinaryData.Load(),
		}
		if !n.cfg.HideRelay {
			meta.OS = runtime.GOOS
			meta.Arch = runtime.GOARCH
			meta.IsAdmin = executor.IsAdmin()
			meta.DirectAddrs = directAddrs
			meta.VisionTCPPort = visionTCPPort
		}
		msg.EncMeta = n.sealLeaseSet(meta)
	} else if !n.cfg.HideRelay {
		msg.OS = runtime.GOOS
		msg.Arch = runtime.GOARCH
		msg.IsAdmin = executor.IsAdmin()
		msg.DirectAddrs = directAddrs
		msg.VisionTCPPort = visionTCPPort
	}
	return msg
}

func webrtcSeedBackoffInterval(failCount int) time.Duration {
	if failCount <= 0 {
		return 0
	}
	d := webrtcSeedBaseBackoff
	for i := 1; i < failCount; i++ {
		d *= 2
		if d >= webrtcSeedMaxBackoff {
			return webrtcSeedMaxBackoff
		}
	}
	return d
}

func (n *Node) shouldDialWebRTCSeed(seedAddr string) bool {
	dt := getDialTracker(n)
	if dt == nil {
		return true
	}
	key := strings.TrimSpace(seedAddr)
	now := time.Now()
	dt.mu.Lock()
	defer dt.mu.Unlock()
	st, ok := dt.seedBackoff[key]
	if !ok {
		return true
	}
	return !now.Before(st.nextAllowed)
}

func (n *Node) recordWebRTCSeedFailure(seedAddr string) time.Duration {
	dt := getDialTracker(n)
	if dt == nil {
		return webrtcSeedBaseBackoff
	}
	key := strings.TrimSpace(seedAddr)
	now := time.Now()
	dt.mu.Lock()
	defer dt.mu.Unlock()
	st, ok := dt.seedBackoff[key]
	if !ok {
		st = &webrtcSeedBackoffState{}
		dt.seedBackoff[key] = st
	}
	st.failCount++
	backoff := webrtcSeedBackoffInterval(st.failCount)
	st.nextAllowed = now.Add(backoff)
	return backoff
}

func (n *Node) recordWebRTCSeedSuccess(seedAddr string) {
	dt := getDialTracker(n)
	if dt == nil {
		return
	}
	key := strings.TrimSpace(seedAddr)
	dt.mu.Lock()
	delete(dt.seedBackoff, key)
	dt.mu.Unlock()
}

func (n *Node) resetWebRTCSeedBackoff() {
	dt := getDialTracker(n)
	if dt == nil {
		return
	}
	dt.mu.Lock()
	clear(dt.seedBackoff)
	dt.mu.Unlock()
}

func extractBracketSection(s, prefix string) (string, bool) {
	idx := strings.Index(s, prefix)
	if idx < 0 {
		return "", false
	}
	rest := s[idx+len(prefix):]
	end := strings.IndexByte(rest, ']')
	if end < 0 {
		return "", false
	}
	return rest[:end], true
}

func summarizeCandidateTypes(rawList, sep string, sdpMode bool) string {
	rawList = strings.TrimSpace(rawList)
	if rawList == "" {
		return "none"
	}
	seen := make(map[string]struct{})
	var types []string
	pushType := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			return
		}
		if _, ok := seen[t]; !ok {
			seen[t] = struct{}{}
			types = append(types, t)
		}
	}
	for _, entry := range strings.Split(rawList, sep) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if sdpMode {
			fields := strings.Fields(entry)
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "typ" {
					pushType(fields[i+1])
					break
				}
			}
			continue
		}
		if colon := strings.IndexByte(entry, ':'); colon > 0 {
			pushType(entry[:colon])
		}
	}
	if len(types) == 0 {
		return "none"
	}
	return strings.Join(types, ",")
}

func summarizeWebRTCICEDiag(err error) string {
	if err == nil {
		return "ice_state=connected local_types=[none] remote_types=[none]"
	}
	msg := err.Error()
	iceState := "unknown"
	if idx := strings.Index(msg, "ICE state="); idx >= 0 {
		rest := msg[idx+len("ICE state="):]
		if end := strings.IndexAny(rest, ",)"); end >= 0 {
			if st := strings.TrimSpace(rest[:end]); st != "" {
				iceState = st
			}
		}
	}
	localRaw, _ := extractBracketSection(msg, "local_candidates=[")
	remoteRaw, _ := extractBracketSection(msg, "remote_candidates=[")
	return fmt.Sprintf(
		"ice_state=%s local_types=[%s] remote_types=[%s]",
		iceState,
		summarizeCandidateTypes(localRaw, ",", false),
		summarizeCandidateTypes(remoteRaw, "|", true),
	)
}

func (n *Node) bootstrapWebRTCViaSeed(ctx context.Context, fc transport.FrameConn, remoteID, seedAddr string, forceReplace bool) (string, error) {
	if fc == nil {
		return "", fmt.Errorf("nil bootstrap transport connection")
	}
	if n.cfg.AllowDirectPeer != nil && !n.cfg.AllowDirectPeer(remoteID) {
		_ = fc.Close()
		return "", fmt.Errorf("webrtc bootstrap peer %s blocked by AllowDirectPeer", remoteID)
	}
	n.mu.RLock()
	guardOK := n.isAllowedByGuardPeersLocked(remoteID)
	n.mu.RUnlock()
	if !guardOK {
		_ = fc.Close()
		return "", fmt.Errorf("webrtc bootstrap peer %s blocked by GuardPeers", remoteID)
	}

	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = n.ctx
	}
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if n.ctx != nil && baseCtx != n.ctx {
		var cancelNodeWatch context.CancelFunc
		baseCtx, cancelNodeWatch = context.WithCancel(baseCtx)
		defer cancelNodeWatch()
		stopWatch := context.AfterFunc(n.ctx, cancelNodeWatch)
		defer stopWatch()
	}
	if _, hasDeadline := baseCtx.Deadline(); !hasDeadline {
		var cancelTimeout context.CancelFunc
		baseCtx, cancelTimeout = context.WithTimeout(baseCtx, webrtcBootstrapTimeout)
		defer cancelTimeout()
	}

	// Wrap fc as a temporary signaling-only bridge (never registered as a permanent neighbor).
	bootTun := n.wrapFrameConnAsTunnel(remoteID, fc)
	defer func() {
		_ = bootTun.Close()
	}()

	announceMsg := n.buildAnnounceSignalMessage()
	n.markInBandSeen(announceMsg)
	if bootTun.RPC != nil {
		announceEnv := InBandSignalEnvelope{
			Msg:    announceMsg,
			TTL:    DefaultTTL,
			Origin: n.cfg.NodeID,
		}
		if err := bootTun.RPC.SendEvent(protocol.EventMeshSignal, announceEnv); err != nil {
			return "", fmt.Errorf("send webrtc bootstrap announce to %s (%s): %w", remoteID, seedAddr, err)
		}
	}

	var doneCh chan struct{}
	for {
		n.mu.Lock()
		if !forceReplace {
			if existing, ok := n.neighbors[remoteID]; ok && existing != nil && existing.tunnel != nil && isPunchedTransport(existing.tunnel.ConnInfo().Transport) {
				n.mu.Unlock()
				n.recordWebRTCSeedSuccess(seedAddr)
				return remoteID, nil
			}
		}
		waitCh, busy := n.dialing[remoteID]
		if !busy {
			doneCh = make(chan struct{})
			n.dialing[remoteID] = doneCh
			n.mu.Unlock()
			break
		}
		n.mu.Unlock()

		select {
		case <-waitCh:
			if !forceReplace {
				n.mu.RLock()
				existing, ok := n.neighbors[remoteID]
				isWebRTC := ok && existing != nil && existing.tunnel != nil && isPunchedTransport(existing.tunnel.ConnInfo().Transport)
				n.mu.RUnlock()
				if isWebRTC {
					n.recordWebRTCSeedSuccess(seedAddr)
					return remoteID, nil
				}
			}
		case <-baseCtx.Done():
			return "", fmt.Errorf("webrtc in-band bootstrap %s (%s) cancelled while waiting on concurrent dial: %w", remoteID, seedAddr, baseCtx.Err())
		}
	}

	defer func() {
		n.mu.Lock()
		delete(n.dialing, remoteID)
		n.mu.Unlock()
		close(doneCh)
	}()

	sessionID := uuid.NewString()
	waitCh := make(chan signal.Message, 32)
	n.offerWaitMu.Lock()
	n.offerWaiter[sessionID] = waitCh
	n.offerWaitMu.Unlock()
	defer func() {
		n.offerWaitMu.Lock()
		delete(n.offerWaiter, sessionID)
		n.offerWaitMu.Unlock()
	}()

	adapter := &inBandBootstrapSignal{
		node:     n,
		fromNode: n.cfg.NodeID,
		toNode:   remoteID,
		bootTun:  bootTun,
		recvCh:   waitCh,
	}

	log.Printf("[mesh:%s] webrtc in-band bootstrap negotiating via seed %s -> %s", n.cfg.NodeID, seedAddr, remoteID)
	tunnel, err := p2p.DialWithChannel(baseCtx, adapter, sessionID, n.ice)
	if err != nil {
		diag := summarizeWebRTCICEDiag(err)
		nextRetry := n.recordWebRTCSeedFailure(seedAddr)
		log.Printf("[mesh:%s] webrtc in-band bootstrap to %s (%s) failed [%s] (next_retry=%v; check UDP firewall / ICE ports): %v",
			n.cfg.NodeID, remoteID, seedAddr, diag, nextRetry, err)
		return "", fmt.Errorf("webrtc in-band bootstrap %s (%s) [%s]: %w", remoteID, seedAddr, diag, err)
	}

	n.recordWebRTCSeedSuccess(seedAddr)
	n.registerNeighbor(remoteID, tunnel)
	if n.cfg.PrivateOnly && n.hasE2E() {
		go func(rid string, t *p2p.Tunnel) {
			select {
			case <-t.Done():
				return
			case <-time.After(6 * time.Second):
				if !n.isAuthorizedPeer(rid) {
					log.Printf("[mesh:%s] closing unverified webrtc bootstrap link %s (no valid LeaseSet)", n.cfg.NodeID, rid)
					_ = t.Close()
				}
			}
		}(remoteID, tunnel)
	}
	ci := tunnel.ConnInfo()
	log.Printf("[mesh:%s] webrtc in-band bootstrap UP -> switched to %s neighbor %s (%s, ice=%s local=%s remote=%s)",
		n.cfg.NodeID, ci.Transport, remoteID, seedAddr, ci.ICEState, ci.LocalCandidate, ci.RemoteCandidate)
	return remoteID, nil
}
