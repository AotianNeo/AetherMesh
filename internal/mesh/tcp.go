package mesh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"aethermesh/internal/protocol"
	"aethermesh/internal/tunnel"
)

const (
	tcpAckBatchChunks      = 4
	tcpAckBatchInterval    = 25 * time.Millisecond
	tcpHandoverGraceWindow = 20 * time.Second
)

type tcpSendChunk struct {
	seq       uint64
	data      []byte
	createdAt time.Time
}

// tcpSendWindow maintains an ordered sliding buffer of unacknowledged TCP stream chunks
// so frames dropped into a dying network interface during Wi-Fi <-> 5G handover can be
// replayed seamlessly once the new underlying tunnel comes up.
type tcpSendWindow struct {
	mu              sync.Mutex
	maxBytes        int
	chunks          []tcpSendChunk
	bufferedBytes   int
	ackedSeq        uint64
	hasPendingClose bool
	finalSeq        uint64
	closeErrMsg     string
	closed          bool

	spaceCh   chan struct{}
	closedCh  chan struct{}
	closeOnce sync.Once
}

func newTCPSendWindow(maxBytes int) *tcpSendWindow {
	if maxBytes <= 0 {
		maxBytes = tcpStreamWindowMaxBytes
	}
	return &tcpSendWindow{
		maxBytes: maxBytes,
		spaceCh:  make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
}

func (w *tcpSendWindow) signalSpace() {
	select {
	case w.spaceCh <- struct{}{}:
	default:
	}
}

// Append stores a newly sequenced outbound chunk into the sliding unacked buffer,
// applying backpressure (bounded by tcpHandoverGraceWindow) if the window is full.
func (w *tcpSendWindow) Append(ctx context.Context, seq uint64, data []byte) error {
	rawBytes := len(data)
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		w.mu.Lock()
		if w.closed {
			w.mu.Unlock()
			return io.ErrClosedPipe
		}
		if seq <= w.ackedSeq {
			w.mu.Unlock()
			return nil
		}
		if len(w.chunks) == 0 || (len(w.chunks) < tcpStreamWindowMaxChunks && w.bufferedBytes+rawBytes <= w.maxBytes) {
			w.chunks = append(w.chunks, tcpSendChunk{
				seq:       seq,
				data:      data,
				createdAt: time.Now(),
			})
			w.bufferedBytes += rawBytes
			w.mu.Unlock()
			return nil
		}
		w.mu.Unlock()

		if timer == nil {
			timer = time.NewTimer(tcpHandoverGraceWindow)
		}
		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-w.spaceCh:
		case <-w.closedCh:
			return io.ErrClosedPipe
		case <-ctxDone:
			if ctx != nil && ctx.Err() != nil {
				return ctx.Err()
			}
			return io.ErrClosedPipe
		case <-timer.C:
			return errors.New("tcp stream send window stalled during network handover")
		}
	}
}

// Ack trims all chunks with seq <= ackSeq from the unacked buffer and wakes blocked writers.
func (w *tcpSendWindow) Ack(ackSeq uint64) {
	w.mu.Lock()
	if w.closed || ackSeq <= w.ackedSeq {
		w.mu.Unlock()
		return
	}
	w.ackedSeq = ackSeq
	drop := 0
	for drop < len(w.chunks) && w.chunks[drop].seq <= ackSeq {
		w.bufferedBytes -= len(w.chunks[drop].data)
		drop++
	}
	if drop > 0 {
		if drop == len(w.chunks) {
			w.chunks = nil
			w.bufferedBytes = 0
		} else {
			rem := make([]tcpSendChunk, len(w.chunks)-drop)
			copy(rem, w.chunks[drop:])
			w.chunks = rem
		}
	}
	if w.bufferedBytes < 0 {
		w.bufferedBytes = 0
	}
	w.mu.Unlock()
	if drop > 0 {
		w.signalSpace()
	}
}

// MarkPendingClose records an outbound EventTCPClose so handover replay delivers EOF
// cleanly after all remaining unacked chunks.
func (w *tcpSendWindow) MarkPendingClose(finalSeq uint64, errMsg string) {
	w.mu.Lock()
	if !w.closed {
		w.hasPendingClose = true
		w.finalSeq = finalSeq
		w.closeErrMsg = errMsg
	}
	w.mu.Unlock()
}

// HasUnacked reports whether any outbound chunks remain unacknowledged.
func (w *tcpSendWindow) HasUnacked() bool {
	w.mu.Lock()
	has := !w.closed && len(w.chunks) > 0
	w.mu.Unlock()
	return has
}

// BufferedBytes returns the current number of unacknowledged payload bytes.
func (w *tcpSendWindow) BufferedBytes() int {
	w.mu.Lock()
	b := w.bufferedBytes
	w.mu.Unlock()
	return b
}

// AckedSeq returns the highest cumulative sequence number acknowledged so far.
func (w *tcpSendWindow) AckedSeq() uint64 {
	w.mu.Lock()
	ack := w.ackedSeq
	w.mu.Unlock()
	return ack
}

// OldestUnackedAge returns how long the oldest unacknowledged chunk has been waiting for ACK.
func (w *tcpSendWindow) OldestUnackedAge() time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || len(w.chunks) == 0 {
		return 0
	}
	return time.Since(w.chunks[0].createdAt)
}

// ClosedCh returns a channel closed once ClearAndClose has been invoked.
func (w *tcpSendWindow) ClosedCh() <-chan struct{} {
	return w.closedCh
}

// SnapshotForReplay returns an ordered copy of all unacked chunks and any pending close marker.
func (w *tcpSendWindow) SnapshotForReplay() ([]tcpSendChunk, bool, uint64, string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, false, 0, ""
	}
	var out []tcpSendChunk
	if len(w.chunks) > 0 {
		out = make([]tcpSendChunk, len(w.chunks))
		copy(out, w.chunks)
	}
	return out, w.hasPendingClose, w.finalSeq, w.closeErrMsg
}

// ClearAndClose immediately frees all buffered slices and wakes any waiting writers.
func (w *tcpSendWindow) ClearAndClose() {
	w.mu.Lock()
	w.closed = true
	w.chunks = nil
	w.bufferedBytes = 0
	w.hasPendingClose = false
	w.mu.Unlock()
	w.closeOnce.Do(func() {
		close(w.closedCh)
	})
}

// tcpAckTracker coalesces cumulative EventTCPAck updates (every 8 chunks or 100ms)
// while supporting immediate ACK emission on tunnel reconnection.
type tcpAckTracker struct {
	mu           sync.Mutex
	sendFn       func(ackSeq uint64)
	lastSent     uint64
	latestAck    uint64
	pendingCount int
	lastSentAt   time.Time
	timer        *time.Timer
	stopped      bool
}

func newTCPAckTracker(sendFn func(ackSeq uint64)) *tcpAckTracker {
	return &tcpAckTracker{sendFn: sendFn}
}

func (a *tcpAckTracker) OnDelivered(ackSeq uint64, deliveredChunks int) {
	if ackSeq == 0 {
		return
	}
	var emit uint64
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return
	}
	if ackSeq > a.latestAck {
		a.latestAck = ackSeq
	}
	a.pendingCount += deliveredChunks
	now := time.Now()
	if a.latestAck > a.lastSent && (a.pendingCount >= tcpAckBatchChunks || a.lastSentAt.IsZero() || now.Sub(a.lastSentAt) >= tcpAckBatchInterval) {
		emit = a.latestAck
		a.lastSent = emit
		a.pendingCount = 0
		a.lastSentAt = now
		if a.timer != nil {
			a.timer.Stop()
			a.timer = nil
		}
	} else if a.latestAck > a.lastSent && a.timer == nil {
		a.timer = time.AfterFunc(tcpAckBatchInterval, a.flushTimer)
	}
	fn := a.sendFn
	a.mu.Unlock()

	if emit > 0 && fn != nil {
		go fn(emit)
	}
}

func (a *tcpAckTracker) flushTimer() {
	var emit uint64
	a.mu.Lock()
	a.timer = nil
	if !a.stopped && a.latestAck > a.lastSent {
		emit = a.latestAck
		a.lastSent = emit
		a.pendingCount = 0
		a.lastSentAt = time.Now()
	}
	fn := a.sendFn
	a.mu.Unlock()
	if emit > 0 && fn != nil {
		fn(emit)
	}
}

func (a *tcpAckTracker) SendImmediate(ackSeq uint64) {
	a.mu.Lock()
	if a.stopped {
		a.mu.Unlock()
		return
	}
	if ackSeq > a.latestAck {
		a.latestAck = ackSeq
	}
	emit := a.latestAck
	if emit > a.lastSent {
		a.lastSent = emit
	}
	a.pendingCount = 0
	a.lastSentAt = time.Now()
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	fn := a.sendFn
	a.mu.Unlock()
	if fn != nil {
		fn(emit)
	}
}

func (a *tcpAckTracker) Stop() {
	a.mu.Lock()
	a.stopped = true
	if a.timer != nil {
		a.timer.Stop()
		a.timer = nil
	}
	a.mu.Unlock()
}

func (n *Node) isDirectNeighbor(routeID string) bool {
	if routeID == "" {
		return false
	}
	n.mu.RLock()
	_, ok := n.neighbors[routeID]
	n.mu.RUnlock()
	return ok
}

func (n *Node) streamSendWindowBytes(dstRouteID string) int {
	win := tcpStreamWindowMaxBytes
	if !n.isDirectNeighbor(dstRouteID) {
		const relayedMaxWin = 1 << 20 // 1 MiB (~16x64KiB chunks) avoids overflowing router 64-slot relayCh
		if win > relayedMaxWin {
			win = relayedMaxWin
		}
	}
	return win
}

// DialTCP opens a multiplexed remote TCP connection on dstNodeID across 1..N Mesh hops.
// When multiple disjoint relay paths exist, chunks are striped concurrently across relays
// and reassembled in-order via ReorderBuffer. Across Wi-Fi <-> 5G handovers, unacked frames
// are buffered in a sliding window and automatically replayed on tunnel reconnection.
func (n *Node) DialTCP(ctx context.Context, dstNodeID, targetAddr string) (io.ReadWriteCloser, error) {
	dstRouteID := n.resolveTargetRouteID(dstNodeID)
	preID := uuid.NewString()[:12]
	s := &meshTCPStream{
		node:       n,
		dstNode:    dstNodeID,
		dstRouteID: dstRouteID,
		streamID:   preID,
		rxReorder:  tunnel.NewReorderBuffer(),
		txWin:      newTCPSendWindow(n.streamSendWindowBytes(dstRouteID)),
		notifyCh:   make(chan struct{}, 1),
	}
	s.ackTracker = newTCPAckTracker(func(ackSeq uint64) {
		n.tcpMu.Lock()
		sid := s.streamID
		n.tcpMu.Unlock()
		_ = n.sendTCPAckFast(dstRouteID, sid, ackSeq)
	})

	// Register BEFORE sending MethodTCPDial so high-throughput servers (which start
	// pumping seq=1..N immediately upon dial) can never race ahead of TCPDialResponse
	// across multi-socket pools and have their initial chunks silently dropped.
	n.registerClientTCPStream(s)

	var resp protocol.TCPDialResponse
	_, err := n.Call(ctx, dstNodeID, protocol.MethodTCPDial, protocol.TCPDialRequest{
		Address:    targetAddr,
		StreamID:   preID,
		TimeoutSec: 15,
	}, &resp)
	if err != nil {
		n.unregisterClientTCPStream(preID)
		s.ackTracker.Stop()
		s.txWin.ClearAndClose()
		return nil, err
	}

	// Backward compatibility: older remote nodes ignore req.StreamID and allocate their own.
	if resp.StreamID != "" && resp.StreamID != preID {
		n.tcpMu.Lock()
		delete(n.clientStreams, preID)
		s.streamID = resp.StreamID
		n.clientStreams[s.streamID] = s
		n.tcpMu.Unlock()
	}

	go s.retransmitWatchdog()
	return s, nil
}

func (s *meshTCPStream) baseRTO() time.Duration {
	if s.node != nil && !s.node.isDirectNeighbor(s.dstRouteID) {
		return 2 * time.Second
	}
	return 6 * time.Second
}

func (s *meshTCPStream) retransmitWatchdog() {
	var nodeDone <-chan struct{}
	if s.node != nil && s.node.ctx != nil {
		nodeDone = s.node.ctx.Done()
	}
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	lastReplay := time.Time{}
	lastAckSeen := uint64(0)
	var replayAttempt uint64
	rto := s.baseRTO()
	for {
		select {
		case <-s.txWin.ClosedCh():
			return
		case <-nodeDone:
			return
		case <-ticker.C:
			curAck := s.txWin.AckedSeq()
			if curAck > lastAckSeen {
				lastAckSeen = curAck
				rto = s.baseRTO()
			}
			age := s.txWin.OldestUnackedAge()
			if age >= rto && (lastReplay.IsZero() || time.Since(lastReplay) >= rto) {
				lastReplay = time.Now()
				replayAttempt++
				if rto < 24*time.Second {
					rto *= 2
				}
				s.replayHeadOnStall(16, replayAttempt)
			}
		}
	}
}

type meshTCPStream struct {
	node       *Node
	dstNode    string
	dstRouteID string
	streamID   string
	unsub      func()
	closeOnce  sync.Once

	txSeq      atomic.Uint64
	txWin      *tcpSendWindow
	ackTracker *tcpAckTracker

	mu              sync.Mutex
	buf             bytes.Buffer
	rxReorder       *tunnel.ReorderBuffer
	pendingClose    bool
	pendingCloseErr string
	closed          bool
	closeErr        error
	notifyCh        chan struct{}
}

func (s *meshTCPStream) pushSeqData(seq uint64, data []byte) {
	var ackSeq uint64
	var delivered int
	s.mu.Lock()
	if !s.closed {
		chunks, err := s.rxReorder.Push(seq, data)
		if err != nil {
			s.finalizeCloseLocked(err.Error())
		} else {
			delivered = len(chunks)
			for _, ch := range chunks {
				_, _ = s.buf.Write(ch)
			}
			ackSeq = s.rxReorder.AckedSeq()
			if s.pendingClose && s.rxReorder.IsComplete() {
				s.finalizeCloseLocked(s.pendingCloseErr)
			}
		}
	}
	s.mu.Unlock()
	if delivered > 0 && ackSeq > 0 && s.ackTracker != nil {
		s.ackTracker.OnDelivered(ackSeq, delivered)
	}
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *meshTCPStream) handleRemoteClose(finalSeq uint64, errMsg string) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.rxReorder.SetFinalSeq(finalSeq)
	if s.rxReorder.IsComplete() {
		s.finalizeCloseLocked(errMsg)
		s.mu.Unlock()
		select {
		case s.notifyCh <- struct{}{}:
		default:
		}
		return
	}
	s.pendingClose = true
	s.pendingCloseErr = errMsg
	s.mu.Unlock()

	time.AfterFunc(tcpHandoverGraceWindow, func() {
		s.markClosed(errMsg)
	})
}

func (s *meshTCPStream) finalizeCloseLocked(errMsg string) {
	if s.closed {
		return
	}
	s.closed = true
	if errMsg != "" && errMsg != "EOF" {
		s.closeErr = errors.New(errMsg)
	} else {
		s.closeErr = io.EOF
	}
}

func (s *meshTCPStream) markClosed(errMsg string) {
	s.mu.Lock()
	s.finalizeCloseLocked(errMsg)
	s.mu.Unlock()
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

func (s *meshTCPStream) ackedSeq() uint64 {
	s.mu.Lock()
	ack := s.rxReorder.AckedSeq()
	s.mu.Unlock()
	return ack
}

func (s *meshTCPStream) replayHeadOnStall(maxChunks int, attempt uint64) {
	if s.ackTracker != nil {
		s.ackTracker.SendImmediate(s.ackedSeq())
	}
	chunks, hasClose, finalSeq, closeErr := s.txWin.SnapshotForReplay()
	if maxChunks > 0 && len(chunks) > maxChunks {
		chunks = chunks[:maxChunks]
	}
	for _, ch := range chunks {
		// Rotate stripe index on each retransmission attempt so a chunk dropped on one
		// relay or underlay socket immediately routes over an alternate path.
		if err := s.node.sendTCPDataFastStripe(s.dstRouteID, s.streamID, ch.seq, ch.seq+attempt, ch.data); err != nil {
			return
		}
	}
	if len(chunks) == 0 && hasClose {
		_ = s.node.sendTCPCloseFast(s.dstRouteID, s.streamID, finalSeq, closeErr)
	}
}

func (s *meshTCPStream) replayOnReconnect() {
	if s.ackTracker != nil {
		s.ackTracker.SendImmediate(s.ackedSeq())
	}
	chunks, hasClose, finalSeq, closeErr := s.txWin.SnapshotForReplay()
	for _, ch := range chunks {
		if err := s.node.sendTCPDataFast(s.dstRouteID, s.streamID, ch.seq, ch.data); err != nil {
			return
		}
	}
	if hasClose {
		_ = s.node.sendTCPCloseFast(s.dstRouteID, s.streamID, finalSeq, closeErr)
	}
}

func (s *meshTCPStream) Read(p []byte) (int, error) {
	var nodeDone <-chan struct{}
	if s.node != nil && s.node.ctx != nil {
		nodeDone = s.node.ctx.Done()
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		s.mu.Lock()
		if s.buf.Len() > 0 {
			n, _ := s.buf.Read(p)
			s.mu.Unlock()
			return n, nil
		}
		if err := s.rxReorder.CheckGapTimeout(); err != nil {
			s.finalizeCloseLocked(err.Error())
		}
		if s.closed {
			err := s.closeErr
			if err == nil {
				err = io.EOF
			}
			s.mu.Unlock()
			return 0, err
		}
		s.mu.Unlock()

		select {
		case <-s.notifyCh:
		case <-ticker.C:
		case <-nodeDone:
			err := s.node.ctx.Err()
			if err == nil {
				err = io.ErrClosedPipe
			}
			s.markClosed(err.Error())
			return 0, err
		}
	}
}

func (s *meshTCPStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	const maxChunk = 64 * 1024
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		seq := s.txSeq.Add(1)
		owned := make([]byte, len(chunk))
		copy(owned, chunk)
		var nodeCtx context.Context
		if s.node != nil {
			nodeCtx = s.node.ctx
		}
		if err := s.txWin.Append(nodeCtx, seq, owned); err != nil {
			return total, err
		}
		// Best-effort immediate send; if the old interface is mid-handover and temporarily
		// unreachable, keep the chunk safely in txWin so registerNeighbor replays it seamlessly
		// without returning an error that would cause upper layers to RST the application socket.
		if err := s.node.sendTCPDataFast(s.dstRouteID, s.streamID, seq, owned); err != nil {
			s.node.triggerHandoverReconnect(s.dstRouteID)
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *meshTCPStream) Close() error {
	s.closeOnce.Do(func() {
		s.markClosed("EOF")
		finalSeq := s.txSeq.Load()
		s.txWin.MarkPendingClose(finalSeq, "EOF")
		if s.ackTracker != nil {
			s.ackTracker.Stop()
		}
		if s.unsub != nil {
			s.unsub()
			s.unsub = nil
		}
		s.node.unregisterClientTCPStream(s.streamID)
		s.txWin.ClearAndClose()
		_ = s.node.sendTCPCloseFast(s.dstRouteID, s.streamID, finalSeq, "")
	})
	return nil
}
