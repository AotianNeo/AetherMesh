package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"time"
)

var visionARQMagic = [4]byte{'V', 'A', 'R', 'Q'}

const (
	arqProtoVersion uint8 = 2

	arqPktHello    uint8 = 1
	arqPktHelloAck uint8 = 2
	arqPktData     uint8 = 3
	arqPktAck      uint8 = 4
	arqPktPing     uint8 = 5
	arqPktPong     uint8 = 6
	arqPktReset    uint8 = 8

	arqFlagFrameStart uint8 = 0x01
	arqFlagFrameEnd   uint8 = 0x02

	arqHeaderLen      = 36
	arqMaxPayload     = 1260
	arqMaxPacketBytes = arqHeaderLen + arqMaxPayload // 1296 <= 1340 - 40(AEAD)
	arqMaxSackRanges  = 64
	arqSackRangeBytes = 8

	arqInitCwnd      = 128 // >= 64 packets
	arqMinCwnd       = 32
	arqMaxCwnd       = 4096 // ~5.16 MiB window for high BDP links
	arqTxWinSize     = 8192 // ring size (power of 2, > arqMaxCwnd)
	arqTxWinMask     = arqTxWinSize - 1
	arqRxWinSize     = 8192 // receive window in packets (~10.3 MiB)
	arqRxWinMask     = arqRxWinSize - 1
	arqMaxPending    = 4096 // queued chunks waiting to enter flight
	arqMaxBurstPkts  = 16
	arqRTPropWindow  = 10 * time.Second
	arqDefaultRTT    = 100 * time.Millisecond
	arqMinRTO        = 120 * time.Millisecond
	arqMaxRTO        = 5 * time.Second
	arqDelayedACK    = 5 * time.Millisecond
	arqKeepaliveIntv = 10 * time.Second
	arqIdleTimeout   = 45 * time.Second

	arqStartupGain = 2.885
	arqDrainGain   = 0.35
)

var arqProbeBWGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

var arqPacketPool = sync.Pool{
	New: func() any {
		b := make([]byte, VisionTCPMaxDatagram)
		return &b
	},
}

func isVisionARQHello(pkt []byte) bool {
	if len(pkt) < arqHeaderLen+8 {
		return false
	}
	return pkt[0] == visionARQMagic[0] &&
		pkt[1] == visionARQMagic[1] &&
		pkt[2] == visionARQMagic[2] &&
		pkt[3] == visionARQMagic[3] &&
		pkt[4] == arqProtoVersion &&
		pkt[5] == arqPktHello
}

func seqLess(a, b uint32) bool  { return int32(a-b) < 0 }
func seqDiff(a, b uint32) int32 { return int32(a - b) }

type arqPacketHeader struct {
	pktType        uint8
	flags          uint8
	sackRangeCount uint8
	seq            uint32
	cumAck         uint32
	sackLow        uint64
	sackHigh       uint64
	advWin         uint16
}

type arqSackRange struct {
	start uint32
	end   uint32
}

func encodeARQPacket(dst []byte, h arqPacketHeader, payload []byte, sackRanges []arqSackRange) []byte {
	total := arqHeaderLen + len(payload) + len(sackRanges)*arqSackRangeBytes
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	copy(dst[0:4], visionARQMagic[:])
	dst[4] = arqProtoVersion
	dst[5] = h.pktType
	dst[6] = h.flags
	dst[7] = uint8(len(sackRanges))
	binary.BigEndian.PutUint32(dst[8:12], h.seq)
	binary.BigEndian.PutUint32(dst[12:16], h.cumAck)
	binary.BigEndian.PutUint64(dst[16:24], h.sackLow)
	binary.BigEndian.PutUint64(dst[24:32], h.sackHigh)
	binary.BigEndian.PutUint16(dst[32:34], h.advWin)
	binary.BigEndian.PutUint16(dst[34:36], 0)
	if len(payload) > 0 {
		copy(dst[arqHeaderLen:arqHeaderLen+len(payload)], payload)
	}
	off := arqHeaderLen + len(payload)
	for _, r := range sackRanges {
		binary.BigEndian.PutUint32(dst[off:off+4], r.start)
		binary.BigEndian.PutUint32(dst[off+4:off+8], r.end)
		off += arqSackRangeBytes
	}
	return dst
}

func decodeARQPacket(raw []byte) (arqPacketHeader, []byte, []arqSackRange, bool) {
	if len(raw) < arqHeaderLen {
		return arqPacketHeader{}, nil, nil, false
	}
	if raw[0] != visionARQMagic[0] || raw[1] != visionARQMagic[1] ||
		raw[2] != visionARQMagic[2] || raw[3] != visionARQMagic[3] ||
		raw[4] != arqProtoVersion {
		return arqPacketHeader{}, nil, nil, false
	}
	h := arqPacketHeader{
		pktType:        raw[5],
		flags:          raw[6],
		sackRangeCount: raw[7],
		seq:            binary.BigEndian.Uint32(raw[8:12]),
		cumAck:         binary.BigEndian.Uint32(raw[12:16]),
		sackLow:        binary.BigEndian.Uint64(raw[16:24]),
		sackHigh:       binary.BigEndian.Uint64(raw[24:32]),
		advWin:         binary.BigEndian.Uint16(raw[32:34]),
	}
	if h.pktType == arqPktAck {
		rc := int(h.sackRangeCount)
		if rc > arqMaxSackRanges {
			return arqPacketHeader{}, nil, nil, false
		}
		need := arqHeaderLen + rc*arqSackRangeBytes
		if len(raw) < need {
			return arqPacketHeader{}, nil, nil, false
		}
		var ranges []arqSackRange
		if rc > 0 {
			ranges = make([]arqSackRange, rc)
			off := arqHeaderLen
			for i := 0; i < rc; i++ {
				ranges[i] = arqSackRange{
					start: binary.BigEndian.Uint32(raw[off : off+4]),
					end:   binary.BigEndian.Uint32(raw[off+4 : off+8]),
				}
				off += arqSackRangeBytes
			}
		}
		return h, nil, ranges, true
	}
	return h, raw[arqHeaderLen:], nil, true
}

type bbrMode uint8

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
)

type arqTxSlot struct {
	occupied    bool
	acked       bool
	retxQueued  bool
	appLimited  bool
	flags       uint8
	seq         uint32
	sentHighest uint32
	txCount     uint32
	data        []byte
	sentTime    time.Time

	// BBR rate sample metadata recorded at transmission time.
	firstSentTime time.Time
	deliveredTime time.Time
	delivered     uint64
}

type arqPendingChunk struct {
	flags uint8
	data  []byte
}

type arqRxSlot struct {
	present bool
	flags   uint8
	data    []byte
}

type arqRateSample struct {
	valid         bool
	appLimited    bool
	sentTime      time.Time
	firstSentTime time.Time
	deliveredTime time.Time
	delivered     uint64
}

type arqAckSnapshot struct {
	cumAck     uint32
	sackLow    uint64
	sackHigh   uint64
	advWin     uint16
	sackRanges []arqSackRange
}

var _ FrameConn = (*visionARQConn)(nil)

// visionARQConn implements a reliable, BBR-paced, SACK-driven FrameConn over an
// encrypted or raw VisionTCP datagram net.Conn.
type visionARQConn struct {
	rawConn    net.Conn
	localAddr  net.Addr
	remoteAddr net.Addr
	peerConnID uint64
	isClient   bool

	readMu  sync.Mutex
	writeMu sync.Mutex

	mu sync.Mutex

	// Sender ring and queue.
	txSlots       []arqTxSlot
	sndUna        uint32
	sndNxt        uint32
	largestSacked uint32
	hasSacked     bool
	inFlightCount int
	pendingQueue  []arqPendingChunk
	retxQueue     []uint32
	peerAdvWin    uint16

	// Receiver reorder ring and in-order queue.
	rxSlots       []arqRxSlot
	rcvNxt        uint32
	rcvHighest    uint32
	hasRcvHighest bool
	oooCount      int
	inOrderQueue  []arqPendingChunk
	wasLowWin     bool

	// ACK state.
	ackPending       int
	ackImmediate     bool
	ackDeadline      time.Time
	oooAckBurstCount int
	resendHello      bool
	helloReplySeq    uint32

	// RTT & RTO state.
	rtPropMeasured bool
	rtProp         time.Duration
	rtPropStamp    time.Time
	srtt           time.Duration
	rttvar         time.Duration
	rtoBackoff     uint32
	lastRTOTick    time.Time

	// BBR congestion control & pacing state.
	bbrState           bbrMode
	cwnd               int
	cwndGain           float64
	pacingGain         float64
	pacingRate         float64 // bytes/sec
	btlBw              float64 // bytes/sec
	bwSamples          [10]float64
	bwRoundIdx         uint64
	currRoundBw        float64
	roundCount         uint64
	nextRoundDelivered uint64
	fullBw             float64
	fullBwCount        int
	drainStartRound    uint64
	probeCycleIdx      int
	probeCycleStamp    time.Time
	delivered          uint64
	deliveredTime      time.Time
	firstSentTime      time.Time
	appLimitedUntil    uint64
	startupCwndFrac    float64

	// Keepalive & idle tracking.
	lastRecvTime time.Time
	lastPingSent time.Time
	needPong     bool
	pongPayload  [8]byte
	needPing     bool
	pingDeadline time.Time
	lastProbeAt  time.Time

	// Lifecycle & notifications.
	localClosed bool
	rxErr       error
	txWakeCh    chan struct{}
	rxNotifyCh  chan struct{}
	sendSpaceCh chan struct{}
	doneCh      chan struct{}
	closeOnce   sync.Once
}

func randomUint64() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return binary.BigEndian.Uint64(b[:])
	}
	return uint64(time.Now().UnixNano())
}

func newVisionARQConn(dgramConn net.Conn, localAddr, remoteAddr net.Addr, peerConnID uint64, isClient bool, initRTT time.Duration, rttMeasured bool) *visionARQConn {
	if initRTT <= 0 {
		initRTT = arqDefaultRTT
	}
	if initRTT < 200*time.Microsecond {
		initRTT = 200 * time.Microsecond
	}
	now := time.Now()
	c := &visionARQConn{
		rawConn:        dgramConn,
		localAddr:      localAddr,
		remoteAddr:     remoteAddr,
		peerConnID:     peerConnID,
		isClient:       isClient,
		txSlots:        make([]arqTxSlot, arqTxWinSize),
		rxSlots:        make([]arqRxSlot, arqRxWinSize),
		peerAdvWin:     arqRxWinSize,
		rtPropMeasured: rttMeasured,
		rtProp:         initRTT,
		rtPropStamp:    now,
		srtt:           initRTT,
		rttvar:         initRTT / 2,
		bbrState:       bbrStartup,
		cwnd:           arqInitCwnd,
		cwndGain:       arqStartupGain,
		pacingGain:     arqStartupGain,
		lastRecvTime:   now,
		txWakeCh:       make(chan struct{}, 1),
		rxNotifyCh:     make(chan struct{}, 1),
		sendSpaceCh:    make(chan struct{}, 1),
		doneCh:         make(chan struct{}),
	}
	c.pacingRate = float64(c.cwnd*arqMaxPayload) / (0.40 * c.rtProp.Seconds())
	return c
}

func dialVisionARQConn(ctx context.Context, dgramConn net.Conn, localAddr, remoteAddr net.Addr) (*visionARQConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	stop := context.AfterFunc(ctx, func() {
		_ = dgramConn.SetDeadline(time.Now())
	})
	defer stop()

	connID := randomUint64()
	var idPayload [8]byte
	binary.BigEndian.PutUint64(idPayload[:], connID)

	bufPtr := arqPacketPool.Get().(*[]byte)
	defer arqPacketPool.Put(bufPtr)
	rxBuf := (*bufPtr)[:cap(*bufPtr)]

	txPtr := arqPacketPool.Get().(*[]byte)
	defer arqPacketPool.Put(txPtr)

	var sendTimes [16]time.Time
	retryWait := 350 * time.Millisecond
	var attempt uint32

	for {
		if ctx.Err() != nil {
			_ = dgramConn.Close()
			return nil, ctx.Err()
		}

		idx := int(attempt)
		if idx < len(sendTimes) {
			sendTimes[idx] = time.Now()
		}
		pkt := encodeARQPacket((*txPtr)[:0], arqPacketHeader{
			pktType: arqPktHello,
			seq:     attempt,
			advWin:  arqRxWinSize,
		}, idPayload[:], nil)
		if _, err := dgramConn.Write(pkt); err != nil {
			_ = dgramConn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}

		deadline := time.Now().Add(retryWait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = dgramConn.SetReadDeadline(deadline)

		for {
			n, err := dgramConn.Read(rxBuf)
			if err != nil {
				if ctx.Err() != nil {
					_ = dgramConn.Close()
					return nil, ctx.Err()
				}
				if errors.Is(err, os.ErrDeadlineExceeded) || isNetTimeoutErr(err) {
					break
				}
				_ = dgramConn.Close()
				return nil, err
			}
			h, payload, _, ok := decodeARQPacket(rxBuf[:n])
			if !ok || h.pktType != arqPktHelloAck || len(payload) < 8 {
				continue
			}
			if binary.BigEndian.Uint64(payload[:8]) != connID {
				continue
			}
			initRTT := arqDefaultRTT
			rttMeasured := false
			if int(h.seq) < len(sendTimes) && !sendTimes[h.seq].IsZero() {
				initRTT = time.Since(sendTimes[h.seq])
				rttMeasured = true
			}
			_ = dgramConn.SetDeadline(time.Time{})
			conn := newVisionARQConn(dgramConn, localAddr, remoteAddr, connID, true, initRTT, rttMeasured)
			conn.startLoops()
			return conn, nil
		}

		attempt++
		if retryWait < 800*time.Millisecond {
			retryWait += 100 * time.Millisecond
		}
	}
}

func acceptVisionARQConn(dgramConn net.Conn, localAddr, remoteAddr net.Addr, firstHello []byte) (*visionARQConn, error) {
	h, payload, _, ok := decodeARQPacket(firstHello)
	if !ok || h.pktType != arqPktHello || len(payload) < 8 {
		return nil, errors.New("invalid visiontcp arq hello packet")
	}
	connID := binary.BigEndian.Uint64(payload[:8])
	var idPayload [8]byte
	binary.BigEndian.PutUint64(idPayload[:], connID)

	txPtr := arqPacketPool.Get().(*[]byte)
	ackPkt := encodeARQPacket((*txPtr)[:0], arqPacketHeader{
		pktType: arqPktHelloAck,
		seq:     h.seq,
		advWin:  arqRxWinSize,
	}, idPayload[:], nil)
	_, err := dgramConn.Write(ackPkt)
	arqPacketPool.Put(txPtr)
	if err != nil {
		return nil, err
	}
	_ = dgramConn.SetDeadline(time.Time{})
	conn := newVisionARQConn(dgramConn, localAddr, remoteAddr, connID, false, arqDefaultRTT, false)
	conn.startLoops()
	return conn, nil
}

func isNetTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *visionARQConn) startLoops() {
	go c.rxLoop()
	go c.txLoop()
}

func signalChanNonBlocking(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *visionARQConn) TransportName() string { return "visiontcp" }
func (c *visionARQConn) LocalAddr() net.Addr   { return c.localAddr }
func (c *visionARQConn) RemoteAddr() net.Addr  { return c.remoteAddr }

func (c *visionARQConn) WriteFrame(data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(data) == 0 {
		return c.enqueueChunks([]arqPendingChunk{{
			flags: arqFlagFrameStart | arqFlagFrameEnd,
			data:  nil,
		}})
	}

	numChunks := (len(data) + arqMaxPayload - 1) / arqMaxPayload
	chunks := make([]arqPendingChunk, 0, numChunks)
	for off := 0; off < len(data); off += arqMaxPayload {
		end := off + arqMaxPayload
		if end > len(data) {
			end = len(data)
		}
		var flags uint8
		if off == 0 {
			flags |= arqFlagFrameStart
		}
		if end == len(data) {
			flags |= arqFlagFrameEnd
		}
		cp := make([]byte, end-off)
		copy(cp, data[off:end])
		chunks = append(chunks, arqPendingChunk{flags: flags, data: cp})
	}
	return c.enqueueChunks(chunks)
}

func (c *visionARQConn) enqueueChunks(chunks []arqPendingChunk) error {
	idx := 0
	for idx < len(chunks) {
		c.mu.Lock()
		if c.localClosed || c.rxErr != nil {
			c.mu.Unlock()
			return net.ErrClosed
		}
		avail := arqMaxPending - len(c.pendingQueue)
		if avail > 0 {
			take := len(chunks) - idx
			if take > avail {
				take = avail
			}
			c.pendingQueue = append(c.pendingQueue, chunks[idx:idx+take]...)
			idx += take
			signalChanNonBlocking(c.txWakeCh)
			c.mu.Unlock()
			continue
		}
		c.mu.Unlock()

		select {
		case <-c.sendSpaceCh:
		case <-c.doneCh:
			return net.ErrClosed
		}
	}
	return nil
}

func (c *visionARQConn) ReadFrame() ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var accum []byte
	started := false

	for {
		c.mu.Lock()
		if c.localClosed {
			c.mu.Unlock()
			return nil, net.ErrClosed
		}
		if len(c.inOrderQueue) > 0 {
			for len(c.inOrderQueue) > 0 {
				ch := c.inOrderQueue[0]
				c.inOrderQueue[0] = arqPendingChunk{}
				c.inOrderQueue = c.inOrderQueue[1:]
				if len(c.inOrderQueue) == 0 {
					c.inOrderQueue = c.inOrderQueue[:0]
				}

				if !started {
					if ch.flags&arqFlagFrameStart == 0 {
						c.mu.Unlock()
						_ = c.Close()
						return nil, errors.New("visiontcp arq missing frame start flag")
					}
					started = true
					if ch.flags&arqFlagFrameEnd != 0 {
						c.maybeNotifyWindowOpenLocked()
						c.mu.Unlock()
						if ch.data == nil {
							return []byte{}, nil
						}
						return ch.data, nil
					}
				}

				if len(accum)+len(ch.data) > MaxFrameBytes {
					c.mu.Unlock()
					_ = c.Close()
					return nil, fmt.Errorf("frame exceeds max size: %d > %d", len(accum)+len(ch.data), MaxFrameBytes)
				}
				accum = append(accum, ch.data...)
				if ch.flags&arqFlagFrameEnd != 0 {
					c.maybeNotifyWindowOpenLocked()
					c.mu.Unlock()
					return accum, nil
				}
			}
			c.maybeNotifyWindowOpenLocked()
			c.mu.Unlock()
			continue
		}

		rxErr := c.rxErr
		c.mu.Unlock()

		if rxErr != nil {
			if errors.Is(rxErr, io.EOF) || errors.Is(rxErr, net.ErrClosed) {
				return nil, io.EOF
			}
			return nil, rxErr
		}

		select {
		case <-c.rxNotifyCh:
		case <-c.doneCh:
			// Check whether complete chunks remain before reporting close/EOF.
			c.mu.Lock()
			hasQueued := len(c.inOrderQueue) > 0 && !c.localClosed
			err := c.rxErr
			c.mu.Unlock()
			if hasQueued {
				continue
			}
			if err != nil {
				return nil, io.EOF
			}
			return nil, net.ErrClosed
		}
	}
}

func (c *visionARQConn) currentAdvWinLocked() uint16 {
	used := len(c.inOrderQueue) + c.oooCount
	if used >= arqRxWinSize {
		return 0
	}
	rem := arqRxWinSize - used
	if rem > 65535 {
		rem = 65535
	}
	return uint16(rem)
}

func (c *visionARQConn) maybeNotifyWindowOpenLocked() {
	if c.wasLowWin && c.currentAdvWinLocked() >= arqRxWinSize/4 {
		c.wasLowWin = false
		c.ackImmediate = true
		signalChanNonBlocking(c.txWakeCh)
	}
}

func (c *visionARQConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.localClosed = true
		c.mu.Unlock()

		close(c.doneCh)
		_ = c.rawConn.SetDeadline(time.Now())
		_ = c.rawConn.Close()
	})
	return nil
}

func (c *visionARQConn) closeFromRemote(err error) {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.rxErr == nil {
			c.rxErr = err
		}
		c.mu.Unlock()

		signalChanNonBlocking(c.rxNotifyCh)
		close(c.doneCh)
		_ = c.rawConn.SetDeadline(time.Now())
		_ = c.rawConn.Close()
	})
}

func (c *visionARQConn) rxLoop() {
	bufPtr := arqPacketPool.Get().(*[]byte)
	defer arqPacketPool.Put(bufPtr)
	buf := (*bufPtr)[:cap(*bufPtr)]

	for {
		n, err := c.rawConn.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				c.closeFromRemote(io.EOF)
			} else {
				c.closeFromRemote(err)
			}
			return
		}
		h, payload, sackRanges, ok := decodeARQPacket(buf[:n])
		if !ok {
			continue
		}
		c.handleIncomingPacket(h, payload, sackRanges)
	}
}

func (c *visionARQConn) handleIncomingPacket(h arqPacketHeader, payload []byte, sackRanges []arqSackRange) {
	now := time.Now()
	c.mu.Lock()
	if c.localClosed {
		c.mu.Unlock()
		return
	}
	c.lastRecvTime = now

	switch h.pktType {
	case arqPktHello:
		if len(payload) >= 8 && binary.BigEndian.Uint64(payload[:8]) == c.peerConnID {
			c.resendHello = true
			c.helloReplySeq = h.seq
			signalChanNonBlocking(c.txWakeCh)
		}
		c.mu.Unlock()
		return

	case arqPktReset:
		c.mu.Unlock()
		c.closeFromRemote(io.EOF)
		return

	case arqPktPing:
		if len(payload) >= 8 {
			copy(c.pongPayload[:], payload[:8])
			c.needPong = true
			signalChanNonBlocking(c.txWakeCh)
		}
		c.mu.Unlock()
		return

	case arqPktPong:
		if len(payload) >= 8 {
			sentUnix := int64(binary.BigEndian.Uint64(payload[:8]))
			if sentUnix > 0 {
				rtt := now.Sub(time.Unix(0, sentUnix))
				if rtt > 0 && rtt < 30*time.Second {
					c.recordRTTSampleLocked(rtt, now)
				}
			}
		}
		c.processAckLocked(h, sackRanges, now)
		c.mu.Unlock()
		return

	case arqPktAck:
		c.processAckLocked(h, sackRanges, now)
		c.mu.Unlock()
		return

	case arqPktData:
		c.processAckLocked(h, nil, now)
		c.handleDataPacketLocked(h, payload, now)
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
}

func (c *visionARQConn) handleDataPacketLocked(h arqPacketHeader, payload []byte, now time.Time) {
	diff := seqDiff(h.seq, c.rcvNxt)
	if diff < 0 {
		// Duplicate packet already cum-acked: reply promptly in case peer missed our ACK.
		c.ackImmediate = true
		signalChanNonBlocking(c.txWakeCh)
		return
	}
	maxAhead := arqRxWinSize - len(c.inOrderQueue)
	if maxAhead <= 0 || int(diff) >= maxAhead {
		c.wasLowWin = true
		c.ackImmediate = true
		signalChanNonBlocking(c.txWakeCh)
		return
	}

	idx := h.seq & arqRxWinMask
	if c.rxSlots[idx].present {
		// Already buffered out-of-order duplicate.
		c.ackImmediate = true
		signalChanNonBlocking(c.txWakeCh)
		return
	}

	var cp []byte
	if len(payload) > 0 {
		cp = make([]byte, len(payload))
		copy(cp, payload)
	}
	c.rxSlots[idx] = arqRxSlot{
		present: true,
		flags:   h.flags,
		data:    cp,
	}
	c.oooCount++
	if !c.hasRcvHighest || seqLess(c.rcvHighest, h.seq) {
		c.rcvHighest = h.seq
		c.hasRcvHighest = true
	}

	advanced := 0
	for c.rxSlots[c.rcvNxt&arqRxWinMask].present {
		slot := &c.rxSlots[c.rcvNxt&arqRxWinMask]
		c.inOrderQueue = append(c.inOrderQueue, arqPendingChunk{
			flags: slot.flags,
			data:  slot.data,
		})
		*slot = arqRxSlot{}
		c.oooCount--
		c.rcvNxt++
		advanced++
	}
	if advanced > 0 {
		signalChanNonBlocking(c.rxNotifyCh)
		if c.oooCount == 0 {
			c.oooAckBurstCount = 0
		}
	}

	if c.currentAdvWinLocked() < arqRxWinSize/8 {
		c.wasLowWin = true
	}

	if c.oooCount > 0 || diff > 0 {
		// Emit immediate ACK on the first few out-of-order packets (to trigger 3-gap fast
		// retransmit immediately), then pace ACKs at every 2 packets / delayed ACK timer.
		if diff > 0 && c.oooAckBurstCount < 4 {
			c.oooAckBurstCount++
			c.ackImmediate = true
			signalChanNonBlocking(c.txWakeCh)
			return
		}
		c.ackPending++
		if c.ackPending >= 2 {
			c.ackImmediate = true
			signalChanNonBlocking(c.txWakeCh)
		} else if c.ackDeadline.IsZero() {
			c.ackDeadline = now.Add(arqDelayedACK)
			signalChanNonBlocking(c.txWakeCh)
		}
		return
	}

	c.ackPending++
	if c.ackPending >= 2 {
		c.ackImmediate = true
		signalChanNonBlocking(c.txWakeCh)
	} else if c.ackDeadline.IsZero() {
		c.ackDeadline = now.Add(arqDelayedACK)
		signalChanNonBlocking(c.txWakeCh)
	}
}

func (c *visionARQConn) buildAckSnapshotLocked(includeRanges bool) arqAckSnapshot {
	snap := arqAckSnapshot{
		cumAck: c.rcvNxt,
		advWin: c.currentAdvWinLocked(),
	}
	if !c.hasRcvHighest || !seqLess(c.rcvNxt, c.rcvHighest+1) || c.oooCount == 0 {
		return snap
	}

	// Fill 128-bit bitmap covering [rcvNxt+1 .. rcvNxt+128].
	maxBitSeq := c.rcvNxt + 128
	limit := c.rcvHighest
	if seqLess(maxBitSeq, limit) {
		limit = maxBitSeq
	}
	for seq := c.rcvNxt + 1; !seqLess(limit, seq); seq++ {
		if c.rxSlots[seq&arqRxWinMask].present {
			off := uint32(seqDiff(seq, c.rcvNxt+1))
			if off < 64 {
				snap.sackLow |= uint64(1) << off
			} else {
				snap.sackHigh |= uint64(1) << (off - 64)
			}
		}
	}

	// Emit explicit SACK range blocks beyond the 128-bit bitmap so multi-megabyte windows recover multiple holes in 1 RTT.
	if includeRanges && seqDiff(c.rcvHighest, c.rcvNxt) > 128 {
		inRun := false
		var runStart uint32
		seq := c.rcvNxt + 129
		for !seqLess(c.rcvHighest, seq) {
			present := c.rxSlots[seq&arqRxWinMask].present
			if present && !inRun {
				runStart = seq
				inRun = true
			} else if !present && inRun {
				snap.sackRanges = append(snap.sackRanges, arqSackRange{start: runStart, end: seq})
				inRun = false
				if len(snap.sackRanges) >= arqMaxSackRanges {
					break
				}
			}
			seq++
		}
		if inRun && len(snap.sackRanges) < arqMaxSackRanges {
			snap.sackRanges = append(snap.sackRanges, arqSackRange{start: runStart, end: c.rcvHighest + 1})
		}
	}

	return snap
}

func (c *visionARQConn) processAckLocked(h arqPacketHeader, sackRanges []arqSackRange, now time.Time) {
	c.peerAdvWin = h.advWin

	if c.inFlightCount == 0 && !seqLess(c.sndUna, h.cumAck) {
		return
	}

	var (
		newlyAckedPkts   int
		newlyAckedBytes  uint64
		bestRS           arqRateSample
		cumAckAdvanced   bool
		sackAdvanced     bool
		minRTTCandidate  time.Duration
		haveRTTCandidate bool
	)

	recordAckedSlot := func(slot *arqTxSlot) {
		if slot.acked {
			return
		}
		slot.acked = true
		slot.retxQueued = false
		c.inFlightCount--
		if c.inFlightCount < 0 {
			c.inFlightCount = 0
		}
		newlyAckedPkts++
		pktBytes := uint64(len(slot.data))
		if pktBytes == 0 {
			pktBytes = 1
		}
		newlyAckedBytes += pktBytes

		if slot.txCount == 1 {
			rtt := now.Sub(slot.sentTime)
			if rtt > 0 && (!haveRTTCandidate || rtt < minRTTCandidate) {
				minRTTCandidate = rtt
				haveRTTCandidate = true
			}
		}
		if !bestRS.valid || slot.delivered >= bestRS.delivered {
			bestRS = arqRateSample{
				valid:         true,
				appLimited:    slot.appLimited,
				sentTime:      slot.sentTime,
				firstSentTime: slot.firstSentTime,
				deliveredTime: slot.deliveredTime,
				delivered:     slot.delivered,
			}
		}
	}

	// 1. Advance CumAck (bounded to sndNxt).
	cumAck := h.cumAck
	if seqLess(c.sndNxt, cumAck) {
		cumAck = c.sndNxt
	}
	if seqLess(c.sndUna, cumAck) {
		cumAckAdvanced = true
		for seqLess(c.sndUna, cumAck) {
			slot := &c.txSlots[c.sndUna&arqTxWinMask]
			if slot.occupied {
				if !slot.acked {
					recordAckedSlot(slot)
				}
				*slot = arqTxSlot{}
			}
			c.sndUna++
		}
		if c.hasSacked && seqLess(c.largestSacked, c.sndUna) {
			c.hasSacked = false
		}
	}

	// 2. Process 128-bit SACK bitmap [cumAck+1 .. cumAck+128].
	markSackSeq := func(seq uint32) {
		if !seqLess(seq, c.sndUna) && seqLess(seq, c.sndNxt) {
			slot := &c.txSlots[seq&arqTxWinMask]
			if slot.occupied && !slot.acked {
				recordAckedSlot(slot)
				sackAdvanced = true
			}
			if !c.hasSacked || seqLess(c.largestSacked, seq) {
				c.largestSacked = seq
				c.hasSacked = true
			}
		}
	}

	if h.sackLow != 0 {
		base := cumAck + 1
		m := h.sackLow
		for i := uint32(0); i < 64 && m != 0; i++ {
			if m&1 != 0 {
				markSackSeq(base + i)
			}
			m >>= 1
		}
	}
	if h.sackHigh != 0 {
		base := cumAck + 65
		m := h.sackHigh
		for i := uint32(0); i < 64 && m != 0; i++ {
			if m&1 != 0 {
				markSackSeq(base + i)
			}
			m >>= 1
		}
	}

	// 3. Process extended SACK range blocks.
	for _, r := range sackRanges {
		if !seqLess(r.start, r.end) {
			continue
		}
		start := r.start
		if seqLess(start, c.sndUna) {
			start = c.sndUna
		}
		end := r.end
		if seqLess(c.sndNxt, end) {
			end = c.sndNxt
		}
		for seq := start; seqLess(seq, end); seq++ {
			markSackSeq(seq)
		}
	}

	if haveRTTCandidate {
		c.recordRTTSampleLocked(minRTTCandidate, now)
	}

	if newlyAckedPkts > 0 {
		c.rtoBackoff = 0
		c.updateBBROnAckLocked(newlyAckedPkts, newlyAckedBytes, bestRS, now)
	}

	// 4. 3-gap SACK fast retransmit scan (walk backward from largestSacked to sndUna).
	if (sackAdvanced || cumAckAdvanced) && c.hasSacked && c.inFlightCount > 0 && seqLess(c.sndUna, c.largestSacked) {
		sackedAfter := 0
		var holes []uint32
		for seq := c.largestSacked; ; seq-- {
			slot := &c.txSlots[seq&arqTxWinMask]
			if slot.occupied {
				if slot.acked {
					sackedAfter++
				} else if sackedAfter >= 3 && !slot.retxQueued {
					if slot.txCount == 1 || !seqLess(c.largestSacked, slot.sentHighest+3) {
						slot.retxQueued = true
						holes = append(holes, seq)
					}
				}
			}
			if seq == c.sndUna {
				break
			}
		}
		// Append lowest-seq holes first so earliest missing packets go out first.
		for i := len(holes) - 1; i >= 0; i-- {
			c.retxQueue = append(c.retxQueue, holes[i])
		}
	}

	if cumAckAdvanced || newlyAckedPkts > 0 || len(c.retxQueue) > 0 {
		signalChanNonBlocking(c.txWakeCh)
		if cumAckAdvanced {
			signalChanNonBlocking(c.sendSpaceCh)
		}
	}
}

func (c *visionARQConn) recordRTTSampleLocked(rtt time.Duration, now time.Time) {
	if rtt <= 0 {
		return
	}
	if !c.rtPropMeasured {
		c.rtPropMeasured = true
		c.rtProp = rtt
		c.rtPropStamp = now
		c.srtt = rtt
		c.rttvar = rtt / 2
		return
	}
	if c.srtt == 0 {
		c.srtt = rtt
		c.rttvar = rtt / 2
	} else {
		diff := c.srtt - rtt
		if diff < 0 {
			diff = -diff
		}
		c.rttvar = (3*c.rttvar + diff) / 4
		c.srtt = (7*c.srtt + rtt) / 8
	}
	if c.rtProp == 0 || rtt <= c.rtProp || now.Sub(c.rtPropStamp) > arqRTPropWindow {
		c.rtProp = rtt
		c.rtPropStamp = now
	}
}

func (c *visionARQConn) updateBBROnAckLocked(newlyAckedPkts int, newlyAckedBytes uint64, rs arqRateSample, now time.Time) {
	c.delivered += newlyAckedBytes
	c.deliveredTime = now

	roundStart := false
	if rs.valid {
		c.firstSentTime = rs.sentTime
		sendElapsed := rs.sentTime.Sub(rs.firstSentTime)
		ackElapsed := now.Sub(rs.deliveredTime)
		interval := sendElapsed
		if ackElapsed > interval {
			interval = ackElapsed
		}
		if interval >= time.Millisecond && c.delivered > rs.delivered {
			bw := float64(c.delivered-rs.delivered) / interval.Seconds()
			if !rs.appLimited || bw > c.btlBw {
				if bw > c.currRoundBw {
					c.currRoundBw = bw
				}
				if bw > c.btlBw {
					c.btlBw = bw
				}
			}
		}
		if rs.delivered >= c.nextRoundDelivered {
			roundStart = true
			c.nextRoundDelivered = c.delivered
			c.roundCount++
			c.bwSamples[c.bwRoundIdx%uint64(len(c.bwSamples))] = c.currRoundBw
			c.bwRoundIdx++
			c.currRoundBw = 0
			var maxBW float64
			for _, s := range c.bwSamples {
				if s > maxBW {
					maxBW = s
				}
			}
			if maxBW > 0 {
				c.btlBw = maxBW
			}
		}
	}

	rtSec := c.rtProp.Seconds()
	if rtSec < 0.001 {
		rtSec = 0.001
	}

	// BBR Startup -> Drain -> ProbeBW state transitions (never halving cwnd on loss/reorder).
	switch c.bbrState {
	case bbrStartup:
		// Exponential window ramp at ~2.885x per RTT while staying >= arqInitCwnd.
		c.startupCwndFrac += float64(newlyAckedPkts) * (arqStartupGain - 1.0)
		inc := int(c.startupCwndFrac)
		if inc > 0 {
			c.startupCwndFrac -= float64(inc)
			c.cwnd += inc
		}
		if c.btlBw > 0 {
			bdpCwnd := int(math.Ceil(arqStartupGain * c.btlBw * rtSec / float64(arqMaxPayload)))
			if bdpCwnd > c.cwnd {
				c.cwnd = bdpCwnd
			}
		}
		if c.cwnd > arqMaxCwnd {
			c.cwnd = arqMaxCwnd
		}
		if roundStart && (!rs.valid || !rs.appLimited) && c.roundCount >= 3 && c.btlBw > 0 {
			if c.btlBw >= c.fullBw*1.25 {
				c.fullBw = c.btlBw
				c.fullBwCount = 0
			} else {
				c.fullBwCount++
				if c.fullBwCount >= 3 {
					c.bbrState = bbrDrain
					c.drainStartRound = c.roundCount
					c.pacingGain = arqDrainGain
					c.cwndGain = arqStartupGain
				}
			}
		}

	case bbrDrain:
		bdpPkts := int(math.Ceil(c.btlBw * rtSec / float64(arqMaxPayload)))
		if bdpPkts < arqMinCwnd {
			bdpPkts = arqMinCwnd
		}
		if c.inFlightCount <= bdpPkts || c.roundCount > c.drainStartRound {
			c.bbrState = bbrProbeBW
			c.probeCycleIdx = 0
			c.probeCycleStamp = now
			c.pacingGain = arqProbeBWGains[0]
			c.cwndGain = 2.0
		}

	case bbrProbeBW:
		if now.Sub(c.probeCycleStamp) >= c.rtProp {
			c.probeCycleStamp = now
			c.probeCycleIdx = (c.probeCycleIdx + 1) % len(arqProbeBWGains)
			c.pacingGain = arqProbeBWGains[c.probeCycleIdx]
		}
		c.cwndGain = 2.0
		if c.btlBw > 0 {
			target := int(math.Ceil(c.cwndGain * c.btlBw * rtSec / float64(arqMaxPayload)))
			if target < arqMinCwnd {
				target = arqMinCwnd
			}
			if target > arqMaxCwnd {
				target = arqMaxCwnd
			}
			c.cwnd = target
		}
	}

	if c.cwnd < arqMinCwnd {
		c.cwnd = arqMinCwnd
	}
	if c.cwnd > arqMaxCwnd {
		c.cwnd = arqMaxCwnd
	}

	if c.bbrState == bbrStartup {
		cwndFloorRate := float64(c.cwnd*arqMaxPayload) / (0.40 * rtSec)
		bwRate := arqStartupGain * c.btlBw
		if bwRate > cwndFloorRate {
			c.pacingRate = bwRate
		} else {
			c.pacingRate = cwndFloorRate
		}
	} else if c.btlBw > 0 {
		c.pacingRate = c.pacingGain * c.btlBw
	}
}

func (c *visionARQConn) currentRTOLocked() time.Duration {
	rto := c.srtt + 4*c.rttvar
	if c.rttvar*4 < 50*time.Millisecond {
		rto = c.srtt + 50*time.Millisecond
	}
	if rto < 2*c.srtt {
		rto = 2 * c.srtt
	}
	if rto < arqMinRTO {
		rto = arqMinRTO
	}
	shift := c.rtoBackoff
	if shift > 4 {
		shift = 4
	}
	rto <<= shift
	if rto > arqMaxRTO {
		rto = arqMaxRTO
	}
	return rto
}

type arqOutPacket struct {
	pktType    uint8
	flags      uint8
	seq        uint32
	payload    []byte
	ackSnap    arqAckSnapshot
	sackRanges []arqSackRange
}

func (c *visionARQConn) txLoop() {
	var (
		tokens       = float64(4 * arqMaxPayload)
		lastTokenRef = time.Now()
		timer        = time.NewTimer(arqKeepaliveIntv)
	)
	defer timer.Stop()

	for {
		now := time.Now()
		dt := now.Sub(lastTokenRef).Seconds()
		lastTokenRef = now
		if dt < 0 {
			dt = 0
		}

		c.mu.Lock()
		if c.localClosed {
			c.mu.Unlock()
			return
		}

		if now.Sub(c.lastRecvTime) > arqIdleTimeout {
			c.mu.Unlock()
			c.closeFromRemote(errors.New("visiontcp arq idle timeout"))
			return
		}

		rate := c.pacingRate
		if rate < float64(arqMinCwnd*arqMaxPayload) {
			rate = float64(arqMinCwnd * arqMaxPayload)
		}
		maxBurst := rate * 0.002
		if maxBurst < float64(4*arqMaxPayload) {
			maxBurst = float64(4 * arqMaxPayload)
		}
		if maxBurst > float64(arqMaxBurstPkts*arqMaxPayload) {
			maxBurst = float64(arqMaxBurstPkts * arqMaxPayload)
		}
		tokens += dt * rate
		if tokens > maxBurst {
			tokens = maxBurst
		}

		var outBatch []arqOutPacket

		if c.resendHello {
			c.resendHello = false
			var idBuf [8]byte
			binary.BigEndian.PutUint64(idBuf[:], c.peerConnID)
			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktHelloAck,
				seq:     c.helloReplySeq,
				payload: idBuf[:],
				ackSnap: c.buildAckSnapshotLocked(false),
			})
		}

		if c.needPong {
			c.needPong = false
			pongCopy := make([]byte, 8)
			copy(pongCopy, c.pongPayload[:])
			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktPong,
				payload: pongCopy,
				ackSnap: c.buildAckSnapshotLocked(false),
			})
		}

		if c.inFlightCount == 0 && len(c.pendingQueue) == 0 &&
			now.Sub(c.lastRecvTime) >= arqKeepaliveIntv &&
			now.Sub(c.lastPingSent) >= arqKeepaliveIntv {
			c.lastPingSent = now
			tsBuf := make([]byte, 8)
			binary.BigEndian.PutUint64(tsBuf, uint64(now.UnixNano()))
			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktPing,
				payload: tsBuf,
				ackSnap: c.buildAckSnapshotLocked(false),
			})
		}

		// RTO sweep for timed-out unacked packets (catches tail losses cleanly).
		rto := c.currentRTOLocked()
		var nextRTOAt time.Time
		if c.inFlightCount > 0 {
			oldest := c.findOldestUnackedTimeLocked()
			if !oldest.IsZero() {
				if !now.Before(oldest.Add(rto)) && now.Sub(c.lastRTOTick) >= 25*time.Millisecond {
					c.lastRTOTick = now
					c.rtoBackoff++
					added := 0
					for seq := c.sndUna; seqLess(seq, c.sndNxt) && added < 32; seq++ {
						slot := &c.txSlots[seq&arqTxWinMask]
						if slot.occupied && !slot.acked && !slot.retxQueued && !now.Before(slot.sentTime.Add(rto)) {
							slot.retxQueued = true
							c.retxQueue = append(c.retxQueue, seq)
							added++
						}
					}
					nextRTOAt = now.Add(rto)
				} else {
					nextRTOAt = oldest.Add(rto)
					if nextRTOAt.Before(c.lastRTOTick.Add(25 * time.Millisecond)) {
						nextRTOAt = c.lastRTOTick.Add(25 * time.Millisecond)
					}
				}
			}
		}

		// Zero-window probe: if peer advertised AdvWin == 0 with pending data, probe periodically.
		if c.peerAdvWin == 0 && len(c.pendingQueue) > 0 && c.inFlightCount == 0 && now.Sub(c.lastProbeAt) >= rto {
			c.lastProbeAt = now
			tsBuf := make([]byte, 8)
			binary.BigEndian.PutUint64(tsBuf, uint64(now.UnixNano()))
			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktPing,
				payload: tsBuf,
				ackSnap: c.buildAckSnapshotLocked(false),
			})
		}

		// Send queued retransmissions and new packets subject to pacing & cwnd/win.
		sentData := 0
		var paceWait time.Duration
		hasMoreReady := false

		// 1. Retransmissions (prioritized ahead of new packets, bypass cwnd stall).
		for len(c.retxQueue) > 0 && sentData < arqMaxBurstPkts {
			seq := c.retxQueue[0]
			if seqLess(seq, c.sndUna) || !seqLess(seq, c.sndNxt) {
				c.retxQueue = c.retxQueue[1:]
				continue
			}
			slot := &c.txSlots[seq&arqTxWinMask]
			if !slot.occupied || slot.acked {
				slot.retxQueued = false
				c.retxQueue = c.retxQueue[1:]
				continue
			}
			cost := float64(arqHeaderLen + len(slot.data))
			if tokens < cost && sentData > 0 {
				paceWait = time.Duration((cost - tokens) / rate * float64(time.Second))
				hasMoreReady = true
				break
			}
			if tokens >= cost {
				tokens -= cost
			} else {
				tokens = 0
			}
			c.retxQueue = c.retxQueue[1:]
			slot.retxQueued = false
			slot.txCount++
			slot.sentTime = now
			slot.sentHighest = c.sndNxt - 1
			slot.firstSentTime = c.firstSentTime
			if slot.firstSentTime.IsZero() {
				c.firstSentTime = now
				c.deliveredTime = now
				slot.firstSentTime = now
			}
			slot.deliveredTime = c.deliveredTime
			slot.delivered = c.delivered
			slot.appLimited = c.delivered < c.appLimitedUntil

			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktData,
				flags:   slot.flags,
				seq:     slot.seq,
				payload: slot.data,
				ackSnap: c.buildAckSnapshotLocked(false),
			})
			sentData++
		}
		if len(c.retxQueue) == 0 {
			c.retxQueue = c.retxQueue[:0]
		}

		// 2. New data packets from pendingQueue.
		effWin := c.cwnd
		if int(c.peerAdvWin) < effWin {
			effWin = int(c.peerAdvWin)
		}
		if effWin < 1 {
			effWin = 0
		}
		for paceWait == 0 && len(c.pendingQueue) > 0 && sentData < arqMaxBurstPkts {
			ringUsed := int(seqDiff(c.sndNxt, c.sndUna))
			if c.inFlightCount >= effWin || ringUsed >= arqTxWinSize-1 || ringUsed >= int(c.peerAdvWin) {
				break
			}
			ch := c.pendingQueue[0]
			cost := float64(arqHeaderLen + len(ch.data))
			if tokens < cost {
				paceWait = time.Duration((cost - tokens) / rate * float64(time.Second))
				hasMoreReady = true
				break
			}
			tokens -= cost

			c.pendingQueue[0] = arqPendingChunk{}
			c.pendingQueue = c.pendingQueue[1:]
			if len(c.pendingQueue) == 0 {
				c.pendingQueue = c.pendingQueue[:0]
			}

			if c.inFlightCount == 0 {
				c.firstSentTime = now
				c.deliveredTime = now
			}
			seq := c.sndNxt
			c.sndNxt++
			c.inFlightCount++

			appLimited := len(c.pendingQueue) == 0
			if appLimited {
				c.appLimitedUntil = c.delivered + uint64(c.inFlightCount*arqMaxPayload)
			}

			c.txSlots[seq&arqTxWinMask] = arqTxSlot{
				occupied:      true,
				flags:         ch.flags,
				seq:           seq,
				sentHighest:   seq,
				txCount:       1,
				data:          ch.data,
				sentTime:      now,
				firstSentTime: c.firstSentTime,
				deliveredTime: c.deliveredTime,
				delivered:     c.delivered,
				appLimited:    appLimited,
			}

			outBatch = append(outBatch, arqOutPacket{
				pktType: arqPktData,
				flags:   ch.flags,
				seq:     seq,
				payload: ch.data,
				ackSnap: c.buildAckSnapshotLocked(false),
			})
			sentData++
		}

		// If there is still data ready to send immediately (we hit arqMaxBurstPkts), yield to next turn without sleeping.
		if sentData >= arqMaxBurstPkts && (len(c.retxQueue) > 0 ||
			(len(c.pendingQueue) > 0 && c.inFlightCount < effWin && int(seqDiff(c.sndNxt, c.sndUna)) < int(c.peerAdvWin) && int(seqDiff(c.sndNxt, c.sndUna)) < arqTxWinSize-1)) {
			hasMoreReady = true
		}

		// Explicit ACK emission (if requested or delayed ACK expired).
		ackDue := c.ackImmediate || (c.ackPending > 0 && !c.ackDeadline.IsZero() && !now.Before(c.ackDeadline))
		if ackDue {
			snap := c.buildAckSnapshotLocked(true)
			// If we already piggybacked on a data packet AND there are no extra SACK ranges, suppress redundant pktAck.
			if sentData == 0 || len(snap.sackRanges) > 0 {
				outBatch = append(outBatch, arqOutPacket{
					pktType:    arqPktAck,
					ackSnap:    snap,
					sackRanges: snap.sackRanges,
				})
			}
			c.ackImmediate = false
			c.ackPending = 0
			c.ackDeadline = time.Time{}
		}

		// Compute next wakeup deadline.
		var nextWait time.Duration
		setMinWait := func(d time.Duration) {
			if d < 0 {
				d = 0
			}
			if nextWait == 0 || d < nextWait {
				nextWait = d
			}
		}
		if paceWait > 0 {
			if paceWait < 500*time.Microsecond {
				paceWait = 500 * time.Microsecond
			}
			setMinWait(paceWait)
		}
		if !c.ackDeadline.IsZero() {
			setMinWait(c.ackDeadline.Sub(now))
		}
		if !nextRTOAt.IsZero() {
			setMinWait(nextRTOAt.Sub(now))
		}
		keepWait := c.lastRecvTime.Add(arqKeepaliveIntv).Sub(now)
		if keepWait < 100*time.Millisecond {
			keepWait = 100 * time.Millisecond
		}
		setMinWait(keepWait)

		c.mu.Unlock()

		// Transmit batch outside lock.
		if len(outBatch) > 0 {
			txPtr := arqPacketPool.Get().(*[]byte)
			for _, op := range outBatch {
				raw := encodeARQPacket((*txPtr)[:0], arqPacketHeader{
					pktType:  op.pktType,
					flags:    op.flags,
					seq:      op.seq,
					cumAck:   op.ackSnap.cumAck,
					sackLow:  op.ackSnap.sackLow,
					sackHigh: op.ackSnap.sackHigh,
					advWin:   op.ackSnap.advWin,
				}, op.payload, op.sackRanges)
				if _, werr := c.rawConn.Write(raw); werr != nil {
					arqPacketPool.Put(txPtr)
					c.closeFromRemote(werr)
					return
				}
			}
			arqPacketPool.Put(txPtr)
		}

		if hasMoreReady && paceWait == 0 {
			continue
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(nextWait)

		select {
		case <-c.doneCh:
			return
		case <-c.txWakeCh:
		case <-timer.C:
		}
	}
}

func (c *visionARQConn) findOldestUnackedTimeLocked() time.Time {
	var oldest time.Time
	for seq := c.sndUna; seqLess(seq, c.sndNxt); seq++ {
		slot := &c.txSlots[seq&arqTxWinMask]
		if slot.occupied && !slot.acked && !slot.retxQueued {
			if oldest.IsZero() || slot.sentTime.Before(oldest) {
				oldest = slot.sentTime
			}
		}
	}
	return oldest
}
