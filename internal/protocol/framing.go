package protocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const (
	frameHeaderSize     = 16
	maxChunkPayload     = 16 * 1024 // 16KB per SCTP message for reliable cross-NAT WebRTC delivery
	maxFragments        = 4096      // up to 64 MiB at 16KB/chunk
	maxInflightMessages = 64
	maxPendingEvents    = 128
	maxReassembledBytes = 64 << 20
	reassemblyTimeout   = 30 * time.Second
)

// TransportSendFunc sends a single binary frame over the underlying DataChannel.
type TransportSendFunc func(data []byte) error

// RequestHandler handles an incoming RPC request envelope and returns a response envelope.
type RequestHandler func(ctx context.Context, req Envelope) Envelope

type reassembly struct {
	total      uint32
	received   uint32
	totalBytes int
	createdAt  time.Time
	chunks     [][]byte
}

// RPCChannel multiplexes concurrent JSON-RPC requests/responses with transparent
// chunking and reassembly over a WebRTC DataChannel.
type RPCChannel struct {
	sendFn TransportSendFunc
	sendMu sync.Mutex
	msgSeq atomic.Uint32

	asmMu   sync.Mutex
	pending map[uint32]*reassembly

	callMu sync.Mutex
	calls  map[string]chan Envelope

	handler        RequestHandler
	reqCtx         context.Context
	reqCancel      context.CancelFunc
	eventMu        sync.RWMutex
	eventHandler   func(Envelope)
	flushingEvents bool
	pendingEvents  []Envelope

	binaryMu       sync.RWMutex
	binaryHandler  func([]byte)
	flushingBinary bool
	pendingBinary  [][]byte
	maxDirectFrame atomic.Int32

	closed  atomic.Bool
	closeCh chan struct{}
}

// SetEventHandler registers a callback for incoming one-way event frames (e.g. PTY streams).
// Any early events received before a handler was registered (up to maxPendingEvents) are flushed in FIFO order.
func (c *RPCChannel) SetEventHandler(fn func(Envelope)) {
	c.eventMu.Lock()
	c.eventHandler = fn
	if fn == nil || c.flushingEvents {
		c.eventMu.Unlock()
		return
	}
	c.flushingEvents = true
	for {
		if c.closed.Load() || c.eventHandler == nil || len(c.pendingEvents) == 0 {
			c.flushingEvents = false
			c.eventMu.Unlock()
			return
		}
		queued := c.pendingEvents
		c.pendingEvents = nil
		c.eventMu.Unlock()
		for _, ev := range queued {
			if c.closed.Load() {
				break
			}
			c.eventMu.RLock()
			eh := c.eventHandler
			c.eventMu.RUnlock()
			if eh == nil {
				break
			}
			eh(ev)
		}
		c.eventMu.Lock()
	}
}

// SetBinaryHandler registers a callback for incoming compact binary Mesh data frames (0xAE 0x01).
// Any early binary frames received before a handler was registered (up to maxPendingEvents) are flushed in FIFO order.
func (c *RPCChannel) SetBinaryHandler(fn func([]byte)) {
	c.binaryMu.Lock()
	c.binaryHandler = fn
	if fn == nil || c.flushingBinary {
		c.binaryMu.Unlock()
		return
	}
	c.flushingBinary = true
	for {
		if c.closed.Load() || c.binaryHandler == nil || len(c.pendingBinary) == 0 {
			c.flushingBinary = false
			c.binaryMu.Unlock()
			return
		}
		queued := c.pendingBinary
		c.pendingBinary = nil
		c.binaryMu.Unlock()
		for _, b := range queued {
			if c.closed.Load() {
				break
			}
			c.binaryMu.RLock()
			bh := c.binaryHandler
			c.binaryMu.RUnlock()
			if bh == nil {
				break
			}
			bh(b)
		}
		c.binaryMu.Lock()
	}
}

// SetMaxDirectFrame sets the maximum binary payload size transmitted directly without
// 16-byte chunk headers (e.g. 16 MiB on FrameConn transports; 16 KiB default on WebRTC).
func (c *RPCChannel) SetMaxDirectFrame(limit int) {
	if limit <= 0 {
		limit = maxChunkPayload
	}
	if limit > maxReassembledBytes {
		limit = maxReassembledBytes
	}
	c.maxDirectFrame.Store(int32(limit))
}

// SendBinary sends a compact binary Mesh data frame (starting with 0xAE 0x01).
func (c *RPCChannel) SendBinary(data []byte) error {
	if c.closed.Load() {
		return errors.New("rpc channel is closed")
	}
	if !IsBinaryFrame(data) {
		return errors.New("binary frame must start with 0xAE 0x01 magic")
	}
	limit := int(c.maxDirectFrame.Load())
	if limit <= 0 {
		limit = maxChunkPayload
	}
	if len(data) <= limit {
		c.sendMu.Lock()
		err := c.sendFn(data)
		c.sendMu.Unlock()
		return err
	}
	return c.sendChunkedPayload(data)
}

// SendEvent sends a one-way event frame without waiting for a response.
func (c *RPCChannel) SendEvent(method string, params any) error {
	if c.closed.Load() {
		return errors.New("rpc channel is closed")
	}
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal event params: %w", err)
		}
		rawParams = b
	}
	return c.sendEnvelope(Envelope{
		Type:   "event",
		Method: method,
		Params: rawParams,
	})
}

// NewRPCChannel creates a new multiplexed RPC channel.
func NewRPCChannel(sendFn TransportSendFunc, handler RequestHandler) *RPCChannel {
	reqCtx, reqCancel := context.WithCancel(context.Background())
	c := &RPCChannel{
		sendFn:    sendFn,
		pending:   make(map[uint32]*reassembly),
		calls:     make(map[string]chan Envelope),
		handler:   handler,
		reqCtx:    reqCtx,
		reqCancel: reqCancel,
		closeCh:   make(chan struct{}),
	}
	c.maxDirectFrame.Store(maxChunkPayload)
	return c
}

// Close marks the channel closed and unblocks all pending RPC calls.
func (c *RPCChannel) Close() {
	if c.closed.Swap(true) {
		return
	}
	if c.reqCancel != nil {
		c.reqCancel()
	}
	close(c.closeCh)
	c.callMu.Lock()
	for id, ch := range c.calls {
		close(ch)
		delete(c.calls, id)
	}
	c.callMu.Unlock()
	c.asmMu.Lock()
	clear(c.pending)
	c.asmMu.Unlock()
	c.eventMu.Lock()
	c.pendingEvents = nil
	c.eventMu.Unlock()
	c.binaryMu.Lock()
	c.pendingBinary = nil
	c.binaryMu.Unlock()
}

// OnFrame ingests a raw frame received from the underlying transport or WebRTC DataChannel.
// Frames starting with 0xAE 0x01 take the zero-Base64 compact binary path; frames starting
// with '{' or standard 16-byte chunk headers follow the JSON RPC/Event channel (or chunked binary).
func (c *RPCChannel) OnFrame(frame []byte) {
	if len(frame) == 0 || c.closed.Load() {
		return
	}
	if IsBinaryFrame(frame) {
		c.dispatchBinary(frame)
		return
	}
	if frame[0] == '{' {
		c.dispatchJSON(frame)
		return
	}
	if len(frame) < frameHeaderSize {
		return
	}
	msgID := binary.BigEndian.Uint32(frame[0:4])
	seq := binary.BigEndian.Uint32(frame[4:8])
	total := binary.BigEndian.Uint32(frame[8:12])
	if total == 0 || total > maxFragments || seq >= total {
		return
	}
	payloadLen := len(frame) - frameHeaderSize
	if payloadLen > maxReassembledBytes {
		return
	}
	payload := make([]byte, payloadLen)
	copy(payload, frame[frameHeaderSize:])

	var complete []byte
	if total == 1 {
		complete = payload
	} else {
		now := time.Now()
		c.asmMu.Lock()
		for id, entry := range c.pending {
			if now.Sub(entry.createdAt) > reassemblyTimeout {
				delete(c.pending, id)
			}
		}
		r, ok := c.pending[msgID]
		if !ok {
			if len(c.pending) >= maxInflightMessages {
				c.asmMu.Unlock()
				return
			}
			r = &reassembly{
				total:     total,
				createdAt: now,
				chunks:    make([][]byte, total),
			}
			c.pending[msgID] = r
		} else if r.total != total || int(seq) >= len(r.chunks) {
			// Reject inconsistent fragment total for the same msgID (prevents OOB panic).
			delete(c.pending, msgID)
			c.asmMu.Unlock()
			return
		}
		if r.chunks[seq] == nil {
			if r.totalBytes+len(payload) > maxReassembledBytes {
				delete(c.pending, msgID)
				c.asmMu.Unlock()
				return
			}
			r.chunks[seq] = payload
			r.totalBytes += len(payload)
			r.received++
		}
		if r.received == r.total {
			complete = make([]byte, 0, r.totalBytes)
			for _, ch := range r.chunks {
				complete = append(complete, ch...)
			}
			delete(c.pending, msgID)
		}
		c.asmMu.Unlock()
	}

	if complete == nil {
		return
	}
	if IsBinaryFrame(complete) {
		c.dispatchBinary(complete)
		return
	}
	c.dispatchJSON(complete)
}

func (c *RPCChannel) dispatchBinary(frame []byte) {
	if c.closed.Load() {
		return
	}
	c.binaryMu.RLock()
	bh := c.binaryHandler
	flushing := c.flushingBinary
	c.binaryMu.RUnlock()
	if bh != nil && !flushing {
		bh(frame)
		return
	}
	c.binaryMu.Lock()
	bh = c.binaryHandler
	if bh == nil || c.flushingBinary {
		if !c.closed.Load() && len(c.pendingBinary) < maxPendingEvents {
			cp := make([]byte, len(frame))
			copy(cp, frame)
			c.pendingBinary = append(c.pendingBinary, cp)
		}
		c.binaryMu.Unlock()
		return
	}
	c.binaryMu.Unlock()
	bh(frame)
}

func (c *RPCChannel) dispatchJSON(complete []byte) {
	if c.closed.Load() {
		return
	}
	var env Envelope
	if err := json.Unmarshal(complete, &env); err != nil {
		return
	}

	switch env.Type {
	case "resp":
		c.callMu.Lock()
		ch, ok := c.calls[env.ID]
		if ok {
			delete(c.calls, env.ID)
		}
		c.callMu.Unlock()
		if ok {
			ch <- env
		}
	case "req":
		if c.handler == nil || c.closed.Load() {
			return
		}
		reqCtx := c.reqCtx
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		go func(req Envelope) {
			resp := c.handler(reqCtx, req)
			if c.closed.Load() {
				return
			}
			resp.ID = req.ID
			resp.Type = "resp"
			_ = c.sendEnvelope(resp)
		}(env)
	case "event":
		c.eventMu.RLock()
		eh := c.eventHandler
		flushing := c.flushingEvents
		c.eventMu.RUnlock()
		if eh != nil && !flushing {
			eh(env)
			return
		}
		c.eventMu.Lock()
		eh = c.eventHandler
		if eh == nil || c.flushingEvents {
			if !c.closed.Load() && len(c.pendingEvents) < maxPendingEvents {
				c.pendingEvents = append(c.pendingEvents, env)
			}
			c.eventMu.Unlock()
			return
		}
		c.eventMu.Unlock()
		eh(env)
	}
}

// Call invokes a remote RPC method and waits for its response.
func (c *RPCChannel) Call(ctx context.Context, method string, params any, out any) error {
	if c.closed.Load() {
		return errors.New("rpc channel is closed")
	}
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}

	id := uuid.NewString()
	respCh := make(chan Envelope, 1)

	c.callMu.Lock()
	if c.closed.Load() {
		c.callMu.Unlock()
		return errors.New("rpc channel is closed")
	}
	c.calls[id] = respCh
	c.callMu.Unlock()

	req := Envelope{
		ID:     id,
		Type:   "req",
		Method: method,
		Params: rawParams,
	}
	if err := c.sendEnvelope(req); err != nil {
		c.callMu.Lock()
		delete(c.calls, id)
		c.callMu.Unlock()
		return fmt.Errorf("send rpc %s: %w", method, err)
	}

	select {
	case <-ctx.Done():
		c.callMu.Lock()
		delete(c.calls, id)
		c.callMu.Unlock()
		return ctx.Err()
	case <-c.closeCh:
		return errors.New("p2p connection closed while waiting for response")
	case resp, ok := <-respCh:
		if !ok {
			return errors.New("p2p connection closed while waiting for response")
		}
		if resp.Error != "" {
			return errors.New(resp.Error)
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("unmarshal result: %w", err)
			}
		}
		return nil
	}
}

func (c *RPCChannel) nextMsgID() uint32 {
	for {
		id := c.msgSeq.Add(1)
		if id == 0 {
			continue
		}
		top := byte(id >> 24)
		// Avoid colliding with first-byte unframed dispatch (0xAE binary magic or '{' JSON).
		if top == BinaryMagic0 || top == '{' {
			c.msgSeq.Add(1 << 24)
			continue
		}
		return id
	}
}

func (c *RPCChannel) sendEnvelope(env Envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return c.sendChunkedPayload(data)
}

func (c *RPCChannel) sendChunkedPayload(data []byte) error {
	if len(data) > maxReassembledBytes {
		return fmt.Errorf("rpc payload size %d exceeds max %d bytes", len(data), maxReassembledBytes)
	}
	msgID := c.nextMsgID()
	total := uint32((len(data) + maxChunkPayload - 1) / maxChunkPayload)
	if total == 0 {
		total = 1
	}

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	for seq := uint32(0); seq < total; seq++ {
		if c.closed.Load() {
			return errors.New("rpc channel is closed")
		}
		start := int(seq) * maxChunkPayload
		end := start + maxChunkPayload
		if end > len(data) {
			end = len(data)
		}
		frame := make([]byte, frameHeaderSize+(end-start))
		binary.BigEndian.PutUint32(frame[0:4], msgID)
		binary.BigEndian.PutUint32(frame[4:8], seq)
		binary.BigEndian.PutUint32(frame[8:12], total)
		binary.BigEndian.PutUint32(frame[12:16], 0)
		copy(frame[frameHeaderSize:], data[start:end])
		if err := c.sendFn(frame); err != nil {
			return err
		}
	}
	return nil
}
