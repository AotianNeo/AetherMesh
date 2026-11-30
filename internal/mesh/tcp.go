package mesh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/protocol"
	"aethermesh/internal/tunnel"
)

// DialTCP opens a multiplexed remote TCP connection on dstNodeID across 1..N Mesh hops.
// When multiple disjoint relay paths exist, chunks are striped concurrently across relays
// and reassembled in-order via ReorderBuffer.
func (n *Node) DialTCP(ctx context.Context, dstNodeID, targetAddr string) (io.ReadWriteCloser, error) {
	var resp protocol.TCPDialResponse
	_, err := n.Call(ctx, dstNodeID, protocol.MethodTCPDial, protocol.TCPDialRequest{
		Address:    targetAddr,
		TimeoutSec: 15,
	}, &resp)
	if err != nil {
		return nil, err
	}

	s := &meshTCPStream{
		node:      n,
		dstNode:   dstNodeID,
		streamID:  resp.StreamID,
		rxReorder: tunnel.NewReorderBuffer(),
		notifyCh:  make(chan struct{}, 1),
	}

	subKey := "tcp:" + resp.StreamID
	unsub := n.SubscribeEvents(subKey, func(pkt Packet) {
		switch pkt.Envelope.Method {
		case protocol.EventTCPData:
			var ev protocol.TCPDataEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.StreamID == resp.StreamID {
				if raw, err := base64.StdEncoding.DecodeString(ev.DataBase64); err == nil && len(raw) > 0 {
					s.pushSeqData(ev.Seq, raw)
				}
			}
		case protocol.EventTCPClose:
			var ev protocol.TCPCloseEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.StreamID == resp.StreamID {
				s.handleRemoteClose(ev.FinalSeq, ev.Error)
			}
		}
	})
	s.unsub = unsub
	return s, nil
}

type meshTCPStream struct {
	node     *Node
	dstNode  string
	streamID string
	unsub    func()

	txSeq atomic.Uint64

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
	s.mu.Lock()
	if !s.closed {
		chunks, err := s.rxReorder.Push(seq, data)
		if err != nil {
			s.finalizeCloseLocked(err.Error())
		} else {
			for _, ch := range chunks {
				_, _ = s.buf.Write(ch)
			}
			if s.pendingClose && s.rxReorder.IsComplete() {
				s.finalizeCloseLocked(s.pendingCloseErr)
			}
		}
	}
	s.mu.Unlock()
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

	time.AfterFunc(3*time.Second, func() {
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
	const maxChunk = 10 * 1024
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		seq := s.txSeq.Add(1)
		if err := s.node.SendEventStriped(s.node.ctx, s.dstNode, protocol.EventTCPData, protocol.TCPDataEvent{
			StreamID:   s.streamID,
			Seq:        seq,
			DataBase64: base64.StdEncoding.EncodeToString(chunk),
		}, seq); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *meshTCPStream) Close() error {
	s.markClosed("EOF")
	if s.unsub != nil {
		s.unsub()
		s.unsub = nil
	}
	_ = s.node.SendEvent(s.node.ctx, s.dstNode, protocol.EventTCPClose, protocol.TCPCloseEvent{
		StreamID: s.streamID,
		FinalSeq: s.txSeq.Load(),
	})
	return nil
}
