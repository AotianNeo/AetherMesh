package mesh

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/desktop"
	"aethermesh/internal/protocol"
)

var desktopStreamHandshakeMagic = [4]byte{'A', 'E', 'D', 'V'}

func isDesktopStreamAddress(addr string) bool {
	return addr == protocol.DesktopStreamAddress
}

// desktopStreamConn is a virtual net.Conn served inside Mesh DialTCP("__aether_desktop_stream__")
// that streams zero-JSON, zero-Base64 AEDV binary video frames (H.264 Annex-B or raw JPEG)
// from desktop.Manager to the remote viewer and accepts 1-byte 'K' keyframe requests.
type desktopStreamConn struct {
	node       *Node
	srcRouteID string
	addr       speedtestDummyAddr

	mu        sync.Mutex
	hsBuf     []byte
	attached  bool
	attachErr error
	frameCh   <-chan []byte
	detach    func()
	curFrame  []byte
	curOff    int
	readyCh   chan struct{}
	readyOnce sync.Once
	doneCh    chan struct{}
	closed    atomic.Bool
}

func newDesktopStreamConn(n *Node, srcRouteID string) net.Conn {
	return &desktopStreamConn{
		node:       n,
		srcRouteID: srcRouteID,
		addr:       speedtestDummyAddr(protocol.DesktopStreamAddress),
		readyCh:    make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
}

func (c *desktopStreamConn) signalReady() {
	c.readyOnce.Do(func() { close(c.readyCh) })
}

func (c *desktopStreamConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	if !c.attached && c.attachErr == nil {
		c.hsBuf = append(c.hsBuf, p...)
		if len(c.hsBuf) > 256 {
			c.attachErr = errors.New("desktop stream handshake too large")
			c.mu.Unlock()
			c.signalReady()
			return 0, c.attachErr
		}
		if len(c.hsBuf) < 6 {
			c.mu.Unlock()
			return len(p), nil
		}
		if !bytes.Equal(c.hsBuf[0:4], desktopStreamHandshakeMagic[:]) || c.hsBuf[4] != 1 {
			c.attachErr = errors.New("invalid AEDV desktop stream handshake")
			c.mu.Unlock()
			c.signalReady()
			return 0, c.attachErr
		}
		sidLen := int(c.hsBuf[5])
		if sidLen == 0 || sidLen > 64 {
			c.attachErr = errors.New("invalid desktop session_id length")
			c.mu.Unlock()
			c.signalReady()
			return 0, c.attachErr
		}
		if len(c.hsBuf) < 6+sidLen {
			c.mu.Unlock()
			return len(p), nil
		}
		sid := string(c.hsBuf[6 : 6+sidLen])
		rest := append([]byte(nil), c.hsBuf[6+sidLen:]...)
		c.hsBuf = nil

		if c.node == nil || c.node.desktopMgr == nil {
			c.attachErr = errors.New("desktop manager unavailable")
			c.mu.Unlock()
			c.signalReady()
			return 0, c.attachErr
		}
		ch, detach, err := c.node.desktopMgr.SubscribeBinary(c.srcRouteID, sid)
		if err != nil {
			c.attachErr = err
			c.mu.Unlock()
			c.signalReady()
			return 0, err
		}
		c.frameCh = ch
		c.detach = detach
		c.attached = true
		c.mu.Unlock()
		c.signalReady()

		if bytes.IndexByte(rest, protocol.DesktopCtrlRequestKeyframe) >= 0 {
			c.node.desktopMgr.RequestKeyframe()
		}
		return len(p), nil
	}
	err := c.attachErr
	attached := c.attached
	c.mu.Unlock()

	if err != nil {
		return 0, err
	}
	if attached && bytes.IndexByte(p, protocol.DesktopCtrlRequestKeyframe) >= 0 && c.node != nil && c.node.desktopMgr != nil {
		c.node.desktopMgr.RequestKeyframe()
	}
	return len(p), nil
}

func (c *desktopStreamConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	select {
	case <-c.readyCh:
	case <-c.doneCh:
		return 0, io.EOF
	}

	c.mu.Lock()
	if c.attachErr != nil {
		err := c.attachErr
		c.mu.Unlock()
		return 0, err
	}
	ch := c.frameCh
	if c.curOff < len(c.curFrame) {
		n := copy(p, c.curFrame[c.curOff:])
		c.curOff += n
		if c.curOff >= len(c.curFrame) {
			c.curFrame = nil
			c.curOff = 0
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	if ch == nil {
		return 0, io.EOF
	}
	select {
	case <-c.doneCh:
		return 0, io.EOF
	case frame, ok := <-ch:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, frame)
		if n < len(frame) {
			c.mu.Lock()
			c.curFrame = frame
			c.curOff = n
			c.mu.Unlock()
		}
		return n, nil
	}
}

func (c *desktopStreamConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(c.doneCh)
	c.signalReady()
	c.mu.Lock()
	detach := c.detach
	c.detach = nil
	c.curFrame = nil
	c.mu.Unlock()
	if detach != nil {
		detach()
	}
	return nil
}

func (c *desktopStreamConn) LocalAddr() net.Addr                { return c.addr }
func (c *desktopStreamConn) RemoteAddr() net.Addr               { return c.addr }
func (c *desktopStreamConn) SetDeadline(_ time.Time) error      { return nil }
func (c *desktopStreamConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *desktopStreamConn) SetWriteDeadline(_ time.Time) error { return nil }

// DesktopBinaryStreamClient wraps a zero-JSON AEDV binary video stream over Mesh DialTCP.
type DesktopBinaryStreamClient struct {
	stream io.ReadWriteCloser
	br     *bufio.Reader
	wmu    sync.Mutex
	closed atomic.Bool
}

// OpenDesktopBinaryStream opens __aether_desktop_stream__ to targetNode and attaches to sessionID.
func OpenDesktopBinaryStream(
	ctx context.Context,
	dial func(ctx context.Context, targetNode, addr string) (io.ReadWriteCloser, error),
	targetNode, sessionID string,
) (*DesktopBinaryStreamClient, error) {
	if dial == nil {
		return nil, errors.New("dial function unavailable")
	}
	if len(sessionID) == 0 || len(sessionID) > 64 {
		return nil, errors.New("invalid desktop session_id")
	}
	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	st, err := dial(dialCtx, targetNode, protocol.DesktopStreamAddress)
	cancel()
	if err != nil {
		return nil, err
	}
	hs := make([]byte, 6+len(sessionID))
	copy(hs[0:4], desktopStreamHandshakeMagic[:])
	hs[4] = 1
	hs[5] = byte(len(sessionID))
	copy(hs[6:], sessionID)
	if _, err := st.Write(hs); err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("desktop stream handshake write: %w", err)
	}
	return &DesktopBinaryStreamClient{
		stream: st,
		br:     bufio.NewReaderSize(st, 256*1024),
	}, nil
}

// ReadFrame returns the next complete AEDV binary packet (26-byte header + raw payload).
func (c *DesktopBinaryStreamClient) ReadFrame() (raw []byte, isKey bool, err error) {
	var hdr [protocol.DesktopStreamHeaderSize]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return nil, false, err
	}
	_, keyframe, _, _, _, _, payloadLen, err := desktop.DecodeBinaryFrameHeader(hdr[:])
	if err != nil {
		return nil, false, err
	}
	buf := make([]byte, protocol.DesktopStreamHeaderSize+int(payloadLen))
	copy(buf[:protocol.DesktopStreamHeaderSize], hdr[:])
	if _, err := io.ReadFull(c.br, buf[protocol.DesktopStreamHeaderSize:]); err != nil {
		return nil, false, err
	}
	return buf, keyframe, nil
}

// RequestKeyframe sends a 1-byte 'K' command to trigger an instant IDR keyframe on the remote encoder.
func (c *DesktopBinaryStreamClient) RequestKeyframe() {
	if c.closed.Load() {
		return
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed.Load() || c.stream == nil {
		return
	}
	_, _ = c.stream.Write([]byte{protocol.DesktopCtrlRequestKeyframe})
}

// Close tears down the underlying Mesh binary video stream.
func (c *DesktopBinaryStreamClient) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.stream != nil {
		return c.stream.Close()
	}
	return nil
}
