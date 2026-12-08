package tunnel

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"aethermesh/internal/protocol"
	"github.com/google/uuid"
)

type managedTCPConn struct {
	conn     net.Conn
	writeMu  sync.Mutex
	reorder  *ReorderBuffer
	gapTimer *time.Timer
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// TCPManager manages multiplexed remote TCP connections opened on the Host for
// SSH-style port forwarding (-L) and SOCKS5/HTTP agenting (-D).
type TCPManager struct {
	mu      sync.Mutex
	conns   map[string]*managedTCPConn
	onData  func(streamID string, seq uint64, data []byte)
	onClose func(streamID string, finalSeq uint64, errMsg string)
}

func NewTCPManager(onData func(string, uint64, []byte), onClose func(string, uint64, string)) *TCPManager {
	return &TCPManager{
		conns:   make(map[string]*managedTCPConn),
		onData:  onData,
		onClose: onClose,
	}
}

func (m *TCPManager) Dial(req protocol.TCPDialRequest) (protocol.TCPDialResponse, error) {
	if req.Address == "" {
		return protocol.TCPDialResponse{}, fmt.Errorf("address is required")
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := net.DialTimeout("tcp", req.Address, timeout)
	if err != nil {
		return protocol.TCPDialResponse{}, fmt.Errorf("remote dial %s: %w", req.Address, err)
	}

	id := uuid.NewString()[:12]
	m.mu.Lock()
	m.conns[id] = &managedTCPConn{
		conn:    conn,
		reorder: NewReorderBuffer(),
	}
	m.mu.Unlock()

	go m.pumpRead(id, conn)

	return protocol.TCPDialResponse{
		StreamID:   id,
		RemoteAddr: conn.RemoteAddr().String(),
	}, nil
}

func (m *TCPManager) pumpRead(id string, conn net.Conn) {
	buf := make([]byte, 12*1024)
	var closeErr string
	var seq uint64
	for {
		n, err := conn.Read(buf)
		if n > 0 && m.onData != nil {
			seq++
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			m.onData(id, seq, chunk)
		}
		if err != nil {
			closeErr = err.Error()
			break
		}
	}
	m.Close(id)
	if m.onClose != nil {
		m.onClose(id, seq, closeErr)
	}
}

func (m *TCPManager) Write(streamID, dataB64 string) error {
	return m.WriteSeq(streamID, 0, dataB64)
}

func (m *TCPManager) WriteSeq(streamID string, seq uint64, dataB64 string) error {
	raw, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		return err
	}
	m.mu.Lock()
	mc, ok := m.conns[streamID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("tcp stream %s not found", streamID)
	}
	mc.writeMu.Lock()
	chunks, err := mc.reorder.Push(seq, raw)
	if err != nil {
		if mc.gapTimer != nil {
			mc.gapTimer.Stop()
			mc.gapTimer = nil
		}
		mc.writeMu.Unlock()
		m.Close(streamID)
		return err
	}
	if mc.reorder.HasPending() {
		wait := mc.reorder.gapTimeout + 50*time.Millisecond
		if mc.gapTimer == nil {
			mc.gapTimer = time.AfterFunc(wait, func() {
				m.checkStreamGapTimeout(streamID, mc)
			})
		} else {
			mc.gapTimer.Reset(wait)
		}
	} else if mc.gapTimer != nil {
		mc.gapTimer.Stop()
		mc.gapTimer = nil
	}
	for _, ch := range chunks {
		if werr := writeFull(mc.conn, ch); werr != nil {
			if mc.gapTimer != nil {
				mc.gapTimer.Stop()
				mc.gapTimer = nil
			}
			mc.writeMu.Unlock()
			m.Close(streamID)
			return werr
		}
	}
	mc.writeMu.Unlock()
	return nil
}

func (m *TCPManager) checkStreamGapTimeout(streamID string, mc *managedTCPConn) {
	mc.writeMu.Lock()
	err := mc.reorder.CheckGapTimeout()
	if err == nil && mc.reorder.HasPending() {
		rem := mc.reorder.gapTimeout - mc.reorder.now().Sub(mc.reorder.gapStart) + 25*time.Millisecond
		if rem < 25*time.Millisecond {
			rem = 25 * time.Millisecond
		}
		if mc.gapTimer != nil {
			mc.gapTimer.Reset(rem)
		}
		mc.writeMu.Unlock()
		return
	}
	if mc.gapTimer != nil {
		mc.gapTimer.Stop()
		mc.gapTimer = nil
	}
	mc.writeMu.Unlock()
	if err != nil {
		m.Close(streamID)
	}
}

func (m *TCPManager) Close(streamID string) {
	m.mu.Lock()
	mc, ok := m.conns[streamID]
	if ok {
		delete(m.conns, streamID)
	}
	m.mu.Unlock()
	if ok {
		mc.writeMu.Lock()
		if mc.gapTimer != nil {
			mc.gapTimer.Stop()
			mc.gapTimer = nil
		}
		mc.writeMu.Unlock()
		_ = mc.conn.Close()
	}
}

func (m *TCPManager) CloseAll() {
	m.mu.Lock()
	all := make([]*managedTCPConn, 0, len(m.conns))
	for id, mc := range m.conns {
		all = append(all, mc)
		delete(m.conns, id)
	}
	m.mu.Unlock()
	for _, mc := range all {
		mc.writeMu.Lock()
		if mc.gapTimer != nil {
			mc.gapTimer.Stop()
			mc.gapTimer = nil
		}
		mc.writeMu.Unlock()
		_ = mc.conn.Close()
	}
}
