package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

const maxScrollbackBytes = 256 * 1024

type wsClient struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (c *wsClient) writeBinary(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return c.conn.Write(ctx, websocket.MessageBinary, data)
}

type ptyTabInfo struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	PTYID     string `json:"pty_id"`
	Shell     string `json:"shell"`
	Cwd       string `json:"cwd"`
	Alive     bool   `json:"alive"`
	ExitCode  int    `json:"exit_code,omitempty"`
	ExitErr   string `json:"exit_err,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

type ptyTabSession struct {
	info ptyTabInfo

	mu         sync.Mutex
	node       *mesh.Node
	scrollback []byte
	clients    map[*wsClient]struct{}
	unsub      func()
}

func (s *ptyTabSession) appendOutput(data []byte) {
	if len(data) == 0 {
		return
	}
	s.mu.Lock()
	s.scrollback = append(s.scrollback, data...)
	if len(s.scrollback) > maxScrollbackBytes {
		excess := len(s.scrollback) - maxScrollbackBytes
		s.scrollback = append([]byte(nil), s.scrollback[excess:]...)
	}
	clients := make([]*wsClient, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()

	for _, c := range clients {
		if err := c.writeBinary(data); err != nil {
			s.detachClient(c)
		}
	}
}

func (s *ptyTabSession) markExited(code int, errMsg string) {
	banner := fmt.Sprintf("\r\n\x1b[90m[进程已退出 exit=%d %s]\x1b[0m\r\n", code, errMsg)
	s.mu.Lock()
	s.info.Alive = false
	s.info.ExitCode = code
	s.info.ExitErr = errMsg
	s.mu.Unlock()
	s.appendOutput([]byte(banner))
}

func (s *ptyTabSession) attachClient(c *wsClient) []byte {
	s.mu.Lock()
	s.clients[c] = struct{}{}
	replay := make([]byte, len(s.scrollback))
	copy(replay, s.scrollback)
	s.mu.Unlock()
	return replay
}

func (s *ptyTabSession) detachClient(c *wsClient) {
	s.mu.Lock()
	delete(s.clients, c)
	s.mu.Unlock()
}

type ptyManager struct {
	mu       sync.Mutex
	sessions map[string]*ptyTabSession
	order    []string
}

func newPTYManager() *ptyManager {
	return &ptyManager{
		sessions: make(map[string]*ptyTabSession),
	}
}

func (m *ptyManager) Open(ctx context.Context, node *mesh.Node, target, shell string, cols, rows int) (ptyTabInfo, error) {
	if node == nil {
		return ptyTabInfo{}, fmt.Errorf("Mesh 未连接")
	}
	if target == "" {
		return ptyTabInfo{}, fmt.Errorf("请先选择目标Agent")
	}
	if cols <= 0 {
		cols = 100
	}
	if rows <= 0 {
		rows = 30
	}
	if shell == "" {
		shell = "auto"
	}

	var resp protocol.PTYOpenResponse
	_, err := node.Call(ctx, target, protocol.MethodPTYOpen, protocol.PTYOpenRequest{
		Shell: shell,
		Cols:  cols,
		Rows:  rows,
	}, &resp)
	if err != nil {
		return ptyTabInfo{}, err
	}

	tabID := uuid.NewString()[:8]
	sess := &ptyTabSession{
		info: ptyTabInfo{
			ID:        tabID,
			Target:    target,
			PTYID:     resp.PTYID,
			Shell:     resp.Shell,
			Cwd:       resp.Cwd,
			Alive:     true,
			CreatedAt: time.Now().UnixMilli(),
		},
		node:    node,
		clients: make(map[*wsClient]struct{}),
	}
	sess.unsub = subscribeSessionEvents(node, tabID, resp.PTYID, sess)

	m.mu.Lock()
	m.sessions[tabID] = sess
	m.order = append(m.order, tabID)
	m.mu.Unlock()
	return sess.info, nil
}

func subscribeSessionEvents(node *mesh.Node, tabID, ptyID string, sess *ptyTabSession) func() {
	return node.SubscribeEvents("pty-tab:"+tabID, func(pkt mesh.Packet) {
		switch pkt.Envelope.Method {
		case protocol.EventPTYOutput:
			var ev protocol.PTYDataEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == ptyID {
				if raw, err := base64.StdEncoding.DecodeString(ev.DataBase64); err == nil {
					sess.appendOutput(raw)
				}
			}
		case protocol.EventPTYExit:
			var ev protocol.PTYExitEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == ptyID {
				sess.markExited(ev.ExitCode, ev.Error)
			}
		}
	})
}

// SyncTarget automatically discovers all live PTY sessions on target, attaches to
// any missing or reconnected sessions with full scrollback replay, and syncs state.
func (m *ptyManager) SyncTarget(ctx context.Context, node *mesh.Node, target string, cols, rows int) ([]ptyTabInfo, error) {
	if node == nil {
		return m.List(), nil
	}
	if target == "" {
		return m.List(), nil
	}
	if cols <= 0 {
		cols = 100
	}
	if rows <= 0 {
		rows = 30
	}

	var listResp protocol.PTYListResponse
	if _, err := node.Call(ctx, target, protocol.MethodPTYList, nil, &listResp); err != nil {
		return m.List(), err
	}

	remoteAlive := make(map[string]protocol.PTYSessionInfo, len(listResp.Sessions))
	for _, rs := range listResp.Sessions {
		remoteAlive[rs.PTYID] = rs
	}

	m.mu.Lock()
	existingByPTY := make(map[string]*ptyTabSession)
	for _, id := range m.order {
		s := m.sessions[id]
		if s == nil || s.info.Target != target {
			continue
		}
		existingByPTY[s.info.PTYID] = s
	}
	m.mu.Unlock()

	// Mark tabs that no longer exist on the remote host as exited.
	for ptyID, sess := range existingByPTY {
		if _, ok := remoteAlive[ptyID]; !ok {
			sess.mu.Lock()
			wasAlive := sess.info.Alive
			sess.mu.Unlock()
			if wasAlive {
				sess.markExited(0, "远端会话已关闭")
			}
		}
	}

	// Attach to newly discovered sessions or re-attach after local reconnect.
	for _, rs := range listResp.Sessions {
		if sess, ok := existingByPTY[rs.PTYID]; ok {
			sess.mu.Lock()
			sameNode := sess.node == node
			alive := sess.info.Alive
			oldUnsub := sess.unsub
			tabID := sess.info.ID
			sess.mu.Unlock()
			if sameNode && alive {
				continue
			}
			var attachResp protocol.PTYAttachResponse
			if _, err := node.Call(ctx, target, protocol.MethodPTYAttach, protocol.PTYAttachRequest{
				PTYID: rs.PTYID,
				Cols:  cols,
				Rows:  rows,
			}, &attachResp); err != nil {
				continue
			}
			if oldUnsub != nil {
				oldUnsub()
			}
			sess.mu.Lock()
			sess.node = node
			sess.info.Alive = true
			if raw, err := base64.StdEncoding.DecodeString(attachResp.ScrollbackBase64); err == nil && len(raw) > 0 {
				sess.scrollback = raw
			}
			sess.unsub = subscribeSessionEvents(node, tabID, rs.PTYID, sess)
			sess.mu.Unlock()
			continue
		}

		var attachResp protocol.PTYAttachResponse
		if _, err := node.Call(ctx, target, protocol.MethodPTYAttach, protocol.PTYAttachRequest{
			PTYID: rs.PTYID,
			Cols:  cols,
			Rows:  rows,
		}, &attachResp); err != nil {
			continue
		}
		tabID := uuid.NewString()[:8]
		replay, _ := base64.StdEncoding.DecodeString(attachResp.ScrollbackBase64)
		if len(replay) > maxScrollbackBytes {
			replay = replay[len(replay)-maxScrollbackBytes:]
		}
		sess := &ptyTabSession{
			info: ptyTabInfo{
				ID:        tabID,
				Target:    target,
				PTYID:     rs.PTYID,
				Shell:     rs.Shell,
				Cwd:       rs.Cwd,
				Alive:     true,
				CreatedAt: rs.CreatedAt,
			},
			node:       node,
			scrollback: replay,
			clients:    make(map[*wsClient]struct{}),
		}
		sess.unsub = subscribeSessionEvents(node, tabID, rs.PTYID, sess)

		m.mu.Lock()
		m.sessions[tabID] = sess
		m.order = append(m.order, tabID)
		m.mu.Unlock()
	}

	return m.List(), nil
}

func (m *ptyManager) List() []ptyTabInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ptyTabInfo, 0, len(m.order))
	for _, id := range m.order {
		if s, ok := m.sessions[id]; ok {
			s.mu.Lock()
			out = append(out, s.info)
			s.mu.Unlock()
		}
	}
	return out
}

func (m *ptyManager) Get(id string) *ptyTabSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sessions[id]
}

func (m *ptyManager) WriteInput(node *mesh.Node, id string, raw []byte) error {
	s := m.Get(id)
	if s == nil || node == nil {
		return fmt.Errorf("终端会话不存在")
	}
	return node.SendEvent(context.Background(), s.info.Target, protocol.EventPTYInput, protocol.PTYDataEvent{
		PTYID:      s.info.PTYID,
		DataBase64: base64.StdEncoding.EncodeToString(raw),
	})
}

func (m *ptyManager) Resize(node *mesh.Node, id string, cols, rows int) error {
	s := m.Get(id)
	if s == nil || node == nil || cols <= 0 || rows <= 0 {
		return nil
	}
	return node.SendEvent(context.Background(), s.info.Target, protocol.EventPTYResize, protocol.PTYResizeEvent{
		PTYID: s.info.PTYID,
		Cols:  cols,
		Rows:  rows,
	})
}

func (m *ptyManager) CloseTab(node *mesh.Node, id string) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if ok {
		delete(m.sessions, id)
		filtered := m.order[:0]
		for _, oid := range m.order {
			if oid != id {
				filtered = append(filtered, oid)
			}
		}
		m.order = filtered
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	s.mu.Lock()
	unsub := s.unsub
	s.unsub = nil
	info := s.info
	s.mu.Unlock()
	if unsub != nil {
		unsub()
	}
	if node != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var dummy map[string]any
		_, _ = node.Call(ctx, info.Target, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: info.PTYID}, &dummy)
		cancel()
	}
	s.mu.Lock()
	for c := range s.clients {
		_ = c.conn.CloseNow()
	}
	s.clients = make(map[*wsClient]struct{})
	s.mu.Unlock()
}

// DetachAll detaches local event listeners and closes local WebSockets without
// terminating remote persistent PTY daemons.
func (m *ptyManager) DetachAll() {
	m.mu.Lock()
	sessions := make([]*ptyTabSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()

	for _, s := range sessions {
		s.mu.Lock()
		unsub := s.unsub
		s.unsub = nil
		s.node = nil
		for c := range s.clients {
			_ = c.conn.CloseNow()
		}
		s.clients = make(map[*wsClient]struct{})
		s.mu.Unlock()
		if unsub != nil {
			unsub()
		}
	}
}
