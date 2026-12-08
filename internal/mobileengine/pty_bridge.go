package mobileengine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
	"github.com/google/uuid"
)

const mobilePTYScrollbackLimit = 256 * 1024

type mobilePTYSession struct {
	id         string
	target     string // "local" or remote node_id
	local      bool
	ptyID      string
	shell      string
	cwd        string
	alive      bool
	exitCode   int
	exitErr    string
	node       *mesh.Node
	unsub      func()
	mu         sync.Mutex
	buf        []byte
	baseOffset int64
	totalBytes int64
}

func (s *mobilePTYSession) appendData(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	s.mu.Lock()
	s.buf = append(s.buf, chunk...)
	s.totalBytes += int64(len(chunk))
	if len(s.buf) > mobilePTYScrollbackLimit {
		excess := len(s.buf) - mobilePTYScrollbackLimit
		s.buf = append([]byte(nil), s.buf[excess:]...)
		s.baseOffset += int64(excess)
	}
	s.mu.Unlock()
}

func (s *mobilePTYSession) markExited(code int, errMsg string) {
	s.mu.Lock()
	s.alive = false
	s.exitCode = code
	s.exitErr = errMsg
	s.mu.Unlock()
}

func (s *mobilePTYSession) snapshotSince(offset int64) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset < s.baseOffset {
		offset = s.baseOffset
	}
	if offset > s.totalBytes {
		offset = s.totalBytes
	}
	startIdx := int(offset - s.baseOffset)
	var chunk []byte
	if startIdx >= 0 && startIdx < len(s.buf) {
		chunk = append([]byte(nil), s.buf[startIdx:]...)
	}
	return map[string]any{
		"ok":          true,
		"session_id":  s.id,
		"target":      s.target,
		"pty_id":      s.ptyID,
		"shell":       s.shell,
		"cwd":         s.cwd,
		"alive":       s.alive,
		"exit_code":   s.exitCode,
		"exit_err":    s.exitErr,
		"next_offset": s.totalBytes,
		"data_b64":    base64.StdEncoding.EncodeToString(chunk),
	}
}

type mobilePTYBridge struct {
	mu           sync.Mutex
	localSup     *executor.PTYSupervisor
	sessions     map[string]*mobilePTYSession
	byLocal      map[string]*mobilePTYSession
	pendingLocal map[string][]byte
}

func newMobilePTYBridge(dataDir string) *mobilePTYBridge {
	b := &mobilePTYBridge{
		sessions:     make(map[string]*mobilePTYSession),
		byLocal:      make(map[string]*mobilePTYSession),
		pendingLocal: make(map[string][]byte),
	}
	exe, _ := os.Executable()
	metaDir := filepath.Join(dataDir, "pty-sessions")
	b.localSup = executor.NewPTYSupervisorWithDir(
		metaDir,
		exe,
		func(_ []string, ptyID, dataB64 string) {
			raw, err := base64.StdEncoding.DecodeString(dataB64)
			if err != nil || len(raw) == 0 {
				return
			}
			b.mu.Lock()
			sess := b.byLocal[ptyID]
			if sess == nil {
				cur := append(b.pendingLocal[ptyID], raw...)
				if len(cur) > mobilePTYScrollbackLimit {
					cur = cur[len(cur)-mobilePTYScrollbackLimit:]
				}
				b.pendingLocal[ptyID] = cur
			}
			b.mu.Unlock()
			if sess != nil {
				sess.appendData(raw)
			}
		},
		func(_ []string, ptyID string, exitCode int, errMsg string) {
			b.mu.Lock()
			sess := b.byLocal[ptyID]
			b.mu.Unlock()
			if sess != nil {
				sess.markExited(exitCode, errMsg)
			}
		},
	)
	return b
}

func (b *mobilePTYBridge) Open(ctx context.Context, node *mesh.Node, target, shell string, cols, rows int) (map[string]any, error) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	t := strings.TrimSpace(target)
	if t == "" || strings.EqualFold(t, "local") || (node != nil && t == node.NodeID()) {
		resp, err := b.localSup.Open("mobile-local", protocol.PTYOpenRequest{
			Shell: shell,
			Cols:  cols,
			Rows:  rows,
		})
		if err != nil {
			return nil, err
		}
		sess := &mobilePTYSession{
			id:     uuid.NewString()[:8],
			target: "local",
			local:  true,
			ptyID:  resp.PTYID,
			shell:  resp.Shell,
			cwd:    resp.Cwd,
			alive:  true,
		}
		b.mu.Lock()
		if pre, ok := b.pendingLocal[resp.PTYID]; ok && len(pre) > 0 {
			sess.appendData(pre)
			delete(b.pendingLocal, resp.PTYID)
		}
		b.sessions[sess.id] = sess
		b.byLocal[resp.PTYID] = sess
		b.mu.Unlock()
		return sess.snapshotSince(0), nil
	}

	if node == nil {
		return nil, fmt.Errorf("Mesh 尚未连接，无法打开远端终端")
	}
	var resp protocol.PTYOpenResponse
	_, err := node.Call(ctx, t, protocol.MethodPTYOpen, protocol.PTYOpenRequest{
		Shell: shell,
		Cols:  cols,
		Rows:  rows,
	}, &resp)
	if err != nil {
		return nil, err
	}
	sess := &mobilePTYSession{
		id:     uuid.NewString()[:8],
		target: t,
		local:  false,
		ptyID:  resp.PTYID,
		shell:  resp.Shell,
		cwd:    resp.Cwd,
		alive:  true,
		node:   node,
	}
	sess.unsub = node.SubscribeEvents("mobile-pty:"+sess.id, func(pkt mesh.Packet) {
		switch pkt.Envelope.Method {
		case protocol.EventPTYOutput:
			var ev protocol.PTYDataEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == sess.ptyID {
				if raw, derr := base64.StdEncoding.DecodeString(ev.DataBase64); derr == nil {
					sess.appendData(raw)
				}
			}
		case protocol.EventPTYExit:
			var ev protocol.PTYExitEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == sess.ptyID {
				sess.markExited(ev.ExitCode, ev.Error)
			}
		}
	})

	b.mu.Lock()
	b.sessions[sess.id] = sess
	b.mu.Unlock()
	return sess.snapshotSince(0), nil
}

func (b *mobilePTYBridge) Poll(sessionID string, offset int64) (map[string]any, error) {
	b.mu.Lock()
	sess := b.sessions[sessionID]
	b.mu.Unlock()
	if sess == nil {
		return nil, fmt.Errorf("终端会话不存在")
	}
	return sess.snapshotSince(offset), nil
}

func (b *mobilePTYBridge) WriteInput(sessionID, dataB64 string) error {
	b.mu.Lock()
	sess := b.sessions[sessionID]
	b.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("终端会话不存在")
	}
	if sess.local {
		return b.localSup.WriteInput(sess.ptyID, "mobile-local", dataB64)
	}
	if sess.node == nil {
		return fmt.Errorf("Mesh 连接已断开")
	}
	return sess.node.SendEvent(context.Background(), sess.target, protocol.EventPTYInput, protocol.PTYDataEvent{
		PTYID:      sess.ptyID,
		DataBase64: dataB64,
	})
}

func (b *mobilePTYBridge) Resize(sessionID string, cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	b.mu.Lock()
	sess := b.sessions[sessionID]
	b.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("终端会话不存在")
	}
	if sess.local {
		return b.localSup.ResizeFor(sess.ptyID, "mobile-local", cols, rows)
	}
	if sess.node == nil {
		return nil
	}
	return sess.node.SendEvent(context.Background(), sess.target, protocol.EventPTYResize, protocol.PTYResizeEvent{
		PTYID: sess.ptyID,
		Cols:  cols,
		Rows:  rows,
	})
}

func (b *mobilePTYBridge) CloseSession(sessionID string) {
	b.mu.Lock()
	sess, ok := b.sessions[sessionID]
	if ok {
		delete(b.sessions, sessionID)
		if sess.local {
			delete(b.byLocal, sess.ptyID)
		}
	}
	b.mu.Unlock()
	if !ok {
		return
	}
	if sess.local {
		_ = b.localSup.CloseFor(sess.ptyID, "mobile-local")
		return
	}
	sess.mu.Lock()
	unsub := sess.unsub
	sess.unsub = nil
	sess.mu.Unlock()
	if unsub != nil {
		unsub()
	}
	if sess.node != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		var dummy map[string]any
		_, _ = sess.node.Call(ctx, sess.target, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: sess.ptyID}, &dummy)
		cancel()
	}
}

func (b *mobilePTYBridge) CloseAll() {
	b.mu.Lock()
	ids := make([]string, 0, len(b.sessions))
	for id := range b.sessions {
		ids = append(ids, id)
	}
	b.mu.Unlock()
	for _, id := range ids {
		b.CloseSession(id)
	}
	if b.localSup != nil {
		b.localSup.DetachAll()
	}
}
