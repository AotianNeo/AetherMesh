//go:build !cloudflare

package executor

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
	"aethermesh/internal/protocol"
)

// PTYHandle abstracts a platform pseudo-terminal (Windows ConPTY or Unix PTY).
type PTYHandle interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Wait(ctx context.Context) (int, error)
}

type ptyInstance struct {
	id     string
	handle PTYHandle
	cancel context.CancelFunc
	once   sync.Once
}

func (p *ptyInstance) close() {
	p.once.Do(func() {
		p.cancel()
		_ = p.handle.Close()
	})
}

// PTYManager tracks active interactive pseudo-terminals for a single P2P tunnel.
type PTYManager struct {
	mu       sync.Mutex
	sessions map[string]*ptyInstance
	onOutput func(ptyID string, data []byte)
	onExit   func(ptyID string, exitCode int, errMsg string)
}

func NewPTYManager(onOutput func(string, []byte), onExit func(string, int, string)) *PTYManager {
	return &PTYManager{
		sessions: make(map[string]*ptyInstance),
		onOutput: onOutput,
		onExit:   onExit,
	}
}

func (m *PTYManager) Open(req protocol.PTYOpenRequest) (protocol.PTYOpenResponse, error) {
	cols, rows := req.Cols, req.Rows
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}

	h, shellUsed, cwdUsed, err := startPlatformPTY(req.Shell, req.Cwd, cols, rows)
	if err != nil {
		return protocol.PTYOpenResponse{}, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	inst := &ptyInstance{
		id:     uuid.NewString()[:12],
		handle: h,
		cancel: cancel,
	}

	m.mu.Lock()
	m.sessions[inst.id] = inst
	m.mu.Unlock()

	readDone := make(chan struct{})
	go m.pumpOutput(inst, readDone)
	go m.watchExit(ctx, inst, readDone)

	return protocol.PTYOpenResponse{
		PTYID: inst.id,
		Shell: shellUsed,
		Cwd:   cwdUsed,
	}, nil
}

func (m *PTYManager) pumpOutput(inst *ptyInstance, readDone chan struct{}) {
	defer close(readDone)
	buf := make([]byte, 8192)
	for {
		n, err := inst.handle.Read(buf)
		if n > 0 && m.onOutput != nil {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			m.onOutput(inst.id, chunk)
		}
		if err != nil {
			return
		}
	}
}

// watchExit waits on the underlying shell process concurrently. On Windows ConPTY,
// Read() does not return EOF when the child shell exits until ConPTY is closed,
// so watching Wait() independently guarantees `exit` terminates the session promptly.
func (m *PTYManager) watchExit(ctx context.Context, inst *ptyInstance, readDone <-chan struct{}) {
	exitCode, waitErr := inst.handle.Wait(ctx)
	// Give pumpOutput a brief window to flush any trailing bytes already in the pipe.
	select {
	case <-readDone:
	case <-time.After(80 * time.Millisecond):
	}
	m.Close(inst.id)
	select {
	case <-readDone:
	case <-time.After(200 * time.Millisecond):
	}
	if m.onExit != nil {
		errMsg := ""
		if waitErr != nil && !errors.Is(waitErr, context.Canceled) {
			errMsg = waitErr.Error()
		}
		m.onExit(inst.id, exitCode, errMsg)
	}
}

func (m *PTYManager) WriteInput(ptyID, dataB64 string) error {
	m.mu.Lock()
	inst, ok := m.sessions[ptyID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("pty %s not found", ptyID)
	}
	raw, err := base64.StdEncoding.DecodeString(dataB64)
	if err != nil {
		return err
	}
	_, err = inst.handle.Write(raw)
	return err
}

func (m *PTYManager) Resize(ptyID string, cols, rows int) error {
	m.mu.Lock()
	inst, ok := m.sessions[ptyID]
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("pty %s not found", ptyID)
	}
	if cols <= 0 || rows <= 0 {
		return nil
	}
	return inst.handle.Resize(cols, rows)
}

func (m *PTYManager) Close(ptyID string) {
	m.mu.Lock()
	inst, ok := m.sessions[ptyID]
	if ok {
		delete(m.sessions, ptyID)
	}
	m.mu.Unlock()
	if ok {
		inst.close()
	}
}

func (m *PTYManager) CloseAll() {
	m.mu.Lock()
	all := make([]*ptyInstance, 0, len(m.sessions))
	for id, inst := range m.sessions {
		all = append(all, inst)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, inst := range all {
		inst.close()
	}
}
