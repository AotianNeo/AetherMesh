package executor

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"aethermesh/internal/protocol"
	"github.com/google/uuid"
)

type shellSession struct {
	mu    sync.Mutex
	id    string
	shell string
	cwd   string
	env   map[string]string
}

// SessionManager manages stateful logical shell sessions that preserve cwd & env
// across sequential AI Agent commands while guaranteeing exact exit codes.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*shellSession
}

func NewSessionManager() *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*shellSession),
	}
}

func (m *SessionManager) Create(req protocol.SessionCreateRequest) (protocol.SessionCreateResponse, error) {
	cwd := req.Cwd
	if cwd == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return protocol.SessionCreateResponse{}, err
		}
	}
	if st, err := os.Stat(cwd); err != nil || !st.IsDir() {
		return protocol.SessionCreateResponse{}, fmt.Errorf("invalid cwd %q", cwd)
	}

	envCopy := make(map[string]string, len(req.Env))
	for k, v := range req.Env {
		envCopy[k] = v
	}

	s := &shellSession{
		id:    uuid.NewString()[:12],
		shell: resolveShell(req.Shell),
		cwd:   cwd,
		env:   envCopy,
	}

	m.mu.Lock()
	m.sessions[s.id] = s
	m.mu.Unlock()

	return protocol.SessionCreateResponse{
		SessionID: s.id,
		Shell:     s.shell,
		Cwd:       s.cwd,
	}, nil
}

func (m *SessionManager) Close(id string) {
	m.mu.Lock()
	delete(m.sessions, id)
	m.mu.Unlock()
}

func (m *SessionManager) Exec(ctx context.Context, eng *Engine, req protocol.SessionExecRequest) (protocol.ExecResponse, error) {
	m.mu.RLock()
	s, ok := m.sessions[req.SessionID]
	m.mu.RUnlock()
	if !ok {
		return protocol.ExecResponse{}, fmt.Errorf("session %q not found", req.SessionID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if st, err := os.Stat(s.cwd); err != nil || !st.IsDir() {
		if wd, werr := os.Getwd(); werr == nil && wd != "" {
			s.cwd = wd
		} else {
			s.cwd = os.TempDir()
		}
	}

	marker := "__AETHERMESH_CWD_" + uuid.NewString()[:8] + "__"
	var wrapped string
	if runtime.GOOS == "windows" {
		if s.shell == "cmd" {
			wrapped = fmt.Sprintf("%s\r\nset __wa_rc=%%ERRORLEVEL%%\r\necho %s%%CD%%\r\nexit /b %%__wa_rc%%", req.Command, marker)
		} else {
			wrapped = fmt.Sprintf("%s\n$__wa_rc = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } elseif ($?) { 0 } else { 1 }\nWrite-Output (\"%s\" + (Get-Location).Path)\nexit $__wa_rc", req.Command, marker)
		}
	} else {
		wrapped = fmt.Sprintf("%s\n__wa_rc=$?\nprintf '\\n%s%%s\\n' \"$PWD\"\nexit $__wa_rc", req.Command, marker)
	}

	resp := eng.Exec(ctx, protocol.ExecRequest{
		Command:        wrapped,
		Shell:          s.shell,
		Cwd:            s.cwd,
		Env:            s.env,
		TimeoutSec:     req.TimeoutSec,
		MaxOutputBytes: req.MaxOutputBytes,
	})

	if idx := strings.LastIndex(resp.Stdout, marker); idx >= 0 {
		tail := strings.TrimSpace(resp.Stdout[idx+len(marker):])
		if nl := strings.IndexAny(tail, "\r\n"); nl >= 0 {
			tail = tail[:nl]
		}
		if tail != "" {
			s.cwd = tail
		}
		resp.Stdout = strings.TrimRight(resp.Stdout[:idx], "\r\n")
		resp.Cwd = s.cwd
	}

	return resp, nil
}
