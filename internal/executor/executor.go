package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"runtime"
	"sync"
	"time"

	"aethermesh/internal/protocol"
)

var (
	procBootMillis = time.Now().UnixMilli()
	selfHashOnce   sync.Once
	selfBuildHash  string
)

func currentExecutableHash() string {
	selfHashOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil || exe == "" {
			return
		}
		f, err := os.Open(exe)
		if err != nil {
			return
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			selfBuildHash = hex.EncodeToString(h.Sum(nil))[:16]
		}
	})
	return selfBuildHash
}

const (
	DefaultTimeoutSec     = 30
	MaxTimeoutSec         = 600
	DefaultMaxOutputBytes = 256 * 1024 // 256KB default cap to protect AI Agent context windows
	HardMaxOutputBytes    = 4 * 1024 * 1024
)

// Engine executes commands, manages stateful sessions, and serves file operations.
type Engine struct {
	sessions *SessionManager
}

// NewEngine creates a new command & file execution engine.
func NewEngine() *Engine {
	return &Engine{
		sessions: NewSessionManager(),
	}
}

// SysInfo gathers host OS, privilege level, shell inventory, and working directory.
func (e *Engine) SysInfo(connInfo protocol.ConnInfo) protocol.SysInfoResponse {
	hostname, _ := os.Hostname()
	cwd, _ := os.Getwd()
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	shells := availableShells()
	defShell := ""
	if len(shells) > 0 {
		defShell = shells[0]
	}
	return protocol.SysInfoResponse{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Hostname:        hostname,
		Username:        username,
		IsAdmin:         IsAdmin(),
		DefaultShell:    defShell,
		AvailableShells: shells,
		Cwd:             cwd,
		NumCPU:          runtime.NumCPU(),
		PID:             os.Getpid(),
		BuildHash:       currentExecutableHash(),
		StartedAt:       procBootMillis,
		Connection:      connInfo,
	}
}

// Exec runs a one-shot command with timeout, output capping, and UTF-8 normalization.
func (e *Engine) Exec(ctx context.Context, req protocol.ExecRequest) protocol.ExecResponse {
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = DefaultTimeoutSec
	}
	if timeoutSec > MaxTimeoutSec {
		timeoutSec = MaxTimeoutSec
	}
	maxBytes := req.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxOutputBytes
	}
	if maxBytes > HardMaxOutputBytes {
		maxBytes = HardMaxOutputBytes
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	start := time.Now()
	resp := execPlatform(execCtx, req, maxBytes)
	resp.DurationMs = time.Since(start).Milliseconds()
	return resp
}

// SessionCreate allocates a new stateful session.
func (e *Engine) SessionCreate(req protocol.SessionCreateRequest) (protocol.SessionCreateResponse, error) {
	return e.sessions.Create(req)
}

// SessionExec runs a command inside an existing stateful session.
func (e *Engine) SessionExec(ctx context.Context, req protocol.SessionExecRequest) (protocol.ExecResponse, error) {
	return e.sessions.Exec(ctx, e, req)
}

// SessionClose deletes a stateful session.
func (e *Engine) SessionClose(id string) {
	e.sessions.Close(id)
}

// limitedBuffer caps captured bytes to prevent unbounded memory/context growth.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newLimitedBuffer(max int) *limitedBuffer {
	return &limitedBuffer{max: max}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	remaining := b.max - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > remaining {
		b.buf.Write(p[:remaining])
		b.truncated = true
		return origLen, nil
	}
	b.buf.Write(p)
	return origLen, nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

func buildEnv(extra map[string]string) []string {
	env := os.Environ()
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}
