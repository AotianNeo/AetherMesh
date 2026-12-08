package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"os/user"
	"runtime"
	"sync"
	"time"
	"unicode/utf16"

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
	base := os.Environ()
	if len(extra) == 0 {
		return base
	}
	filtered := make(map[string]string, len(extra))
	normKeys := make(map[string]string, len(extra))
	for k, v := range extra {
		if k == "" || indexByte(k, '=') >= 0 || indexByte(k, 0) >= 0 || indexByte(v, 0) >= 0 {
			continue
		}
		nk := k
		if runtime.GOOS == "windows" {
			nk = asciiLower(k)
		}
		normKeys[nk] = k
		filtered[k] = v
	}
	if len(filtered) == 0 {
		return base
	}
	env := make([]string, 0, len(base)+len(filtered))
	for _, entry := range base {
		eq := indexByte(entry, '=')
		if eq > 0 {
			ek := entry[:eq]
			if runtime.GOOS == "windows" {
				ek = asciiLower(ek)
			}
			if _, overridden := normKeys[ek]; overridden {
				continue
			}
		}
		env = append(env, entry)
	}
	for k, v := range filtered {
		env = append(env, k+"="+v)
	}
	return env
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func encodePowerShellCommand(script string) string {
	// Force UTF-8 on stdin/stdout/stderr and pipeline output so AI Agents never hit GBK mojibake.
	preamble := "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false); " +
		"[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); " +
		"$OutputEncoding = [System.Text.UTF8Encoding]::new($false);\n"
	full := preamble + script
	u16 := utf16.Encode([]rune(full))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}
