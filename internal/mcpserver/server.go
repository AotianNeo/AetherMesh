package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"aethermesh/internal/daemon"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const (
	defaultMCPTimeoutSec   = 30
	maxMCPTimeoutSec       = 600
	defaultMCPReadMaxBytes = 256 * 1024
	hardMCPReadMaxBytes    = 4 * 1024 * 1024
	hardMCPWriteMaxBytes   = 32 * 1024 * 1024
)

// Options configures how the MCP server reaches the remote Windows host.
// Either DialOpts (direct dedicated P2P tunnel) or SocketPath (shared local daemon) is used.
// By default the server is read-only; AllowWrite and AllowExec must be explicitly opted into.
type Options struct {
	DialOpts   *p2p.DialOptions
	SocketPath string
	AllowWrite bool
	AllowExec  bool
}

func validateNoNUL(field, val string) error {
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("%s contains invalid NUL byte", field)
	}
	return nil
}

func validateRequiredPath(path string) (string, error) {
	if err := validateNoNUL("path", path); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", errors.New("path must not be empty")
	}
	return trimmed, nil
}

func normalizeShellParam(shell string) (string, error) {
	if err := validateNoNUL("shell", shell); err != nil {
		return "", err
	}
	s := strings.ToLower(strings.TrimSpace(shell))
	if s == "" {
		return "auto", nil
	}
	switch s {
	case "auto", "powershell", "pwsh", "cmd", "ps", "sh", "bash", "zsh", "termux":
		return s, nil
	default:
		return "", fmt.Errorf("unsupported shell %q", shell)
	}
}

func clampTimeoutSec(v int) int {
	if v <= 0 {
		return defaultMCPTimeoutSec
	}
	if v > maxMCPTimeoutSec {
		return maxMCPTimeoutSec
	}
	return v
}

func clampReadMaxBytes(v int) int {
	if v <= 0 {
		return defaultMCPReadMaxBytes
	}
	if v > hardMCPReadMaxBytes {
		return hardMCPReadMaxBytes
	}
	return v
}

// NewServer builds the MCPServer with tools gated by opts (read-only by default)
// and returns a cleanup function that closes any open tunnel bridge.
func NewServer(opts Options) (*server.MCPServer, func()) {
	return newServerWithBridge(&tunnelBridge{opts: opts})
}

func newServerWithBridge(bridge *tunnelBridge) (*server.MCPServer, func()) {
	opts := bridge.opts
	s := server.NewMCPServer(
		"aethermesh",
		"1.0.0",
		server.WithToolCapabilities(false),
	)

	// 1. win_sysinfo
	s.AddTool(
		mcp.NewTool("win_sysinfo",
			mcp.WithDescription("Inspect the remote Windows host OS, architecture, username, administrator privilege status (is_admin), available shells, cwd, and P2P NAT traversal connection info."),
		),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			var res protocol.SysInfoResponse
			if err := bridge.Call(ctx, protocol.MethodSysInfo, nil, &res); err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			return jsonResult(res), nil
		},
	)

	if opts.AllowExec {
		// 2. win_exec
		s.AddTool(
			mcp.NewTool("win_exec",
				mcp.WithDescription("Execute a command on the remote Windows host and return structured JSON with stdout, stderr, exit_code, duration_ms, timed_out, and cwd."),
				mcp.WithString("command", mcp.Required(), mcp.Description("The command or script to execute.")),
				mcp.WithString("shell", mcp.Description("Shell to use: auto (default, prefers pwsh/powershell), powershell, pwsh, or cmd.")),
				mcp.WithString("cwd", mcp.Description("Working directory on the remote Windows host.")),
				mcp.WithNumber("timeout_sec", mcp.Description("Timeout in seconds (default 30, max 600).")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if !opts.AllowExec {
					return mcp.NewToolResultError("execution tools are disabled (require --allow-exec)"), nil
				}
				cmdStr, err := req.RequireString("command")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if err := validateNoNUL("command", cmdStr); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if strings.TrimSpace(cmdStr) == "" {
					return mcp.NewToolResultError("command must not be empty"), nil
				}
				shell, err := normalizeShellParam(req.GetString("shell", "auto"))
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				cwd := req.GetString("cwd", "")
				if err := validateNoNUL("cwd", cwd); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				rpcReq := protocol.ExecRequest{
					Command:    cmdStr,
					Shell:      shell,
					Cwd:        cwd,
					TimeoutSec: clampTimeoutSec(req.GetInt("timeout_sec", defaultMCPTimeoutSec)),
				}
				var res protocol.ExecResponse
				if err := bridge.Call(ctx, protocol.MethodExec, rpcReq, &res); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				return jsonResult(res), nil
			},
		)

		// 3. win_session_create
		s.AddTool(
			mcp.NewTool("win_session_create",
				mcp.WithDescription("Create a stateful remote shell session that preserves working directory across subsequent win_session_exec calls."),
				mcp.WithString("shell", mcp.Description("Shell: auto, powershell, pwsh, or cmd.")),
				mcp.WithString("cwd", mcp.Description("Initial working directory.")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if !opts.AllowExec {
					return mcp.NewToolResultError("execution tools are disabled (require --allow-exec)"), nil
				}
				shell, err := normalizeShellParam(req.GetString("shell", "auto"))
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				cwd := req.GetString("cwd", "")
				if err := validateNoNUL("cwd", cwd); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				rpcReq := protocol.SessionCreateRequest{
					Shell: shell,
					Cwd:   cwd,
				}
				var res protocol.SessionCreateResponse
				if err := bridge.Call(ctx, protocol.MethodSessionCreate, rpcReq, &res); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				return jsonResult(res), nil
			},
		)

		// 4. win_session_exec
		s.AddTool(
			mcp.NewTool("win_session_exec",
				mcp.WithDescription("Execute a command inside an existing stateful Windows shell session."),
				mcp.WithString("session_id", mcp.Required(), mcp.Description("Session ID returned by win_session_create.")),
				mcp.WithString("command", mcp.Required(), mcp.Description("Command to execute in the session.")),
				mcp.WithNumber("timeout_sec", mcp.Description("Timeout in seconds (default 30).")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if !opts.AllowExec {
					return mcp.NewToolResultError("execution tools are disabled (require --allow-exec)"), nil
				}
				sid, err := req.RequireString("session_id")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if err := validateNoNUL("session_id", sid); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				sid = strings.TrimSpace(sid)
				if sid == "" {
					return mcp.NewToolResultError("session_id must not be empty"), nil
				}
				cmdStr, err := req.RequireString("command")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if err := validateNoNUL("command", cmdStr); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if strings.TrimSpace(cmdStr) == "" {
					return mcp.NewToolResultError("command must not be empty"), nil
				}
				rpcReq := protocol.SessionExecRequest{
					SessionID:  sid,
					Command:    cmdStr,
					TimeoutSec: clampTimeoutSec(req.GetInt("timeout_sec", defaultMCPTimeoutSec)),
				}
				var res protocol.ExecResponse
				if err := bridge.Call(ctx, protocol.MethodSessionExec, rpcReq, &res); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				return jsonResult(res), nil
			},
		)
	}

	// 5. win_read_file
	s.AddTool(
		mcp.NewTool("win_read_file",
			mcp.WithDescription("Read a UTF-8 text file from the remote Windows host."),
			mcp.WithString("path", mcp.Required(), mcp.Description("Absolute or relative file path on Windows.")),
			mcp.WithNumber("max_bytes", mcp.Description("Max bytes to read (default 262144, max 4194304).")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			rawPath, err := req.RequireString("path")
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			path, err := validateRequiredPath(rawPath)
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			rpcReq := protocol.FileReadRequest{
				Path:     path,
				MaxBytes: clampReadMaxBytes(req.GetInt("max_bytes", defaultMCPReadMaxBytes)),
			}
			var res protocol.FileReadResponse
			if err := bridge.Call(ctx, protocol.MethodFileRead, rpcReq, &res); err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			raw, err := base64.StdEncoding.DecodeString(res.ContentBase64)
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"path":      res.Path,
				"size":      res.Size,
				"truncated": res.Truncated,
				"content":   string(raw),
			}), nil
		},
	)

	if opts.AllowWrite {
		// 6. win_write_file
		s.AddTool(
			mcp.NewTool("win_write_file",
				mcp.WithDescription("Write UTF-8 text content to a file on the remote Windows host."),
				mcp.WithString("path", mcp.Required(), mcp.Description("Target file path on Windows.")),
				mcp.WithString("content", mcp.Required(), mcp.Description("Text content to write.")),
				mcp.WithBoolean("create_dirs", mcp.Description("Create parent directories if they do not exist.")),
			),
			func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if !opts.AllowWrite {
					return mcp.NewToolResultError("write tools are disabled (require --allow-write)"), nil
				}
				rawPath, err := req.RequireString("path")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				path, err := validateRequiredPath(rawPath)
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				content, err := req.RequireString("content")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				if len(content) > hardMCPWriteMaxBytes {
					return mcp.NewToolResultError(fmt.Sprintf("content exceeds %d bytes limit", hardMCPWriteMaxBytes)), nil
				}
				rpcReq := protocol.FileWriteRequest{
					Path:          path,
					ContentBase64: base64.StdEncoding.EncodeToString([]byte(content)),
					CreateDirs:    req.GetBool("create_dirs", true),
				}
				var res protocol.FileWriteResponse
				if err := bridge.Call(ctx, protocol.MethodFileWrite, rpcReq, &res); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				return jsonResult(res), nil
			},
		)
	}

	// 7. win_list_dir
	s.AddTool(
		mcp.NewTool("win_list_dir",
			mcp.WithDescription("List files and directories on the remote Windows host."),
			mcp.WithString("path", mcp.Description("Directory path on Windows (defaults to host cwd).")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			path := req.GetString("path", "")
			if err := validateNoNUL("path", path); err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			rpcReq := protocol.FileListRequest{
				Path: strings.TrimSpace(path),
			}
			var res protocol.FileListResponse
			if err := bridge.Call(ctx, protocol.MethodFileList, rpcReq, &res); err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			return jsonResult(res), nil
		},
	)

	return s, bridge.Close
}

// Run starts a stdio MCP server exposing structured remote Windows tools for AI Agents.
func Run(ctx context.Context, opts Options) error {
	return runStdio(ctx, opts, os.Stdin, os.Stdout)
}

func runStdio(ctx context.Context, opts Options, stdin io.Reader, stdout io.Writer) error {
	s, cleanup := NewServer(opts)
	defer cleanup()
	stdioSrv := server.NewStdioServer(s)
	return stdioSrv.Listen(ctx, stdin, stdout)
}

type tunnelBridge struct {
	opts    Options
	rpcHook func(ctx context.Context, method string, params any, out any) error
	dialMu  sync.Mutex
	mu      sync.Mutex
	closed  bool
	tunnel  *p2p.Tunnel
}

func (b *tunnelBridge) Close() {
	b.mu.Lock()
	b.closed = true
	t := b.tunnel
	b.tunnel = nil
	b.mu.Unlock()
	if t != nil {
		_ = t.Close()
	}
}

func (b *tunnelBridge) Call(ctx context.Context, method string, params any, out any) error {
	b.mu.Lock()
	closed := b.closed
	hook := b.rpcHook
	b.mu.Unlock()
	if closed {
		return errors.New("mcp server bridge is closed")
	}
	if hook != nil {
		return hook(ctx, method, params, out)
	}
	if b.opts.DialOpts == nil {
		cli := daemon.NewSocketClient(b.opts.SocketPath)
		return cli.Call(ctx, method, params, out)
	}

	b.dialMu.Lock()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		b.dialMu.Unlock()
		return errors.New("mcp server bridge is closed")
	}
	t := b.tunnel
	if t != nil {
		select {
		case <-t.Done():
			t = nil
			b.tunnel = nil
		default:
		}
	}
	b.mu.Unlock()

	if t == nil {
		newT, err := p2p.DialHost(ctx, *b.opts.DialOpts)
		if err != nil {
			b.dialMu.Unlock()
			return fmt.Errorf("p2p connect failed: %w", err)
		}
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			b.dialMu.Unlock()
			_ = newT.Close()
			return errors.New("mcp server bridge is closed")
		}
		b.tunnel = newT
		t = newT
		b.mu.Unlock()
	}
	b.dialMu.Unlock()

	return t.RPC.Call(ctx, method, params, out)
}

func jsonResult(v any) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	return mcp.NewToolResultText(string(b))
}
