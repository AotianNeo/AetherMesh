package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"aethermesh/internal/daemon"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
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

// NewServer builds the MCPServer with tools gated by opts (read-only by default)
// and returns a cleanup function that closes any open tunnel bridge.
func NewServer(opts Options) (*server.MCPServer, func()) {
	bridge := &tunnelBridge{opts: opts}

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
				cmdStr, err := req.RequireString("command")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				rpcReq := protocol.ExecRequest{
					Command:    cmdStr,
					Shell:      req.GetString("shell", "auto"),
					Cwd:        req.GetString("cwd", ""),
					TimeoutSec: req.GetInt("timeout_sec", 30),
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
				rpcReq := protocol.SessionCreateRequest{
					Shell: req.GetString("shell", "auto"),
					Cwd:   req.GetString("cwd", ""),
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
				sid, err := req.RequireString("session_id")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				cmdStr, err := req.RequireString("command")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				rpcReq := protocol.SessionExecRequest{
					SessionID:  sid,
					Command:    cmdStr,
					TimeoutSec: req.GetInt("timeout_sec", 30),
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
			mcp.WithNumber("max_bytes", mcp.Description("Max bytes to read (default 262144).")),
		),
		func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			path, err := req.RequireString("path")
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			rpcReq := protocol.FileReadRequest{
				Path:     path,
				MaxBytes: req.GetInt("max_bytes", 256*1024),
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
				path, err := req.RequireString("path")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
				content, err := req.RequireString("content")
				if err != nil {
					return mcp.NewToolResultError(err.Error()), nil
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
			rpcReq := protocol.FileListRequest{
				Path: req.GetString("path", ""),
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
	s, cleanup := NewServer(opts)
	defer cleanup()
	_ = ctx
	return server.ServeStdio(s)
}

type tunnelBridge struct {
	opts   Options
	mu     sync.Mutex
	tunnel *p2p.Tunnel
}

func (b *tunnelBridge) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tunnel != nil {
		_ = b.tunnel.Close()
		b.tunnel = nil
	}
}

func (b *tunnelBridge) Call(ctx context.Context, method string, params any, out any) error {
	if b.opts.DialOpts == nil {
		cli := daemon.NewSocketClient(b.opts.SocketPath)
		return cli.Call(ctx, method, params, out)
	}

	b.mu.Lock()
	t := b.tunnel
	if t != nil {
		select {
		case <-t.Done():
			t = nil
			b.tunnel = nil
		default:
		}
	}
	if t == nil {
		newT, err := p2p.DialHost(ctx, *b.opts.DialOpts)
		if err != nil {
			b.mu.Unlock()
			return fmt.Errorf("p2p connect failed: %w", err)
		}
		b.tunnel = newT
		t = newT
	}
	b.mu.Unlock()

	return t.RPC.Call(ctx, method, params, out)
}

func jsonResult(v any) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return mcp.NewToolResultError(err.Error())
	}
	return mcp.NewToolResultText(string(b))
}
