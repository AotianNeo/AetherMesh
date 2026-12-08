package mcpserver

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/protocol"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestNewServerDefaultReadOnly(t *testing.T) {
	srv, cleanup := NewServer(Options{})
	defer cleanup()

	tools := srv.ListTools()
	for _, ro := range []string{"win_sysinfo", "win_read_file", "win_list_dir"} {
		if _, ok := tools[ro]; !ok {
			t.Fatalf("expected read-only tool %q to be registered by default", ro)
		}
	}
	for _, mut := range []string{"win_write_file", "win_exec", "win_session_create", "win_session_exec"} {
		if _, ok := tools[mut]; ok {
			t.Fatalf("expected mutating/exec tool %q to be disabled by default", mut)
		}
	}

	// Verify invoking disabled tools via JSON-RPC returns a method/tool error.
	for _, mut := range []string{"win_write_file", "win_exec", "win_session_create", "win_session_exec"} {
		req := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + mut + `","arguments":{}}}`)
		resp := srv.HandleMessage(context.Background(), req)
		errResp, ok := resp.(mcp.JSONRPCError)
		if !ok {
			t.Fatalf("expected JSONRPCError when calling disabled tool %q, got %T (%+v)", mut, resp, resp)
		}
		if errResp.Error.Code == 0 {
			t.Fatalf("expected non-zero JSON-RPC error code for disabled tool %q", mut)
		}
	}
}

func TestNewServerOptInTools(t *testing.T) {
	writeSrv, cleanupWrite := NewServer(Options{AllowWrite: true})
	defer cleanupWrite()
	writeTools := writeSrv.ListTools()
	if _, ok := writeTools["win_write_file"]; !ok {
		t.Fatalf("expected win_write_file when AllowWrite is true")
	}
	if _, ok := writeTools["win_exec"]; ok {
		t.Fatalf("expected win_exec to stay disabled when AllowExec is false")
	}

	execSrv, cleanupExec := NewServer(Options{AllowExec: true})
	defer cleanupExec()
	execTools := execSrv.ListTools()
	for _, name := range []string{"win_exec", "win_session_create", "win_session_exec"} {
		if _, ok := execTools[name]; !ok {
			t.Fatalf("expected %q when AllowExec is true", name)
		}
	}
	if _, ok := execTools["win_write_file"]; ok {
		t.Fatalf("expected win_write_file to stay disabled when AllowWrite is false")
	}
}

func invokeMCPTool(t *testing.T, srv interface {
	HandleMessage(context.Context, json.RawMessage) mcp.JSONRPCMessage
}, toolName string, args map[string]any) mcp.CallToolResult {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg := srv.HandleMessage(context.Background(), payload)
	resp, ok := msg.(mcp.JSONRPCResponse)
	if !ok {
		t.Fatalf("tool %s returned unexpected message %T: %+v", toolName, msg, msg)
	}
	rawRes, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var out mcp.CallToolResult
	if err := json.Unmarshal(rawRes, &out); err != nil {
		t.Fatalf("unmarshal CallToolResult: %v", err)
	}
	return out
}

func extractResultText(t *testing.T, res mcp.CallToolResult) string {
	t.Helper()
	if len(res.Content) == 0 {
		return ""
	}
	raw, _ := json.Marshal(res.Content[0])
	var item struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &item)
	return item.Text
}

func TestMCPAllToolsHandlersAndParameterBoundaries(t *testing.T) {
	var (
		lastMethod string
		lastParams any
		failNext   bool
		badBase64  bool
	)

	bridge := &tunnelBridge{
		opts: Options{AllowWrite: true, AllowExec: true},
		rpcHook: func(_ context.Context, method string, params any, out any) error {
			lastMethod = method
			lastParams = params
			if failNext {
				failNext = false
				return errors.New("simulated rpc failure")
			}
			switch method {
			case protocol.MethodSysInfo:
				*(out.(*protocol.SysInfoResponse)) = protocol.SysInfoResponse{
					OS:       "windows",
					Arch:     "amd64",
					Hostname: "WIN-DEV",
					IsAdmin:  true,
				}
			case protocol.MethodExec:
				req := params.(protocol.ExecRequest)
				*(out.(*protocol.ExecResponse)) = protocol.ExecResponse{
					Stdout:    "ran:" + req.Command,
					ExitCode:  0,
					ShellUsed: req.Shell,
					Cwd:       req.Cwd,
				}
			case protocol.MethodSessionCreate:
				req := params.(protocol.SessionCreateRequest)
				*(out.(*protocol.SessionCreateResponse)) = protocol.SessionCreateResponse{
					SessionID: "sess-123",
					Shell:     req.Shell,
					Cwd:       `C:\Work`,
				}
			case protocol.MethodSessionExec:
				req := params.(protocol.SessionExecRequest)
				*(out.(*protocol.ExecResponse)) = protocol.ExecResponse{
					Stdout:   "sess:" + req.SessionID + ":" + req.Command,
					ExitCode: 0,
				}
			case protocol.MethodFileRead:
				req := params.(protocol.FileReadRequest)
				b64 := base64.StdEncoding.EncodeToString([]byte("hello-win-file"))
				if badBase64 {
					badBase64 = false
					b64 = "!!!not-base64!!!"
				}
				*(out.(*protocol.FileReadResponse)) = protocol.FileReadResponse{
					Path:          req.Path,
					Size:          14,
					ContentBase64: b64,
				}
			case protocol.MethodFileWrite:
				req := params.(protocol.FileWriteRequest)
				decoded, _ := base64.StdEncoding.DecodeString(req.ContentBase64)
				*(out.(*protocol.FileWriteResponse)) = protocol.FileWriteResponse{
					Path:         req.Path,
					BytesWritten: len(decoded),
				}
			case protocol.MethodFileList:
				req := params.(protocol.FileListRequest)
				*(out.(*protocol.FileListResponse)) = protocol.FileListResponse{
					Path: req.Path,
					Entries: []protocol.FileEntry{
						{Name: "notes.txt", Size: 42},
					},
				}
			default:
				return fmt.Errorf("unexpected method %s", method)
			}
			return nil
		},
	}

	srv, cleanup := newServerWithBridge(bridge)
	defer cleanup()

	// 1. win_sysinfo success + RPC error
	res := invokeMCPTool(t, srv, "win_sysinfo", map[string]any{})
	if res.IsError || !strings.Contains(extractResultText(t, res), "WIN-DEV") {
		t.Fatalf("win_sysinfo failed: %+v", res)
	}
	failNext = true
	if res := invokeMCPTool(t, srv, "win_sysinfo", map[string]any{}); !res.IsError {
		t.Fatal("expected win_sysinfo RPC error")
	}

	// 2. win_exec validation + timeout clamping
	res = invokeMCPTool(t, srv, "win_exec", map[string]any{
		"command":     "whoami",
		"shell":       "PWSH",
		"cwd":         `C:\Users`,
		"timeout_sec": 9999,
	})
	if res.IsError || lastMethod != protocol.MethodExec {
		t.Fatalf("win_exec failed: %+v", res)
	}
	execReq := lastParams.(protocol.ExecRequest)
	if execReq.Shell != "pwsh" || execReq.TimeoutSec != maxMCPTimeoutSec {
		t.Fatalf("expected shell=pwsh and clamped timeout=%d, got %+v", maxMCPTimeoutSec, execReq)
	}
	// Invalid exec parameters
	for _, badArgs := range []map[string]any{
		{},
		{"command": "   "},
		{"command": "echo hi\x00bad"},
		{"command": "whoami", "shell": "../../evil"},
		{"command": "whoami", "shell": "cmd\x00"},
		{"command": "whoami", "cwd": "C:\\bad\x00dir"},
	} {
		if r := invokeMCPTool(t, srv, "win_exec", badArgs); !r.IsError {
			t.Fatalf("expected win_exec error for bad args %+v", badArgs)
		}
	}

	// 3. win_session_create & win_session_exec
	res = invokeMCPTool(t, srv, "win_session_create", map[string]any{"shell": ""})
	if res.IsError || !strings.Contains(extractResultText(t, res), "sess-123") {
		t.Fatalf("win_session_create failed: %+v", res)
	}
	if r := invokeMCPTool(t, srv, "win_session_create", map[string]any{"shell": "invalid-sh"}); !r.IsError {
		t.Fatal("expected win_session_create to reject unsupported shell")
	}
	if r := invokeMCPTool(t, srv, "win_session_create", map[string]any{"cwd": "a\x00b"}); !r.IsError {
		t.Fatal("expected win_session_create to reject NUL cwd")
	}

	res = invokeMCPTool(t, srv, "win_session_exec", map[string]any{
		"session_id":  "sess-123",
		"command":     "dir",
		"timeout_sec": -5,
	})
	if res.IsError || lastParams.(protocol.SessionExecRequest).TimeoutSec != defaultMCPTimeoutSec {
		t.Fatalf("win_session_exec failed or did not default timeout: %+v", res)
	}
	for _, badArgs := range []map[string]any{
		{"command": "dir"},
		{"session_id": "   ", "command": "dir"},
		{"session_id": "s\x001", "command": "dir"},
		{"session_id": "sess-123"},
		{"session_id": "sess-123", "command": "   "},
		{"session_id": "sess-123", "command": "dir\x00"},
	} {
		if r := invokeMCPTool(t, srv, "win_session_exec", badArgs); !r.IsError {
			t.Fatalf("expected win_session_exec error for %+v", badArgs)
		}
	}

	// 4. win_read_file + max_bytes clamping + invalid base64 + NUL/empty path
	res = invokeMCPTool(t, srv, "win_read_file", map[string]any{
		"path":      `C:\temp\a.txt`,
		"max_bytes": 99 * 1024 * 1024,
	})
	if res.IsError || !strings.Contains(extractResultText(t, res), "hello-win-file") {
		t.Fatalf("win_read_file failed: %+v", res)
	}
	if gotMax := lastParams.(protocol.FileReadRequest).MaxBytes; gotMax != hardMCPReadMaxBytes {
		t.Fatalf("expected clamped max_bytes=%d, got %d", hardMCPReadMaxBytes, gotMax)
	}
	badBase64 = true
	if r := invokeMCPTool(t, srv, "win_read_file", map[string]any{"path": `C:\a.txt`, "max_bytes": 0}); !r.IsError {
		t.Fatal("expected win_read_file to fail on corrupted base64 response")
	}
	for _, badArgs := range []map[string]any{
		{},
		{"path": "   "},
		{"path": "C:\\bad\x00.txt"},
	} {
		if r := invokeMCPTool(t, srv, "win_read_file", badArgs); !r.IsError {
			t.Fatalf("expected win_read_file error for %+v", badArgs)
		}
	}

	// 5. win_write_file
	res = invokeMCPTool(t, srv, "win_write_file", map[string]any{
		"path":        `C:\temp\out.txt`,
		"content":     "updated content",
		"create_dirs": false,
	})
	if res.IsError || !strings.Contains(extractResultText(t, res), `"bytes_written": 15`) {
		t.Fatalf("win_write_file failed: %+v (%s)", res, extractResultText(t, res))
	}
	for _, badArgs := range []map[string]any{
		{"content": "x"},
		{"path": "  ", "content": "x"},
		{"path": "a\x00b", "content": "x"},
		{"path": "a.txt"},
	} {
		if r := invokeMCPTool(t, srv, "win_write_file", badArgs); !r.IsError {
			t.Fatalf("expected win_write_file error for %+v", badArgs)
		}
	}

	// 6. win_list_dir
	res = invokeMCPTool(t, srv, "win_list_dir", map[string]any{"path": `  C:\Users  `})
	if res.IsError || lastParams.(protocol.FileListRequest).Path != `C:\Users` {
		t.Fatalf("win_list_dir failed: %+v", res)
	}
	if r := invokeMCPTool(t, srv, "win_list_dir", map[string]any{"path": "bad\x00dir"}); !r.IsError {
		t.Fatal("expected win_list_dir to reject NUL path")
	}

	// 7. After cleanup (bridge.Close), any subsequent tool call must fail cleanly.
	cleanup()
	if r := invokeMCPTool(t, srv, "win_sysinfo", map[string]any{}); !r.IsError {
		t.Fatal("expected tool call after bridge Close to return error")
	}
}

func TestRunStdioHonorsContextAndSocketFallback(t *testing.T) {
	// Verify jsonResult error path on NaN.
	if res := jsonResult(math.NaN()); !res.IsError {
		t.Fatal("expected jsonResult(NaN) to return tool error")
	}

	// Verify missing local daemon socket returns clean error when DialOpts is nil.
	missingSock := filepath.Join(os.TempDir(), fmt.Sprintf("am-missing-%d.sock", time.Now().UnixNano()))
	b := &tunnelBridge{opts: Options{SocketPath: missingSock}}
	var dummy protocol.SysInfoResponse
	if err := b.Call(context.Background(), protocol.MethodSysInfo, nil, &dummy); err == nil {
		t.Fatal("expected error dialing nonexistent local daemon socket")
	}
	b.Close()

	// Verify runStdio processes JSON-RPC over stdio pipes and exits cleanly when ctx is cancelled.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inR.Close()
	defer outR.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runStdio(ctx, Options{}, inR, outW)
	}()

	initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}` + "\n"
	if _, err := inW.Write([]byte(initReq)); err != nil {
		t.Fatalf("write initialize: %v", err)
	}

	lineCh := make(chan string, 1)
	go func() {
		rd := bufio.NewReader(outR)
		line, _ := rd.ReadString('\n')
		lineCh <- line
	}()

	select {
	case line := <-lineCh:
		if !strings.Contains(line, `"aethermesh"`) {
			t.Fatalf("unexpected stdio initialize reply: %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stdio initialize response")
	}

	cancel()
	_ = inW.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runStdio did not exit after context cancellation")
	}
	_ = outW.Close()
}
