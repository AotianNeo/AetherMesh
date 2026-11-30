package mcpserver

import (
	"context"
	"encoding/json"
	"testing"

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
	for _, mut := range []string{"win_write_file", "win_exec"} {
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
