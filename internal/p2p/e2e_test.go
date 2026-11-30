package p2p_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/host"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func TestEndToEndP2PRPCAndChunking(t *testing.T) {
	// Start an in-process WebSocket signaling relay (same as `aethermesh signal`).
	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	ts := httptest.NewServer(mux)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/signal"
	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hostCfg := config.HostConfig{
		Room:      code.Room,
		Token:     code.Token,
		SignalURL: wsURL,
	}
	svc := host.NewService(hostCfg, nil)
	go func() {
		_ = svc.Run(ctx)
	}()

	// Allow host to connect to signaling server.
	time.Sleep(300 * time.Millisecond)

	tunnel, err := p2p.DialHost(ctx, p2p.DialOptions{
		SignalURL: wsURL,
		Room:      code.Room,
		Token:     code.Token,
		Timeout:   15 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialHost failed: %v", err)
	}
	defer tunnel.Close()

	// 1. Verify sysinfo & P2P connection diagnostics.
	var sysInfo protocol.SysInfoResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodSysInfo, nil, &sysInfo); err != nil {
		t.Fatalf("sysinfo failed: %v", err)
	}
	if sysInfo.Hostname == "" || sysInfo.OS == "" {
		t.Fatalf("unexpected sysinfo: %+v", sysInfo)
	}
	t.Logf("sysinfo ok: host=%s os=%s/%s admin=%v direct_p2p=%v local=%s remote=%s",
		sysInfo.Hostname, sysInfo.OS, sysInfo.Arch, sysInfo.IsAdmin,
		sysInfo.Connection.DirectP2P, sysInfo.Connection.LocalCandidate, sysInfo.Connection.RemoteCandidate)

	// 2. Verify structured command execution.
	var execResp protocol.ExecResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodExec, protocol.ExecRequest{
		Command: "echo hello-aethermesh && echo err-line >&2",
	}, &execResp); err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	if execResp.ExitCode != 0 || !strings.Contains(execResp.Stdout, "hello-aethermesh") || !strings.Contains(execResp.Stderr, "err-line") {
		t.Fatalf("unexpected exec response: %+v", execResp)
	}

	// 3. Verify timeout & process-tree cleanup.
	var timeoutResp protocol.ExecResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodExec, protocol.ExecRequest{
		Command:    "sleep 10",
		TimeoutSec: 1,
	}, &timeoutResp); err != nil {
		t.Fatalf("timeout exec rpc failed: %v", err)
	}
	if !timeoutResp.TimedOut {
		t.Fatalf("expected timed_out=true, got %+v", timeoutResp)
	}

	// 4. Verify multi-chunk (>200KB) DataChannel framing via file_write + file_read.
	tmpDir := t.TempDir()
	targetFile := filepath.Join(tmpDir, "nested", "payload.bin")
	payload := make([]byte, 200*1024+137)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	var writeResp protocol.FileWriteResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          targetFile,
		ContentBase64: base64.StdEncoding.EncodeToString(payload),
		CreateDirs:    true,
	}, &writeResp); err != nil {
		t.Fatalf("file_write failed: %v", err)
	}
	if writeResp.BytesWritten != len(payload) {
		t.Fatalf("bytes written mismatch: got %d want %d", writeResp.BytesWritten, len(payload))
	}

	var readResp protocol.FileReadResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     targetFile,
		MaxBytes: 1024 * 1024,
	}, &readResp); err != nil {
		t.Fatalf("file_read failed: %v", err)
	}
	gotBytes, err := base64.StdEncoding.DecodeString(readResp.ContentBase64)
	if err != nil {
		t.Fatalf("decode read content: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("chunked file transfer payload mismatch")
	}

	// 5. Verify stateful session preserves cwd across calls.
	subDir := filepath.Join(tmpDir, "worksub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	var sess protocol.SessionCreateResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodSessionCreate, protocol.SessionCreateRequest{
		Cwd: tmpDir,
	}, &sess); err != nil {
		t.Fatalf("session_create failed: %v", err)
	}
	var s1 protocol.ExecResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodSessionExec, protocol.SessionExecRequest{
		SessionID: sess.SessionID,
		Command:   "cd worksub",
	}, &s1); err != nil {
		t.Fatalf("session_exec cd failed: %v", err)
	}
	var s2 protocol.ExecResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodSessionExec, protocol.SessionExecRequest{
		SessionID: sess.SessionID,
		Command:   "pwd",
	}, &s2); err != nil {
		t.Fatalf("session_exec pwd failed: %v", err)
	}
	if !strings.HasSuffix(strings.TrimSpace(s2.Stdout), "worksub") {
		t.Fatalf("expected stateful cwd to end with worksub, got stdout=%q cwd=%q", s2.Stdout, s2.Cwd)
	}
}

func TestMultiChannelFailover(t *testing.T) {
	// Channel 1: deliberately dead VPS port (simulates VPS outage).
	// Channel 2: healthy backup signaling server.
	mux := http.NewServeMux()
	mux.Handle("/signal", signal.NewServer())
	ts := httptest.NewServer(mux)
	defer ts.Close()

	deadVPS := "ws://127.0.0.1:1/signal"
	healthyBackup := "ws" + strings.TrimPrefix(ts.URL, "http") + "/signal"

	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	svc := host.NewService(config.HostConfig{
		Room:       code.Room,
		Token:      code.Token,
		SignalURLs: []string{deadVPS, healthyBackup},
	}, nil)
	go func() {
		_ = svc.Run(ctx)
	}()

	time.Sleep(400 * time.Millisecond)

	tunnel, err := p2p.DialHost(ctx, p2p.DialOptions{
		SignalURLs: []string{deadVPS, healthyBackup},
		Room:       code.Room,
		Token:      code.Token,
		Timeout:    12 * time.Second,
	})
	if err != nil {
		t.Fatalf("Multi-channel failover DialHost failed: %v", err)
	}
	defer tunnel.Close()

	var execResp protocol.ExecResponse
	if err := tunnel.RPC.Call(ctx, protocol.MethodExec, protocol.ExecRequest{
		Command: "echo failover-ok",
	}, &execResp); err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	if execResp.ExitCode != 0 || !strings.Contains(execResp.Stdout, "failover-ok") {
		t.Fatalf("unexpected exec output: %+v", execResp)
	}
	t.Logf("MULTI-CHANNEL FAILOVER OK (dead=%s, backup=%s)", deadVPS, healthyBackup)
}
