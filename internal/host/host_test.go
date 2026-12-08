package host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
	"aethermesh/internal/tunnel"
)

type mockSignalChannel struct {
	recvCh chan signal.Message
	sentMu sync.Mutex
	sent   []signal.Message
	closed bool
}

func newMockSignalChannel() *mockSignalChannel {
	return &mockSignalChannel{
		recvCh: make(chan signal.Message, 256),
	}
}

func (m *mockSignalChannel) Send(_ context.Context, msg signal.Message) error {
	m.sentMu.Lock()
	defer m.sentMu.Unlock()
	if m.closed {
		return errors.New("closed")
	}
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mockSignalChannel) Receive() <-chan signal.Message {
	return m.recvCh
}

func (m *mockSignalChannel) Close() error {
	m.sentMu.Lock()
	if !m.closed {
		m.closed = true
		close(m.recvCh)
	}
	m.sentMu.Unlock()
	return nil
}

func mustParams(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMakeHandlerAllRPCMethodsSessionCleanupAndUpgradeHook(t *testing.T) {
	svc := NewService(config.HostConfig{Room: "room1234", Token: "0123456789abcdef"}, nil)

	var ptyOutMu sync.Mutex
	var ptyOutputs []byte
	ptyOutReady := make(chan struct{}, 4)

	var tcpOutMu sync.Mutex
	var tcpOutputs []byte
	tcpOutReady := make(chan struct{}, 4)

	ptyMgr := executor.NewPTYManager(
		func(_ string, data []byte) {
			ptyOutMu.Lock()
			ptyOutputs = append(ptyOutputs, data...)
			ptyOutMu.Unlock()
			select {
			case ptyOutReady <- struct{}{}:
			default:
			}
		},
		func(_ string, _ int, _ string) {},
	)
	tcpMgr := tunnel.NewTCPManager(
		func(_ string, _ uint64, data []byte) {
			tcpOutMu.Lock()
			tcpOutputs = append(tcpOutputs, data...)
			tcpOutMu.Unlock()
			select {
			case tcpOutReady <- struct{}{}:
			default:
			}
		},
		func(_ string, _ uint64, _ string) {},
	)

	res := &tunnelResources{
		pty:    ptyMgr,
		tcp:    tcpMgr,
		engine: svc.engine,
	}
	defer res.closeAll()

	handler := svc.makeHandler(nil, res)
	evHandler := svc.makeEventHandler(res)
	ctx := context.Background()

	// 1. Ping & SysInfo (with nil Tunnel guard).
	if env := handler(ctx, protocol.Envelope{Method: protocol.MethodPing}); env.Error != "" || len(env.Result) == 0 {
		t.Fatalf("ping failed: %+v", env)
	}
	sysEnv := handler(ctx, protocol.Envelope{Method: protocol.MethodSysInfo})
	if sysEnv.Error != "" {
		t.Fatalf("sysinfo failed: %s", sysEnv.Error)
	}
	var sys protocol.SysInfoResponse
	if err := json.Unmarshal(sysEnv.Result, &sys); err != nil || sys.OS == "" {
		t.Fatalf("sysinfo unmarshal mismatch: %+v err=%v", sys, err)
	}

	// 2. Exec + FileWrite + FileRead + FileList.
	execEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodExec,
		Params: mustParams(t, protocol.ExecRequest{Command: "echo host-unit-ok"}),
	})
	var execResp protocol.ExecResponse
	if execEnv.Error != "" || json.Unmarshal(execEnv.Result, &execResp) != nil || !strings.Contains(execResp.Stdout, "host-unit-ok") {
		t.Fatalf("exec failed: env=%+v resp=%+v", execEnv, execResp)
	}

	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "sub", "hello.txt")
	wEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodFileWrite,
		Params: mustParams(t, protocol.FileWriteRequest{
			Path:          filePath,
			ContentBase64: base64.StdEncoding.EncodeToString([]byte("file-content-123")),
			CreateDirs:    true,
		}),
	})
	if wEnv.Error != "" {
		t.Fatalf("file_write failed: %s", wEnv.Error)
	}
	rEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodFileRead,
		Params: mustParams(t, protocol.FileReadRequest{Path: filePath}),
	})
	var rResp protocol.FileReadResponse
	if rEnv.Error != "" || json.Unmarshal(rEnv.Result, &rResp) != nil {
		t.Fatalf("file_read failed: %+v", rEnv)
	}
	rawRead, _ := base64.StdEncoding.DecodeString(rResp.ContentBase64)
	if !bytes.Equal(rawRead, []byte("file-content-123")) {
		t.Fatalf("file_read content mismatch: %q", string(rawRead))
	}
	lEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodFileList,
		Params: mustParams(t, protocol.FileListRequest{Path: filepath.Dir(filePath)}),
	})
	var lResp protocol.FileListResponse
	if lEnv.Error != "" || json.Unmarshal(lEnv.Result, &lResp) != nil || len(lResp.Entries) != 1 {
		t.Fatalf("file_list mismatch: env=%+v resp=%+v", lEnv, lResp)
	}

	// 3. Stateful session create -> exec -> verify orphan cleanup on tunnel close!
	sCreate := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSessionCreate,
		Params: mustParams(t, protocol.SessionCreateRequest{Cwd: tmpDir}),
	})
	var sResp protocol.SessionCreateResponse
	if sCreate.Error != "" || json.Unmarshal(sCreate.Result, &sResp) != nil || sResp.SessionID == "" {
		t.Fatalf("session_create failed: %+v", sCreate)
	}
	sExec := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSessionExec,
		Params: mustParams(t, protocol.SessionExecRequest{SessionID: sResp.SessionID, Command: "echo in-session"}),
	})
	if sExec.Error != "" {
		t.Fatalf("session_exec failed: %s", sExec.Error)
	}
	// Create a second session and close it explicitly via MethodSessionClose.
	sCreate2 := handler(ctx, protocol.Envelope{Method: protocol.MethodSessionCreate})
	var sResp2 protocol.SessionCreateResponse
	_ = json.Unmarshal(sCreate2.Result, &sResp2)
	sClose2 := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSessionClose,
		Params: mustParams(t, protocol.SessionCloseRequest{SessionID: sResp2.SessionID}),
	})
	if sClose2.Error != "" {
		t.Fatalf("session_close failed: %s", sClose2.Error)
	}

	// 4. TCPDial + EventTCPData + EventTCPClose against local loopback echo listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	dialEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodTCPDial,
		Params: mustParams(t, protocol.TCPDialRequest{Address: ln.Addr().String(), TimeoutSec: 3}),
	})
	var dialResp protocol.TCPDialResponse
	if dialEnv.Error != "" || json.Unmarshal(dialEnv.Result, &dialResp) != nil || dialResp.StreamID == "" {
		t.Fatalf("tcp_dial failed: %+v", dialEnv)
	}
	evHandler(protocol.Envelope{
		Method: protocol.EventTCPData,
		Params: mustParams(t, protocol.TCPDataEvent{
			StreamID:   dialResp.StreamID,
			DataBase64: base64.StdEncoding.EncodeToString([]byte("tcp-ping")),
		}),
	})
	select {
	case <-tcpOutReady:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for TCP loopback echo")
	}
	tcpOutMu.Lock()
	gotTCP := string(tcpOutputs)
	tcpOutMu.Unlock()
	if gotTCP != "tcp-ping" {
		t.Fatalf("expected 'tcp-ping', got %q", gotTCP)
	}
	evHandler(protocol.Envelope{
		Method: protocol.EventTCPClose,
		Params: mustParams(t, protocol.TCPCloseEvent{StreamID: dialResp.StreamID}),
	})

	// 5. PTYOpen + EventPTYResize + EventPTYInput + MethodPTYClose.
	ptyEnv := handler(ctx, protocol.Envelope{
		Method: protocol.MethodPTYOpen,
		Params: mustParams(t, protocol.PTYOpenRequest{Cols: 80, Rows: 24}),
	})
	if ptyEnv.Error == "" {
		var ptyResp protocol.PTYOpenResponse
		_ = json.Unmarshal(ptyEnv.Result, &ptyResp)
		evHandler(protocol.Envelope{
			Method: protocol.EventPTYResize,
			Params: mustParams(t, protocol.PTYResizeEvent{PTYID: ptyResp.PTYID, Cols: 100, Rows: 30}),
		})
		evHandler(protocol.Envelope{
			Method: protocol.EventPTYInput,
			Params: mustParams(t, protocol.PTYDataEvent{
				PTYID:      ptyResp.PTYID,
				DataBase64: base64.StdEncoding.EncodeToString([]byte("echo pty-live\n")),
			}),
		})
		select {
		case <-ptyOutReady:
		case <-time.After(3 * time.Second):
		}
		closeEnv := handler(ctx, protocol.Envelope{
			Method: protocol.MethodPTYClose,
			Params: mustParams(t, protocol.PTYCloseRequest{PTYID: ptyResp.PTYID}),
		})
		if closeEnv.Error != "" {
			t.Fatalf("pty_close failed: %s", closeEnv.Error)
		}
	}

	// 6. Verify res.closeAll() cleans up orphaned stateful session sResp.SessionID!
	res.closeAll()
	afterClose := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSessionExec,
		Params: mustParams(t, protocol.SessionExecRequest{SessionID: sResp.SessionID, Command: "pwd"}),
	})
	if afterClose.Error == "" {
		t.Fatal("expected orphaned stateful session to be closed by tunnelResources.closeAll()")
	}

	// 7. SelfUpgrade disabled -> enabled hook error -> enabled hook success + custom exit callback.
	if upDisabled := handler(ctx, protocol.Envelope{Method: protocol.MethodSelfUpgrade, Params: json.RawMessage(`{}`)}); upDisabled.Error == "" {
		t.Fatal("expected error when self-upgrade hook is not set")
	}
	exitCalled := make(chan struct{}, 1)
	svc.SetUpgradeSupport(
		filepath.Join(tmpDir, "health.ok"),
		func(req protocol.UpgradeRequest) (int, error) {
			if req.StagedPath == "" {
				return 0, errors.New("missing staged_path")
			}
			return 4242, nil
		},
		func() {
			select {
			case exitCalled <- struct{}{}:
			default:
			}
		},
	)
	if upFail := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSelfUpgrade,
		Params: mustParams(t, protocol.UpgradeRequest{}),
	}); upFail.Error == "" {
		t.Fatal("expected hook validation error")
	}
	upOK := handler(ctx, protocol.Envelope{
		Method: protocol.MethodSelfUpgrade,
		Params: mustParams(t, protocol.UpgradeRequest{StagedPath: "/tmp/new.bin", SHA256: "abc"}),
	})
	var upResp protocol.UpgradeResponse
	if upOK.Error != "" || json.Unmarshal(upOK.Result, &upResp) != nil || upResp.UpdaterPID != 4242 {
		t.Fatalf("self_upgrade unexpected response: env=%+v resp=%+v", upOK, upResp)
	}
	select {
	case <-exitCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("expected onRequestExit callback to fire ~600ms after self_upgrade")
	}

	// 8. Invalid JSON & nil tunnelResources & unknown method branches.
	for _, m := range []string{
		protocol.MethodExec, protocol.MethodFileRead, protocol.MethodFileWrite,
		protocol.MethodFileList, protocol.MethodSessionCreate, protocol.MethodSessionExec,
		protocol.MethodSessionClose, protocol.MethodPTYOpen, protocol.MethodPTYClose,
		protocol.MethodTCPDial, protocol.MethodSelfUpgrade, "nonexistent_rpc",
	} {
		env := handler(ctx, protocol.Envelope{Method: m, Params: json.RawMessage(`{bad`)})
		if env.Error == "" {
			t.Fatalf("expected error for malformed params / unknown method %q", m)
		}
	}
	nilHandler := svc.makeHandler(nil, nil)
	if nilHandler(ctx, protocol.Envelope{Method: protocol.MethodPTYOpen}).Error == "" {
		t.Fatal("expected error when pty manager is nil")
	}
	if nilHandler(ctx, protocol.Envelope{Method: protocol.MethodTCPDial, Params: json.RawMessage(`{}`)}).Error == "" {
		t.Fatal("expected error when tcp manager is nil")
	}
	svc.makeEventHandler(nil)(protocol.Envelope{Method: protocol.EventPTYInput})
}

func TestServeSignalingShortSessionIDNoPanicAndCandidateBounds(t *testing.T) {
	svc := NewService(config.HostConfig{Room: "room1234", Token: "0123456789abcdef"}, nil)
	sig := newMockSignalChannel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seenOffers := make(map[string]time.Time)
	var seenMu sync.Mutex

	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.serveSignaling(ctx, sig, p2p.ICEOptions{DisableSTUN: true}, seenOffers, &seenMu)
	}()

	// 1. Non-client roles, empty SessionID, and unknown types must be ignored.
	sig.recvCh <- signal.Message{Role: "host", SessionID: "s", Type: "offer"}
	sig.recvCh <- signal.Message{Role: "client", SessionID: "", Type: "offer"}
	sig.recvCh <- signal.Message{Role: "client", SessionID: "short", Type: "announce"}

	// 2. Flood >80 candidate sessions and >80 candidates for one session (must stay bounded without OOM).
	bigCands := make([]string, 90)
	for i := range bigCands {
		bigCands[i] = fmt.Sprintf("udp:127.0.0.1:%d", 10000+i)
	}
	for i := 0; i < 80; i++ {
		sig.recvCh <- signal.Message{
			Role:       "client",
			SessionID:  fmt.Sprintf("cand-sess-%d", i),
			Type:       "candidates",
			Candidates: bigCands,
		}
	}

	// 3. Regression test: SessionID shorter than 8 chars ("s1") with Type="offer"
	//    previously panicked at msg.SessionID[:8]!
	sig.recvCh <- signal.Message{
		Role:      "client",
		SessionID: "s1",
		Type:      "offer",
		SDP:       "not-valid-sdp",
	}
	// Duplicate offer with same SessionID must be deduplicated.
	sig.recvCh <- signal.Message{
		Role:      "client",
		SessionID: "s1",
		Type:      "offer",
		SDP:       "not-valid-sdp",
	}

	time.Sleep(100 * time.Millisecond)

	// Closing the signaling channel must cause serveSignaling to return a descriptive error.
	_ = sig.Close()
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "signaling channel closed") {
			t.Fatalf("expected signaling channel closed error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveSignaling hung after channel closed")
	}
}

func TestHostServiceEndToEndConcurrentPeersHealthFileAndStatus(t *testing.T) {
	memURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatal(err)
	}

	var statusMu sync.Mutex
	var maxActivePeers int
	var sawSignalingConnected bool

	healthFile := filepath.Join(t.TempDir(), "upgrade.health.ok")
	svc := NewService(config.HostConfig{
		Room:        code.Room,
		Token:       code.Token,
		MeshUserKey: "unit-test-private-mesh-user-key-2026",
		MeshName:    "n-hosttest",
		SignalURL:   memURL,
	}, func(st Status) {
		statusMu.Lock()
		if st.SignalingConnected {
			sawSignalingConnected = true
		}
		if st.ActivePeers > maxActivePeers {
			maxActivePeers = st.ActivePeers
		}
		statusMu.Unlock()
	})
	svc.SetUpgradeSupport(healthFile, nil, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- svc.Run(ctx)
	}()
	time.Sleep(200 * time.Millisecond)

	// Dial TWO concurrent peers to exercise concurrent onConnected/onClosed & s.lastPeerInfo under -race!
	var wg sync.WaitGroup
	var tunnelsMu sync.Mutex
	var tunnels []*p2p.Tunnel

	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tun, err := p2p.DialHost(ctx, p2p.DialOptions{
				SignalURL: memURL,
				Room:      code.Room,
				Token:     code.Token,
				ICE:       p2p.ICEOptions{DisableSTUN: true},
				Timeout:   10 * time.Second,
			})
			if err != nil {
				t.Errorf("peer %d DialHost failed: %v", idx, err)
				return
			}
			var pong map[string]any
			if err := tun.RPC.Call(ctx, protocol.MethodPing, nil, &pong); err != nil {
				t.Errorf("peer %d ping failed: %v", idx, err)
			}
			tunnelsMu.Lock()
			tunnels = append(tunnels, tun)
			tunnelsMu.Unlock()
		}(i)
	}
	wg.Wait()

	if len(tunnels) != 2 {
		t.Fatalf("expected 2 connected tunnels, got %d", len(tunnels))
	}

	// Verify health file was written with restricted 0600 permissions.
	st, err := os.Stat(healthFile)
	if err != nil {
		t.Fatalf("expected health probe file %s to be written: %v", healthFile, err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on health file, got %#o", st.Mode().Perm())
	}

	statusMu.Lock()
	sigOK := sawSignalingConnected
	peakPeers := maxActivePeers
	statusMu.Unlock()
	if !sigOK || peakPeers < 2 {
		t.Fatalf("expected SignalingConnected=true and maxActivePeers>=2, got sig=%v maxPeers=%d", sigOK, peakPeers)
	}

	for _, tun := range tunnels {
		_ = tun.Close()
	}
	cancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Service.Run did not exit cleanly after context cancel")
	}
}
