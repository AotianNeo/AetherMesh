package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func shortUnixSocketPath(t *testing.T) string {
	t.Helper()
	// Keep Unix socket path short (<104 bytes on macOS/BSD).
	dir, err := os.MkdirTemp("/tmp", "am-dmn-*")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	return filepath.Join(dir, "m.sock")
}

func startConnectedPairForDaemonTest(t *testing.T, userKey string) (*Node, *Node, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	sigURL, closeBus := signal.NewMemoryBus()
	t.Cleanup(closeBus)

	nodeA := NewNode(Config{
		NodeID:           "dmn-a",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		OTACacheDir:      t.TempDir(),
	}, p2p.ICEOptions{DisableSTUN: true})
	nodeB := NewNode(Config{
		NodeID:           "dmn-b",
		UserKey:          userKey,
		PrivateOnly:      true,
		SignalURLs:       []string{sigURL},
		CanRelay:         true,
		TransportMode:    "tcp",
		DirectListenAddr: "127.0.0.1:0",
		OTACacheDir:      t.TempDir(),
	}, p2p.ICEOptions{DisableSTUN: true})

	if err := nodeA.Start(ctx); err != nil {
		t.Fatalf("nodeA.Start: %v", err)
	}
	t.Cleanup(func() { _ = nodeA.Close() })
	if err := nodeB.Start(ctx); err != nil {
		t.Fatalf("nodeB.Start: %v", err)
	}
	t.Cleanup(func() { _ = nodeB.Close() })

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ready := false
		for _, p := range nodeA.Peers() {
			if p.NodeID == "dmn-b" && p.Direct {
				ready = true
				break
			}
		}
		if ready && nodeA.PFSKeyID("dmn-b") != "" {
			return nodeA, nodeB, ctx
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatalf("daemon test peers failed to converge: %+v", nodeA.Peers())
	return nil, nil, nil
}

func waitLocalSocketReady(t *testing.T, cli *LocalClient, ctx context.Context) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if self, _, err := cli.Peers(ctx); err == nil && self != "" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("local daemon socket %s did not become ready", cli.sockPath)
}

func TestLocalDaemonControlPlaneRPCChatOTAAndStreams(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket control plane test runs on POSIX")
	}
	if p := DefaultMeshSocketPath(); !strings.HasSuffix(p, "mesh.sock") {
		t.Fatalf("unexpected DefaultMeshSocketPath: %q", p)
	}
	if defCli := NewLocalClient(""); defCli.sockPath != DefaultMeshSocketPath() {
		t.Fatalf("expected NewLocalClient(\"\") to use DefaultMeshSocketPath, got %q", defCli.sockPath)
	}

	nodeA, nodeB, ctx := startConnectedPairForDaemonTest(t, "daemon-control-plane-key-2026")

	// Configure OTA publisher/signer keys on nodeA so /ota/push can sign & stage locally.
	pubHex, privKey, err := GenerateOTAKeypair()
	if err != nil {
		t.Fatalf("GenerateOTAKeypair: %v", err)
	}
	if err := nodeA.SetOTAPublisherPublicKey(pubHex); err != nil {
		t.Fatalf("SetOTAPublisherPublicKey: %v", err)
	}
	if err := nodeA.SetOTASignerPrivateKey(privKey); err != nil {
		t.Fatalf("SetOTASignerPrivateKey: %v", err)
	}

	sockPath := shortUnixSocketPath(t)
	srvCtx, srvCancel := context.WithCancel(ctx)
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- ServeLocalSocket(srvCtx, nodeA, sockPath)
	}()
	t.Cleanup(func() {
		srvCancel()
		<-srvErrCh
	})

	cli := NewLocalClient(sockPath)
	waitLocalSocketReady(t, cli, ctx)

	// 1. /peers
	self, peers, err := cli.Peers(ctx)
	if err != nil {
		t.Fatalf("cli.Peers: %v", err)
	}
	if self != "dmn-a" || len(peers) != 1 || peers[0].NodeID != "dmn-b" {
		t.Fatalf("unexpected Peers response: self=%q peers=%+v", self, peers)
	}

	// 2. /rpc valid call, remote method error, and malformed JSON 400.
	var pong map[string]any
	route, err := cli.Call(ctx, "dmn-b", protocol.MethodPing, map[string]any{"x": 1}, &pong)
	if err != nil {
		t.Fatalf("cli.Call(MethodPing): %v", err)
	}
	if ok, _ := pong["pong"].(bool); !ok || len(route) < 2 {
		t.Fatalf("unexpected RPC ping result=%+v route=%v", pong, route)
	}
	if _, err := cli.Call(ctx, "dmn-b", "nonexistent_method", nil, nil); err == nil {
		t.Fatalf("expected error from unknown remote RPC method")
	}
	rawResp, err := cli.httpCli.Post("http://unix/rpc", "application/json", strings.NewReader("{bad-json"))
	if err != nil {
		t.Fatalf("post malformed /rpc: %v", err)
	}
	_ = rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed /rpc JSON, got %d", rawResp.StatusCode)
	}

	// 3. /chat SendChat + ChatHistory + validation & 405 errors.
	sentMsg, chatVia, err := cli.SendChat(ctx, "dmn-b", "hello over unix socket")
	if err != nil {
		t.Fatalf("cli.SendChat: %v", err)
	}
	if sentMsg.Text != "hello over unix socket" || len(chatVia) < 2 {
		t.Fatalf("unexpected SendChat result: msg=%+v via=%v", sentMsg, chatVia)
	}
	if _, _, err := cli.SendChat(ctx, "", ""); err == nil {
		t.Fatalf("expected error for empty target/text in SendChat")
	}
	reqPutChat, _ := http.NewRequestWithContext(ctx, http.MethodPut, "http://unix/chat", nil)
	putResp, err := cli.httpCli.Do(reqPutChat)
	if err != nil {
		t.Fatalf("PUT /chat: %v", err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for PUT /chat, got %d", putResp.StatusCode)
	}
	hist, err := cli.ChatHistory(ctx)
	if err != nil || len(hist) != 1 || hist[0].Text != "hello over unix socket" {
		t.Fatalf("unexpected ChatHistory: err=%v hist=%+v", err, hist)
	}
	if bHist := nodeB.ChatHistory(); len(bHist) != 1 || bHist[0].From != "dmn-a" {
		t.Fatalf("expected nodeB to receive chat from dmn-a, got %+v", bHist)
	}

	// 4. /ota/status & /ota/push (valid push + invalid base64 + 405).
	otaSt, err := cli.LocalOTAStatus(ctx)
	if err != nil {
		t.Fatalf("cli.LocalOTAStatus: %v", err)
	}
	if otaSt.CurrentVersion == "" {
		t.Fatalf("expected non-empty CurrentVersion in OTAStatus")
	}
	getPushResp, err := cli.httpCli.Get("http://unix/ota/push")
	if err != nil {
		t.Fatalf("GET /ota/push: %v", err)
	}
	_ = getPushResp.Body.Close()
	if getPushResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /ota/push, got %d", getPushResp.StatusCode)
	}
	badB64Resp, err := cli.httpCli.Post("http://unix/ota/push", "application/json",
		strings.NewReader(`{"version":"v99.0.0","artifacts_b64":{"linux/amd64":"!!!not-base64!!!"}}`))
	if err != nil {
		t.Fatalf("POST invalid base64 /ota/push: %v", err)
	}
	_ = badB64Resp.Body.Close()
	if badB64Resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid base64 /ota/push, got %d", badB64Resp.StatusCode)
	}
	if _, err := cli.OTAPush(ctx, "v99.1.0", map[string][]byte{"linux/amd64/bad": []byte("x")}); err == nil {
		t.Fatalf("expected OTAPush invalid variant error")
	}
	manifest, err := cli.OTAPush(ctx, "v99.1.0", map[string][]byte{
		"linux/amd64/full": []byte("fake-ota-binary-payload"),
	})
	if err != nil {
		t.Fatalf("cli.OTAPush: %v", err)
	}
	if manifest.Version != "v99.1.0" {
		t.Fatalf("unexpected OTAPush manifest version: %+v", manifest)
	}

	// 5. /tcp DialTCP echo + LocalClient.StreamWriteFile & StreamReadFileToWriter.
	if _, err := cli.DialTCP(ctx, "", ""); err == nil {
		t.Fatalf("expected DialTCP with empty target/addr to fail")
	}
	echoLn := startEchoServer(t)
	tcpConn, err := cli.DialTCP(ctx, "dmn-b", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("cli.DialTCP: %v", err)
	}
	echoMsg := bytes.Repeat([]byte("unix-hijack-tcp-ok-"), 512)
	go func() { _, _ = tcpConn.Write(echoMsg) }()
	gotEcho := make([]byte, len(echoMsg))
	if _, err := io.ReadFull(tcpConn, gotEcho); err != nil {
		t.Fatalf("io.ReadFull(cli.DialTCP): %v", err)
	}
	_ = tcpConn.Close()
	if !bytes.Equal(gotEcho, echoMsg) {
		t.Fatalf("cli.DialTCP echoed payload mismatch")
	}

	filePayload := make([]byte, 192*1024+333)
	if _, err := rand.Read(filePayload); err != nil {
		t.Fatal(err)
	}
	remoteFile := filepath.Join(t.TempDir(), "via-daemon", "blob.bin")
	var progCalls int
	if err := cli.StreamWriteFile(ctx, "dmn-b", remoteFile, filePayload, func(sent, total int64) {
		if sent > 0 && total == int64(len(filePayload)) {
			progCalls++
		}
	}); err != nil {
		t.Fatalf("cli.StreamWriteFile: %v", err)
	}
	if progCalls == 0 {
		t.Fatalf("expected StreamWriteFile progress callbacks")
	}
	var dlBuf bytes.Buffer
	fsz, trunc, err := cli.StreamReadFileToWriter(ctx, "dmn-b", remoteFile, 1<<20, &dlBuf, nil)
	if err != nil {
		t.Fatalf("cli.StreamReadFileToWriter: %v", err)
	}
	if trunc || fsz != int64(len(filePayload)) || !bytes.Equal(dlBuf.Bytes(), filePayload) {
		t.Fatalf("cli.StreamReadFileToWriter mismatch: fsz=%d trunc=%v eq=%v", fsz, trunc, bytes.Equal(dlBuf.Bytes(), filePayload))
	}
}

func TestLocalDaemonOpenShellAndHijackShutdown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket control plane test runs on POSIX")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Connect daemonNode to an in-memory mock neighbor that speaks MethodPTYOpen / EventPTY*
	// so OpenShell is tested deterministically in milliseconds without spawning external binaries.
	daemonNode := NewNode(Config{
		NodeID: "pty-cli-node",
	}, p2p.ICEOptions{DisableSTUN: true})
	daemonNode.ctx, daemonNode.cancel = context.WithCancel(ctx)
	defer daemonNode.Close()

	cA, cB := newMemPipeFrameConnPair(
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41001},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41002},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41002},
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 41001},
	)
	tunA := daemonNode.wrapFrameConnAsTunnel("mock-pty-peer", cA)
	daemonNode.registerNeighbor("mock-pty-peer", tunA)

	var peerRPC *protocol.RPCChannel
	gotResizeCh := make(chan protocol.PTYResizeEvent, 4)
	gotCloseCh := make(chan string, 4)
	peerRPC = protocol.NewRPCChannel(func(frame []byte) error {
		return cB.WriteFrame(frame)
	}, nil)
	peerRPC.SetEventHandler(func(ev protocol.Envelope) {
		if ev.Method != protocol.EventMeshPacket {
			return
		}
		var pkt Packet
		if json.Unmarshal(ev.Params, &pkt) != nil {
			return
		}
		switch pkt.Envelope.Type {
		case "req":
			switch pkt.Envelope.Method {
			case protocol.MethodPTYOpen:
				res, _ := json.Marshal(protocol.PTYOpenResponse{PTYID: "pty-sim-1", Shell: "sh"})
				reply := Packet{
					PacketID: "r1",
					Src:      "mock-pty-peer",
					Dst:      daemonNode.RouteID(),
					TTL:      DefaultTTL,
					Envelope: protocol.Envelope{ID: pkt.Envelope.ID, Type: "resp", Result: res},
				}
				_ = peerRPC.SendEvent(protocol.EventMeshPacket, reply)
			case protocol.MethodPTYClose:
				var req protocol.PTYCloseRequest
				_ = json.Unmarshal(pkt.Envelope.Params, &req)
				select {
				case gotCloseCh <- req.PTYID:
				default:
				}
				res, _ := json.Marshal(map[string]any{"closed": true})
				reply := Packet{
					PacketID: "r2",
					Src:      "mock-pty-peer",
					Dst:      daemonNode.RouteID(),
					TTL:      DefaultTTL,
					Envelope: protocol.Envelope{ID: pkt.Envelope.ID, Type: "resp", Result: res},
				}
				_ = peerRPC.SendEvent(protocol.EventMeshPacket, reply)
			}
		case "event":
			switch pkt.Envelope.Method {
			case protocol.EventPTYResize:
				var rz protocol.PTYResizeEvent
				if json.Unmarshal(pkt.Envelope.Params, &rz) == nil {
					select {
					case gotResizeCh <- rz:
					default:
					}
				}
			case protocol.EventPTYInput:
				var in protocol.PTYDataEvent
				if json.Unmarshal(pkt.Envelope.Params, &in) == nil {
					raw, _ := base64.StdEncoding.DecodeString(in.DataBase64)
					if strings.Contains(string(raw), "exit-now") {
						outParams, _ := json.Marshal(protocol.PTYDataEvent{
							PTYID:      in.PTYID,
							DataBase64: base64.StdEncoding.EncodeToString([]byte("sim-output-ok\n")),
						})
						_ = peerRPC.SendEvent(protocol.EventMeshPacket, Packet{
							PacketID: "ev-out",
							Src:      "mock-pty-peer",
							Dst:      daemonNode.RouteID(),
							TTL:      DefaultTTL,
							Envelope: protocol.Envelope{Type: "event", Method: protocol.EventPTYOutput, Params: outParams},
						})
						exitParams, _ := json.Marshal(protocol.PTYExitEvent{
							PTYID:    in.PTYID,
							ExitCode: 7,
						})
						_ = peerRPC.SendEvent(protocol.EventMeshPacket, Packet{
							PacketID: "ev-exit",
							Src:      "mock-pty-peer",
							Dst:      daemonNode.RouteID(),
							TTL:      DefaultTTL,
							Envelope: protocol.Envelope{Type: "event", Method: protocol.EventPTYExit, Params: exitParams},
						})
					}
				}
			}
		}
	})
	go func() {
		defer cB.Close()
		for {
			f, err := cB.ReadFrame()
			if err != nil {
				return
			}
			peerRPC.OnFrame(f)
		}
	}()

	sockPath := shortUnixSocketPath(t)
	srvCtx, srvCancel := context.WithCancel(ctx)
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- ServeLocalSocket(srvCtx, daemonNode, sockPath)
	}()
	defer func() {
		srvCancel()
		<-srvDone
	}()

	cli := NewLocalClient(sockPath)
	waitLocalSocketReady(t, cli, ctx)

	// Missing target on /pty must return 400 error via dialUnixHijack.
	if _, err := cli.OpenShell(ctx, "", "sh", "", 80, 24, strings.NewReader(""), io.Discard, nil); err == nil {
		t.Fatalf("expected OpenShell with empty target to fail")
	}

	// Full interactive OpenShell round-trip: resize + stdin -> stdout + exit code 7 + unclosed resizeCh cleanup.
	pr, pw := io.Pipe()
	resizeCh := make(chan [2]int, 2) // Intentionally left unclosed to verify no goroutine leak.
	resizeCh <- [2]int{132, 43}
	go func() {
		time.Sleep(40 * time.Millisecond)
		_, _ = fmt.Fprintln(pw, "echo hi && exit-now")
		_ = pw.Close()
	}()
	var stdout bytes.Buffer
	code, err := cli.OpenShell(ctx, "mock-pty-peer", "sh", "/tmp", 80, 24, pr, &stdout, resizeCh)
	if err != nil {
		t.Fatalf("cli.OpenShell failed: %v", err)
	}
	if code != 7 {
		t.Fatalf("expected exit code 7, got %d", code)
	}
	if !strings.Contains(stdout.String(), "sim-output-ok") {
		t.Fatalf("unexpected OpenShell stdout: %q", stdout.String())
	}
	select {
	case rz := <-gotResizeCh:
		if rz.Cols != 132 || rz.Rows != 43 {
			t.Fatalf("unexpected resize event: %+v", rz)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for PTY resize event")
	}
	select {
	case closedID := <-gotCloseCh:
		if closedID != "pty-sim-1" {
			t.Fatalf("unexpected closed PTY ID: %q", closedID)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for deferred MethodPTYClose")
	}

	// Also verify OpenShell promptly honors caller context cancellation while idle.
	idlePR, idlePW := io.Pipe()
	defer idlePW.Close()
	cancelShellCtx, cancelShell := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancelShell()
	t0 := time.Now()
	_, _ = cli.OpenShell(cancelShellCtx, "mock-pty-peer", "sh", "", 80, 24, idlePR, io.Discard, nil)
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Fatalf("OpenShell took too long to unblock after ctx cancel: %v", elapsed)
	}
}
