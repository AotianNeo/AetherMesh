package daemon

import (
	"bytes"
	"context"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/host"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/signal"
)

func shortUnixSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "am-d-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func newInMemoryTunnelPair(t *testing.T, hostHandler func(hostRPC *protocol.RPCChannel) protocol.RequestHandler) (clientTun *p2p.Tunnel, hostRPC *protocol.RPCChannel) {
	t.Helper()
	c2h := make(chan []byte, 512)
	h2c := make(chan []byte, 512)
	stopPump := make(chan struct{})
	var stopOnce sync.Once
	closePumps := func() {
		stopOnce.Do(func() { close(stopPump) })
	}

	clientRPC := protocol.NewRPCChannel(func(data []byte) error {
		cp := append([]byte(nil), data...)
		select {
		case c2h <- cp:
		case <-stopPump:
		}
		return nil
	}, nil)

	hostRPC = protocol.NewRPCChannel(func(data []byte) error {
		cp := append([]byte(nil), data...)
		select {
		case h2c <- cp:
		case <-stopPump:
		}
		return nil
	}, func(ctx context.Context, req protocol.Envelope) protocol.Envelope {
		if hostHandler == nil {
			return protocol.Envelope{Error: "no handler"}
		}
		return hostHandler(hostRPC)(ctx, req)
	})

	go func() {
		for {
			select {
			case <-stopPump:
				return
			case f := <-c2h:
				hostRPC.OnFrame(f)
			}
		}
	}()
	go func() {
		for {
			select {
			case <-stopPump:
				return
			case f := <-h2c:
				clientRPC.OnFrame(f)
			}
		}
	}()

	tun := p2p.NewCustomTunnel(clientRPC, func() error {
		closePumps()
		hostRPC.Close()
		return nil
	}, protocol.ConnInfo{
		Transport:       "mem-loopback",
		ICEState:        "connected",
		LocalCandidate:  "127.0.0.1:1000",
		RemoteCandidate: "127.0.0.1:2000",
		DirectP2P:       true,
	})
	t.Cleanup(func() {
		closePumps()
		_ = tun.Close()
		hostRPC.Close()
	})
	return tun, hostRPC
}

func startUnixDaemonHTTPServer(t *testing.T, d *Daemon) string {
	t.Helper()
	sockPath := shortUnixSocketPath(t, "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", d.handleRPC)
	mux.HandleFunc("/pty", d.handlePTY)
	mux.HandleFunc("/tcp", d.handleTCP)
	mux.HandleFunc("/status", d.handleStatus)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sockPath
}

func TestDaemonHTTPHandlersStatusAndCallViaTunnel(t *testing.T) {
	if err := CallViaTunnel(context.Background(), nil, protocol.MethodPing, nil, nil); err == nil {
		t.Fatal("expected error on nil tunnel in CallViaTunnel")
	}

	tun, _ := newInMemoryTunnelPair(t, func(_ *protocol.RPCChannel) protocol.RequestHandler {
		return func(_ context.Context, req protocol.Envelope) protocol.Envelope {
			if req.Method == protocol.MethodPing {
				raw, _ := json.Marshal(map[string]any{"pong": true})
				return protocol.Envelope{Result: raw}
			}
			return protocol.Envelope{Error: "unsupported: " + req.Method}
		}
	})

	var pingOut map[string]bool
	if err := CallViaTunnel(context.Background(), tun, protocol.MethodPing, nil, &pingOut); err != nil || !pingOut["pong"] {
		t.Fatalf("CallViaTunnel failed: out=%v err=%v", pingOut, err)
	}

	d := New(p2p.DialOptions{}, "")
	if d.sockPath == "" || !strings.HasSuffix(d.sockPath, "daemon.sock") {
		t.Fatalf("unexpected DefaultSocketPath: %q", d.sockPath)
	}
	sockPath := startUnixDaemonHTTPServer(t, d)
	sockCli := NewSocketClient(sockPath)
	defer sockCli.Close()

	// 1. Disconnected tunnel -> /status reports connected=false and /rpc returns error.
	resp, err := sockCli.httpCli.Get("http://unix/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	var stMap map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&stMap)
	_ = resp.Body.Close()
	if stMap["connected"] != false {
		t.Fatalf("expected connected=false when tunnel nil, got %+v", stMap)
	}
	if err := sockCli.Call(context.Background(), protocol.MethodPing, nil, nil); err == nil {
		t.Fatal("expected RPC error when daemon tunnel is disconnected")
	}

	// 2. Method guard & invalid JSON on /rpc.
	getResp, err := sockCli.httpCli.Get("http://unix/rpc")
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /rpc, got %d", getResp.StatusCode)
	}
	badResp, err := sockCli.httpCli.Post("http://unix/rpc", "application/json", strings.NewReader("{bad"))
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", badResp.StatusCode)
	}

	// 3. Attach tunnel -> /status connected=true, RPC round-trip & remote error propagation.
	d.setTunnel(tun)
	resp2, err := sockCli.httpCli.Get("http://unix/status")
	if err != nil {
		t.Fatal(err)
	}
	stMap = nil
	_ = json.NewDecoder(resp2.Body).Decode(&stMap)
	_ = resp2.Body.Close()
	if stMap["connected"] != true {
		t.Fatalf("expected connected=true, got %+v", stMap)
	}

	var rpcPing map[string]bool
	if err := sockCli.Call(context.Background(), protocol.MethodPing, map[string]int{"seq": 1}, &rpcPing); err != nil || !rpcPing["pong"] {
		t.Fatalf("sockCli.Call(ping) failed: %v (%v)", err, rpcPing)
	}
	if err := sockCli.Call(context.Background(), "bad_method", nil, nil); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected remote error propagation, got %v", err)
	}
}

func TestEarlyBannerAndConcurrentPTYAndTCPInSocketAndDirectModes(t *testing.T) {
	var ptySeq atomic.Int32
	var tcpSeq atomic.Int32
	var gotResizes atomic.Int32

	var lastInputMu sync.Mutex
	ptyInputs := make(map[string][]byte)
	tcpInputs := make(map[string][]byte)

	tun, hostRPC := newInMemoryTunnelPair(t, func(hRPC *protocol.RPCChannel) protocol.RequestHandler {
		return func(_ context.Context, req protocol.Envelope) protocol.Envelope {
			switch req.Method {
			case protocol.MethodPTYOpen:
				id := fmt.Sprintf("pty-%d", ptySeq.Add(1))
				// Deliberately emit initial prompt BEFORE returning PTYOpenResponse (early event race!).
				_ = hRPC.SendEvent(protocol.EventPTYOutput, protocol.PTYDataEvent{
					PTYID:      id,
					DataBase64: base64.StdEncoding.EncodeToString([]byte("PROMPT> ")),
				})
				raw, _ := json.Marshal(protocol.PTYOpenResponse{PTYID: id, Shell: "sh", Cwd: "/tmp"})
				return protocol.Envelope{Result: raw}
			case protocol.MethodPTYClose:
				raw, _ := json.Marshal(map[string]any{"closed": true})
				return protocol.Envelope{Result: raw}
			case protocol.MethodTCPDial:
				var p protocol.TCPDialRequest
				_ = json.Unmarshal(req.Params, &p)
				id := fmt.Sprintf("tcp-%d", tcpSeq.Add(1))
				// Deliberately emit server-speaks-first greeting BEFORE returning TCPDialResponse!
				greeting := "SSH-2.0-Mock_" + p.Address + "\n"
				_ = hRPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
					StreamID:   id,
					DataBase64: base64.StdEncoding.EncodeToString([]byte(greeting)),
				})
				raw, _ := json.Marshal(protocol.TCPDialResponse{StreamID: id, RemoteAddr: p.Address})
				return protocol.Envelope{Result: raw}
			default:
				return protocol.Envelope{Error: "unexpected method: " + req.Method}
			}
		}
	})

	hostRPC.SetEventHandler(func(ev protocol.Envelope) {
		switch ev.Method {
		case protocol.EventPTYInput:
			var p protocol.PTYDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				raw, _ := base64.StdEncoding.DecodeString(p.DataBase64)
				lastInputMu.Lock()
				ptyInputs[p.PTYID] = append(ptyInputs[p.PTYID], raw...)
				lastInputMu.Unlock()
				// Echo back + exit when "exit\n" is sent.
				_ = hostRPC.SendEvent(protocol.EventPTYOutput, protocol.PTYDataEvent{
					PTYID:      p.PTYID,
					DataBase64: base64.StdEncoding.EncodeToString(raw),
				})
				if bytes.Contains(raw, []byte("exit")) {
					_ = hostRPC.SendEvent(protocol.EventPTYExit, protocol.PTYExitEvent{
						PTYID:    p.PTYID,
						ExitCode: 7,
					})
				}
			}
		case protocol.EventPTYResize:
			gotResizes.Add(1)
		case protocol.EventTCPData:
			var p protocol.TCPDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				raw, _ := base64.StdEncoding.DecodeString(p.DataBase64)
				lastInputMu.Lock()
				tcpInputs[p.StreamID] = append(tcpInputs[p.StreamID], raw...)
				lastInputMu.Unlock()
				// Echo uppercase + close.
				_ = hostRPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
					StreamID:   p.StreamID,
					DataBase64: base64.StdEncoding.EncodeToString(bytes.ToUpper(raw)),
				})
				_ = hostRPC.SendEvent(protocol.EventTCPClose, protocol.TCPCloseEvent{StreamID: p.StreamID})
			}
		}
	})

	// --- Part A: Unix Socket Daemon mode (/pty and /tcp early banner + full duplex) ---
	d := New(p2p.DialOptions{}, "")
	d.setTunnel(tun)
	sockPath := startUnixDaemonHTTPServer(t, d)
	sockCli := NewSocketClient(sockPath)
	defer sockCli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	ptyS, err := sockCli.OpenPTY(ctx, protocol.PTYOpenRequest{Shell: "sh", Cols: 100, Rows: 30})
	if err != nil {
		t.Fatalf("sockCli.OpenPTY: %v", err)
	}
	defer ptyS.Close()

	// Must receive the staged early "PROMPT> " output!
	select {
	case first := <-ptyS.Output:
		if string(first) != "PROMPT> " {
			t.Fatalf("expected early staged 'PROMPT> ', got %q", string(first))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for staged early PTY output over socket daemon")
	}

	if err := ptyS.Resize(132, 40); err != nil {
		t.Fatalf("ptyS.Resize: %v", err)
	}
	if err := ptyS.Write([]byte("exit\n")); err != nil {
		t.Fatalf("ptyS.Write: %v", err)
	}
	select {
	case exitEv := <-ptyS.Exit:
		if exitEv.ExitCode != 7 {
			t.Fatalf("expected exit code 7, got %+v", exitEv)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PTY exit event")
	}

	tcpConn, err := sockCli.DialTCP(ctx, "127.0.0.1:22")
	if err != nil {
		t.Fatalf("sockCli.DialTCP: %v", err)
	}
	defer tcpConn.Close()
	if _, err := tcpConn.Write([]byte("hello")); err != nil {
		t.Fatalf("tcpConn.Write: %v", err)
	}
	allTCP, err := io.ReadAll(tcpConn)
	if err != nil {
		t.Fatalf("io.ReadAll(tcpConn): %v", err)
	}
	if string(allTCP) != "SSH-2.0-Mock_127.0.0.1:22\nHELLO" {
		t.Fatalf("socket TCP stream lost early greeting or echo: got %q", string(allTCP))
	}

	// --- Part B: Direct Client mode with CONCURRENT OpenPTY + 2x DialTCP on the SAME Client ---
	// Regression test: previously OpenPTY and DialTCP overwrote c.tunnel.RPC.SetEventHandler!
	directTun, directHostRPC := newInMemoryTunnelPair(t, func(hRPC *protocol.RPCChannel) protocol.RequestHandler {
		return func(_ context.Context, req protocol.Envelope) protocol.Envelope {
			switch req.Method {
			case protocol.MethodPTYOpen:
				id := fmt.Sprintf("dpty-%d", ptySeq.Add(1))
				_ = hRPC.SendEvent(protocol.EventPTYOutput, protocol.PTYDataEvent{
					PTYID:      id,
					DataBase64: base64.StdEncoding.EncodeToString([]byte("DIRECT$ ")),
				})
				raw, _ := json.Marshal(protocol.PTYOpenResponse{PTYID: id, Shell: "bash", Cwd: "/"})
				return protocol.Envelope{Result: raw}
			case protocol.MethodPTYClose:
				raw, _ := json.Marshal(map[string]any{"closed": true})
				return protocol.Envelope{Result: raw}
			case protocol.MethodTCPDial:
				var p protocol.TCPDialRequest
				_ = json.Unmarshal(req.Params, &p)
				id := fmt.Sprintf("dtcp-%d", tcpSeq.Add(1))
				_ = hRPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
					StreamID:   id,
					DataBase64: base64.StdEncoding.EncodeToString([]byte("BANNER:" + p.Address + "|")),
				})
				raw, _ := json.Marshal(protocol.TCPDialResponse{StreamID: id, RemoteAddr: p.Address})
				return protocol.Envelope{Result: raw}
			default:
				return protocol.Envelope{Error: "unknown"}
			}
		}
	})
	directHostRPC.SetEventHandler(func(ev protocol.Envelope) {
		switch ev.Method {
		case protocol.EventPTYInput:
			var p protocol.PTYDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				_ = directHostRPC.SendEvent(protocol.EventPTYOutput, p)
				_ = directHostRPC.SendEvent(protocol.EventPTYExit, protocol.PTYExitEvent{PTYID: p.PTYID, ExitCode: 0})
			}
		case protocol.EventTCPData:
			var p protocol.TCPDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				raw, _ := base64.StdEncoding.DecodeString(p.DataBase64)
				_ = directHostRPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
					StreamID:   p.StreamID,
					DataBase64: base64.StdEncoding.EncodeToString(bytes.ToUpper(raw)),
				})
				_ = directHostRPC.SendEvent(protocol.EventTCPClose, protocol.TCPCloseEvent{StreamID: p.StreamID})
			}
		}
	})

	directCli := &Client{tunnel: directTun}
	defer directCli.Close()

	dPTY, err := directCli.OpenPTY(ctx, protocol.PTYOpenRequest{Shell: "bash"})
	if err != nil {
		t.Fatalf("directCli.OpenPTY: %v", err)
	}
	defer dPTY.Close()

	// Open two concurrent TCP streams AFTER OpenPTY to verify dPTY's handler is NOT clobbered!
	c1, err := directCli.DialTCP(ctx, "svc-a:80")
	if err != nil {
		t.Fatalf("directCli.DialTCP(1): %v", err)
	}
	defer c1.Close()

	c2, err := directCli.DialTCP(ctx, "svc-b:443")
	if err != nil {
		t.Fatalf("directCli.DialTCP(2): %v", err)
	}
	defer c2.Close()

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		_ = dPTY.Resize(80, 24)
		_ = dPTY.Write([]byte("ls"))
		var out bytes.Buffer
		for {
			select {
			case b := <-dPTY.Output:
				out.Write(b)
			case ev := <-dPTY.Exit:
				for {
					select {
					case b := <-dPTY.Output:
						out.Write(b)
					default:
						if ev.ExitCode != 0 || !strings.Contains(out.String(), "DIRECT$ ls") {
							t.Errorf("direct PTY output mismatch: %q (ev=%+v)", out.String(), ev)
						}
						return
					}
				}
			case <-time.After(3 * time.Second):
				t.Errorf("direct PTY timed out (handler clobbered?)")
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = c1.Write([]byte("one"))
		b, err := io.ReadAll(c1)
		if err != nil || string(b) != "BANNER:svc-a:80|ONE" {
			t.Errorf("direct TCP 1 mismatch: %q err=%v", string(b), err)
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = c2.Write([]byte("two"))
		b, err := io.ReadAll(c2)
		if err != nil || string(b) != "BANNER:svc-b:443|TWO" {
			t.Errorf("direct TCP 2 mismatch: %q err=%v", string(b), err)
		}
	}()
	wg.Wait()
}

func TestDaemonConnectAndServeEndToEndOverMemoryBus(t *testing.T) {
	memURL, closeBus := signal.NewMemoryBus()
	defer closeBus()

	code, err := config.GeneratePairCode()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	svc := host.NewService(config.HostConfig{
		Room:      code.Room,
		Token:     code.Token,
		SignalURL: memURL,
	}, nil)
	go func() { _ = svc.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)

	sockPath := shortUnixSocketPath(t, "live.sock")
	d := New(p2p.DialOptions{
		SignalURL: memURL,
		Room:      code.Room,
		Token:     code.Token,
		ICE:       p2p.ICEOptions{DisableSTUN: true},
		Timeout:   10 * time.Second,
	}, sockPath)

	daemonErr := make(chan error, 1)
	go func() {
		daemonErr <- d.ConnectAndServe(ctx)
	}()

	// Wait for daemon Unix socket to come ready.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(sockPath); err == nil {
			if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 permissions on daemon Unix socket, got %#o", st.Mode().Perm())
			}
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	cli := NewSocketClient(sockPath)
	defer cli.Close()
	var sys protocol.SysInfoResponse
	if err := cli.Call(ctx, protocol.MethodSysInfo, nil, &sys); err != nil {
		t.Fatalf("ConnectAndServe RPC sysinfo failed: %v", err)
	}
	if sys.Hostname == "" {
		t.Fatalf("expected populated SysInfoResponse, got %+v", sys)
	}

	cancel()
	select {
	case err := <-daemonErr:
		if err != nil {
			t.Fatalf("ConnectAndServe returned unexpected error on clean cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ConnectAndServe did not shut down promptly on context cancel")
	}
}
