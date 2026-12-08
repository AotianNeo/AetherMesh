package mesh

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/protocol"
)

// DefaultMeshSocketPath returns the Unix socket for the local Mesh daemon.
func DefaultMeshSocketPath() string {
	return filepath.Join(config.DefaultConfigDir(), "mesh.sock")
}

// LocalCallRequest targets a specific Mesh peer by NodeID.
type LocalCallRequest struct {
	Target string          `json:"target"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// LocalCallResponse returns the RPC result and the traversed Mesh route.
type LocalCallResponse struct {
	Result json.RawMessage `json:"result,omitempty"`
	Route  []string        `json:"route,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ServeLocalSocket exposes /peers and /rpc over a Unix domain socket for a running Mesh Node.
func ServeLocalSocket(ctx context.Context, node *Node, sockPath string) error {
	if sockPath == "" {
		sockPath = DefaultMeshSocketPath()
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		return fmt.Errorf("create mesh socket dir: %w", err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen mesh unix %s: %w", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o600)
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/peers", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"self":  node.NodeID(),
			"peers": node.Peers(),
		})
	})
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req LocalCallRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(LocalCallResponse{Error: "invalid json: " + err.Error()})
			return
		}
		var result json.RawMessage
		via, err := node.Call(r.Context(), req.Target, req.Method, req.Params, &result)
		if err != nil {
			_ = json.NewEncoder(w).Encode(LocalCallResponse{Route: via, Error: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(LocalCallResponse{Result: result, Route: via})
	})

	mux.HandleFunc("/chat", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": node.ChatHistory()})
			return
		}
		if r.Method == http.MethodPost {
			var req struct {
				Target string `json:"target"`
				Text   string `json:"text"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Target == "" || req.Text == "" {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "target and text are required"})
				return
			}
			msg, via, err := node.SendChat(r.Context(), req.Target, req.Text)
			if err != nil {
				w.WriteHeader(http.StatusBadGateway)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"message": msg, "route": via})
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	})

	mux.HandleFunc("/ota/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(node.OTAStatus())
	})

	mux.HandleFunc("/ota/push", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var req struct {
			Version   string            `json:"version"`
			Artifacts map[string]string `json:"artifacts_b64"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Version == "" || len(req.Artifacts) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "version and artifacts_b64 are required"})
			return
		}
		rawArts := make(map[string][]byte, len(req.Artifacts))
		for k, b64 := range req.Artifacts {
			data, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": fmt.Sprintf("decode %s: %v", k, err)})
				return
			}
			rawArts[k] = data
		}
		m, err := node.OTAStageAndPush(req.Version, rawArts)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"manifest": m})
	})

	mux.HandleFunc("/tcp", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		addr := r.URL.Query().Get("addr")
		if target == "" || addr == "" {
			http.Error(w, "target and addr are required", http.StatusBadRequest)
			return
		}
		remote, err := node.DialTCP(r.Context(), target, addr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = remote.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			_ = remote.Close()
			return
		}
		defer conn.Close()
		defer remote.Close()
		stopHijack := context.AfterFunc(ctx, func() {
			_ = conn.Close()
			_ = remote.Close()
		})
		defer stopHijack()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n")
		_ = brw.Flush()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(remote, brw)
			_ = remote.Close()
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(conn, remote)
			_ = conn.Close()
		}()
		wg.Wait()
	})

	mux.HandleFunc("/pty", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		target := q.Get("target")
		if target == "" {
			http.Error(w, "target is required", http.StatusBadRequest)
			return
		}
		cols, _ := strconv.Atoi(q.Get("cols"))
		rows, _ := strconv.Atoi(q.Get("rows"))
		var openResp protocol.PTYOpenResponse
		_, err := node.Call(r.Context(), target, protocol.MethodPTYOpen, protocol.PTYOpenRequest{
			Shell: q.Get("shell"),
			Cwd:   q.Get("cwd"),
			Cols:  cols,
			Rows:  rows,
		}, &openResp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}

		hj, ok := w.(http.Hijacker)
		if !ok {
			_, _ = node.Call(context.Background(), target, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil)
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			_, _ = node.Call(context.Background(), target, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil)
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n\r\n")
		_ = brw.Flush()

		var writeMu sync.Mutex
		sendFrame := func(f ptyWireFrame) {
			b, err := json.Marshal(f)
			if err != nil {
				return
			}
			writeMu.Lock()
			_, _ = conn.Write(append(b, '\n'))
			writeMu.Unlock()
		}

		exitCh := make(chan struct{})
		var exitOnce sync.Once
		unsub := node.SubscribeEvents("pty:"+openResp.PTYID, func(pkt Packet) {
			switch pkt.Envelope.Method {
			case protocol.EventPTYOutput:
				var ev protocol.PTYDataEvent
				if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == openResp.PTYID {
					sendFrame(ptyWireFrame{Type: "out", DataB64: ev.DataBase64})
				}
			case protocol.EventPTYExit:
				var ev protocol.PTYExitEvent
				if json.Unmarshal(pkt.Envelope.Params, &ev) == nil && ev.PTYID == openResp.PTYID {
					sendFrame(ptyWireFrame{Type: "exit", ExitCode: ev.ExitCode, Error: ev.Error})
					exitOnce.Do(func() { close(exitCh) })
				}
			}
		})
		defer unsub()
		defer func() {
			_, _ = node.Call(context.Background(), target, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil)
		}()

		go func() {
			scanner := bufio.NewScanner(brw)
			scanner.Buffer(make([]byte, 64*1024), 1024*1024)
			for scanner.Scan() {
				var f ptyWireFrame
				if json.Unmarshal(scanner.Bytes(), &f) != nil {
					continue
				}
				switch f.Type {
				case "in":
					_ = node.SendEvent(ctx, target, protocol.EventPTYInput, protocol.PTYDataEvent{
						PTYID:      openResp.PTYID,
						DataBase64: f.DataB64,
					})
				case "resize":
					_ = node.SendEvent(ctx, target, protocol.EventPTYResize, protocol.PTYResizeEvent{
						PTYID: openResp.PTYID,
						Cols:  f.Cols,
						Rows:  f.Rows,
					})
				}
			}
			exitOnce.Do(func() { close(exitCh) })
		}()

		select {
		case <-ctx.Done():
		case <-exitCh:
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	log.Printf("[mesh:%s] local socket ready: %s", node.NodeID(), sockPath)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// LocalClient talks to a running `aethermesh mesh join` local daemon.
type LocalClient struct {
	sockPath string
	httpCli  *http.Client
}

func NewLocalClient(sockPath string) *LocalClient {
	if sockPath == "" {
		sockPath = DefaultMeshSocketPath()
	}
	return &LocalClient{
		sockPath: sockPath,
		httpCli: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sockPath)
				},
			},
			Timeout: 5 * time.Minute,
		},
	}
}

func (c *LocalClient) Peers(ctx context.Context) (string, []PeerInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/peers", nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("connect mesh daemon (%s): %w (hint: run `aethermesh mesh join --code <CODE>` first)", c.sockPath, err)
	}
	defer resp.Body.Close()
	var body struct {
		Self  string     `json:"self"`
		Peers []PeerInfo `json:"peers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", nil, err
	}
	return body.Self, body.Peers, nil
}

// LocalOTAStatus queries the local Mesh daemon's OTA status.
func (c *LocalClient) LocalOTAStatus(ctx context.Context) (protocol.OTAStatusResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/ota/status", nil)
	if err != nil {
		return protocol.OTAStatusResponse{}, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return protocol.OTAStatusResponse{}, err
	}
	defer resp.Body.Close()
	var out protocol.OTAStatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return protocol.OTAStatusResponse{}, err
	}
	return out, nil
}

// OTAPush stages and broadcasts a signed OTA release through the local Mesh daemon.
func (c *LocalClient) OTAPush(ctx context.Context, version string, artifacts map[string][]byte) (protocol.OTAManifest, error) {
	encoded := make(map[string]string, len(artifacts))
	for k, v := range artifacts {
		encoded[k] = base64.StdEncoding.EncodeToString(v)
	}
	body, err := json.Marshal(map[string]any{
		"version":       version,
		"artifacts_b64": encoded,
	})
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/ota/push", bytes.NewReader(body))
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return protocol.OTAManifest{}, err
	}
	defer resp.Body.Close()
	var out struct {
		Manifest protocol.OTAManifest `json:"manifest"`
		Error    string               `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return protocol.OTAManifest{}, err
	}
	if out.Error != "" {
		return protocol.OTAManifest{}, errors.New(out.Error)
	}
	return out.Manifest, nil
}

func (c *LocalClient) Call(ctx context.Context, target, method string, params any, out any) ([]string, error) {
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rawParams = b
	}
	body, err := json.Marshal(LocalCallRequest{
		Target: target,
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/rpc", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect mesh daemon (%s): %w", c.sockPath, err)
	}
	defer resp.Body.Close()
	var res LocalCallResponse
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}
	if res.Error != "" {
		return res.Route, errors.New(res.Error)
	}
	if out != nil && len(res.Result) > 0 {
		if err := json.Unmarshal(res.Result, out); err != nil {
			return res.Route, err
		}
	}
	return res.Route, nil
}

type ptyWireFrame struct {
	Type     string `json:"type"`
	DataB64  string `json:"data_b64,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (c *LocalClient) dialUnixHijack(ctx context.Context, pathAndQuery string) (net.Conn, *bufio.Reader, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.sockPath)
	if err != nil {
		return nil, nil, fmt.Errorf("connect mesh daemon (%s): %w", c.sockPath, err)
	}
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: unix\r\nConnection: Upgrade\r\n\r\n", pathAndQuery)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, nil, fmt.Errorf("mesh daemon error (%d): %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	return conn, br, nil
}

// DialTCP opens a proxied TCP stream to addr through target Mesh peer.
func (c *LocalClient) DialTCP(ctx context.Context, target, addr string) (io.ReadWriteCloser, error) {
	q := url.Values{}
	q.Set("target", target)
	q.Set("addr", addr)
	conn, br, err := c.dialUnixHijack(ctx, "/tcp?"+q.Encode())
	if err != nil {
		return nil, err
	}
	return &hijackedConn{Conn: conn, br: br}, nil
}

type hijackedConn struct {
	net.Conn
	br *bufio.Reader
}

func (h *hijackedConn) Read(p []byte) (int, error) { return h.br.Read(p) }

// OpenShell attaches an interactive PTY session to target Mesh peer.
func (c *LocalClient) OpenShell(
	ctx context.Context,
	target, shell, cwd string,
	cols, rows int,
	stdin io.Reader,
	stdout io.Writer,
	resizeCh <-chan [2]int,
) (int, error) {
	q := url.Values{}
	q.Set("target", target)
	q.Set("shell", shell)
	q.Set("cwd", cwd)
	q.Set("cols", strconv.Itoa(cols))
	q.Set("rows", strconv.Itoa(rows))

	conn, br, err := c.dialUnixHijack(ctx, "/pty?"+q.Encode())
	if err != nil {
		return 1, err
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	done := make(chan struct{})
	defer close(done)

	var writeMu sync.Mutex
	sendFrame := func(f ptyWireFrame) error {
		b, err := json.Marshal(f)
		if err != nil {
			return err
		}
		writeMu.Lock()
		_, werr := conn.Write(append(b, '\n'))
		writeMu.Unlock()
		return werr
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				_ = sendFrame(ptyWireFrame{
					Type:    "in",
					DataB64: base64.StdEncoding.EncodeToString(buf[:n]),
				})
			}
			if err != nil {
				return
			}
		}
	}()

	if resizeCh != nil {
		go func() {
			for {
				select {
				case <-done:
					return
				case sz, ok := <-resizeCh:
					if !ok {
						return
					}
					_ = sendFrame(ptyWireFrame{Type: "resize", Cols: sz[0], Rows: sz[1]})
				}
			}
		}()
	}

	scanner := bufio.NewScanner(br)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var f ptyWireFrame
		if json.Unmarshal(scanner.Bytes(), &f) != nil {
			continue
		}
		switch f.Type {
		case "out":
			if raw, err := base64.StdEncoding.DecodeString(f.DataB64); err == nil && len(raw) > 0 {
				_, _ = stdout.Write(raw)
			}
		case "exit":
			if f.Error != "" {
				return f.ExitCode, errors.New(f.Error)
			}
			return f.ExitCode, nil
		}
	}
	return 0, scanner.Err()
}

// ChatHistory returns recent E2E encrypted chat messages from the local Mesh daemon.
func (c *LocalClient) ChatHistory(ctx context.Context) ([]protocol.ChatMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/chat", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Messages []protocol.ChatMessage `json:"messages"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Messages, nil
}

// SendChat sends an E2E encrypted chat message through the local Mesh daemon.
func (c *LocalClient) SendChat(ctx context.Context, target, text string) (protocol.ChatMessage, []string, error) {
	payload, _ := json.Marshal(map[string]string{"target": target, "text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/chat", bytes.NewReader(payload))
	if err != nil {
		return protocol.ChatMessage{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return protocol.ChatMessage{}, nil, err
	}
	defer resp.Body.Close()
	var body struct {
		Message protocol.ChatMessage `json:"message"`
		Route   []string             `json:"route"`
		Error   string               `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return protocol.ChatMessage{}, nil, err
	}
	if body.Error != "" {
		return body.Message, body.Route, errors.New(body.Error)
	}
	return body.Message, body.Route, nil
}
