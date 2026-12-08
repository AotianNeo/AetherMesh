package daemon

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// DefaultSocketPath returns the local Unix domain socket used by Mac CLI / Agents.
func DefaultSocketPath() string {
	return filepath.Join(config.DefaultConfigDir(), "daemon.sock")
}

// LocalRPCRequest is sent over the local Unix socket to the running Mac daemon.
type LocalRPCRequest struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// LocalRPCResponse is returned by the local Mac daemon.
type LocalRPCResponse struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// ptyWSMessage is exchanged between local `aethermesh shell` and the local daemon over /pty.
type ptyWSMessage struct {
	Type     string `json:"type"` // open | opened | input | output | resize | exit | error
	Shell    string `json:"shell,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	Cols     int    `json:"cols,omitempty"`
	Rows     int    `json:"rows,omitempty"`
	PTYID    string `json:"pty_id,omitempty"`
	DataB64  string `json:"data_b64,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	Error    string `json:"error,omitempty"`
}

const (
	maxStagedStreamEvents = 256
	stagedStreamEventTTL  = 15 * time.Second
	maxLocalRPCBodyBytes  = 68 << 20
)

type stagedStreamEvent struct {
	id  string
	env protocol.Envelope
	ts  time.Time
}

// Daemon maintains a persistent P2P WebRTC tunnel to the Windows host and serves
// millisecond-latency local RPC and interactive PTY streams over a Unix domain socket.
type Daemon struct {
	dialOpts p2p.DialOptions
	sockPath string

	mu     sync.RWMutex
	tunnel *p2p.Tunnel

	ptyMu    sync.RWMutex
	ptySubs  map[string]chan protocol.Envelope
	earlyPTY []stagedStreamEvent

	tcpMu    sync.RWMutex
	tcpSubs  map[string]chan protocol.Envelope
	earlyTCP []stagedStreamEvent
}

func New(dialOpts p2p.DialOptions, sockPath string) *Daemon {
	if sockPath == "" {
		sockPath = DefaultSocketPath()
	}
	return &Daemon{
		dialOpts: dialOpts,
		sockPath: sockPath,
		ptySubs:  make(map[string]chan protocol.Envelope),
		tcpSubs:  make(map[string]chan protocol.Envelope),
	}
}

func (d *Daemon) getTunnel() *p2p.Tunnel {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.tunnel
}

func (d *Daemon) setTunnel(t *p2p.Tunnel) {
	if t != nil && t.RPC != nil {
		t.RPC.SetEventHandler(d.dispatchEvent)
	}
	d.mu.Lock()
	old := d.tunnel
	d.tunnel = t
	d.mu.Unlock()
	if old != nil && old != t {
		_ = old.Close()
		d.ptyMu.Lock()
		d.earlyPTY = nil
		d.ptyMu.Unlock()
		d.tcpMu.Lock()
		d.earlyTCP = nil
		d.tcpMu.Unlock()
	}
}

func appendStagedEvent(buf []stagedStreamEvent, id string, ev protocol.Envelope, now time.Time) []stagedStreamEvent {
	kept := buf[:0]
	for _, item := range buf {
		if now.Sub(item.ts) <= stagedStreamEventTTL {
			kept = append(kept, item)
		}
	}
	if len(kept) >= maxStagedStreamEvents {
		kept = append([]stagedStreamEvent(nil), kept[1:]...)
	}
	return append(kept, stagedStreamEvent{id: id, env: ev, ts: now})
}

func drainStagedEvents(buf []stagedStreamEvent, id string, dst chan protocol.Envelope, now time.Time) []stagedStreamEvent {
	if len(buf) == 0 {
		return nil
	}
	rem := make([]stagedStreamEvent, 0, len(buf))
	for _, item := range buf {
		if now.Sub(item.ts) > stagedStreamEventTTL {
			continue
		}
		if item.id == id {
			select {
			case dst <- item.env:
			default:
			}
			continue
		}
		rem = append(rem, item)
	}
	return rem
}

func (d *Daemon) subscribePTY(ptyID string) chan protocol.Envelope {
	evCh := make(chan protocol.Envelope, 256)
	now := time.Now()
	d.ptyMu.Lock()
	d.earlyPTY = drainStagedEvents(d.earlyPTY, ptyID, evCh, now)
	d.ptySubs[ptyID] = evCh
	d.ptyMu.Unlock()
	return evCh
}

func (d *Daemon) subscribeTCP(streamID string) chan protocol.Envelope {
	evCh := make(chan protocol.Envelope, 256)
	now := time.Now()
	d.tcpMu.Lock()
	d.earlyTCP = drainStagedEvents(d.earlyTCP, streamID, evCh, now)
	d.tcpSubs[streamID] = evCh
	d.tcpMu.Unlock()
	return evCh
}

func (d *Daemon) dispatchEvent(ev protocol.Envelope) {
	switch ev.Method {
	case protocol.EventPTYOutput, protocol.EventPTYExit:
		var ptyID string
		if ev.Method == protocol.EventPTYOutput {
			var p protocol.PTYDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				ptyID = p.PTYID
			}
		} else {
			var p protocol.PTYExitEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				ptyID = p.PTYID
			}
		}
		if ptyID == "" {
			return
		}
		d.ptyMu.RLock()
		ch, ok := d.ptySubs[ptyID]
		d.ptyMu.RUnlock()
		if ok {
			select {
			case ch <- ev:
			default:
			}
			return
		}
		d.ptyMu.Lock()
		if ch, ok = d.ptySubs[ptyID]; ok {
			select {
			case ch <- ev:
			default:
			}
		} else {
			d.earlyPTY = appendStagedEvent(d.earlyPTY, ptyID, ev, time.Now())
		}
		d.ptyMu.Unlock()

	case protocol.EventTCPData, protocol.EventTCPClose:
		var streamID string
		if ev.Method == protocol.EventTCPData {
			var p protocol.TCPDataEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				streamID = p.StreamID
			}
		} else {
			var p protocol.TCPCloseEvent
			if json.Unmarshal(ev.Params, &p) == nil {
				streamID = p.StreamID
			}
		}
		if streamID == "" {
			return
		}
		d.tcpMu.RLock()
		ch, ok := d.tcpSubs[streamID]
		d.tcpMu.RUnlock()
		if ok {
			select {
			case ch <- ev:
			default:
			}
			return
		}
		d.tcpMu.Lock()
		if ch, ok = d.tcpSubs[streamID]; ok {
			select {
			case ch <- ev:
			default:
			}
		} else {
			d.earlyTCP = appendStagedEvent(d.earlyTCP, streamID, ev, time.Now())
		}
		d.tcpMu.Unlock()
	}
}

// ConnectAndServe establishes the initial P2P tunnel (failing fast if unreachable),
// then exposes the local Unix socket and auto-reconnects if the tunnel drops.
func (d *Daemon) ConnectAndServe(ctx context.Context) error {
	log.Printf("[daemon] dialing remote host via %v...", d.dialOpts.EffectiveSignalURLs())
	t, err := p2p.DialHost(ctx, d.dialOpts)
	if err != nil {
		return err
	}
	d.setTunnel(t)
	ci := t.ConnInfo()
	log.Printf("[daemon] P2P connected! local=%s remote=%s direct_p2p=%v", ci.LocalCandidate, ci.RemoteCandidate, ci.DirectP2P)

	if err := os.MkdirAll(filepath.Dir(d.sockPath), 0o700); err != nil {
		d.setTunnel(nil)
		return fmt.Errorf("create socket dir: %w", err)
	}
	_ = os.Remove(d.sockPath)

	ln, err := net.Listen("unix", d.sockPath)
	if err != nil {
		d.setTunnel(nil)
		return fmt.Errorf("listen unix %s: %w", d.sockPath, err)
	}
	if err := os.Chmod(d.sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(d.sockPath)
		d.setTunnel(nil)
		return fmt.Errorf("chmod unix socket %s: %w", d.sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(d.sockPath)
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/rpc", d.handleRPC)
	mux.HandleFunc("/pty", d.handlePTY)
	mux.HandleFunc("/tcp", d.handleTCP)
	mux.HandleFunc("/status", d.handleStatus)

	srv := &http.Server{Handler: mux}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go d.keepAliveLoop(runCtx)
	go func() {
		<-runCtx.Done()
		_ = srv.Close()
		d.setTunnel(nil)
	}()

	log.Printf("[daemon] local agent socket ready: %s", d.sockPath)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *Daemon) keepAliveLoop(ctx context.Context) {
	for {
		t := d.getTunnel()
		if t != nil {
			select {
			case <-ctx.Done():
				return
			case <-t.Done():
				log.Printf("[daemon] P2P tunnel disconnected, reconnecting...")
				d.setTunnel(nil)
			}
		}

		if ctx.Err() != nil {
			return
		}
		newT, err := p2p.DialHost(ctx, d.dialOpts)
		if err != nil {
			log.Printf("[daemon] reconnect failed: %v (retrying in 4s)", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(4 * time.Second):
				continue
			}
		}
		d.setTunnel(newT)
		ci := newT.ConnInfo()
		log.Printf("[daemon] P2P reconnected! local=%s remote=%s direct_p2p=%v", ci.LocalCandidate, ci.RemoteCandidate, ci.DirectP2P)
	}
}

func (d *Daemon) handleStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	t := d.getTunnel()
	if t == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{"connected": false})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"connected":  true,
		"connection": t.ConnInfo(),
	})
}

func (d *Daemon) handleRPC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(LocalRPCResponse{Error: "method not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLocalRPCBodyBytes)
	var req LocalRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(LocalRPCResponse{Error: "invalid request json: " + err.Error()})
		return
	}

	t := d.getTunnel()
	if t == nil || t.RPC == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(LocalRPCResponse{Error: "P2P tunnel is currently disconnected"})
		return
	}

	var result json.RawMessage
	err := t.RPC.Call(r.Context(), req.Method, req.Params, &result)
	if err != nil {
		_ = json.NewEncoder(w).Encode(LocalRPCResponse{Error: err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(LocalRPCResponse{Result: result})
}

func (d *Daemon) handlePTY(w http.ResponseWriter, r *http.Request) {
	t := d.getTunnel()
	if t == nil {
		http.Error(w, "P2P tunnel is disconnected", http.StatusServiceUnavailable)
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	defer ws.CloseNow()

	var openMsg ptyWSMessage
	if err := wsjson.Read(r.Context(), ws, &openMsg); err != nil || openMsg.Type != "open" {
		wctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = wsjson.Write(wctx, ws, ptyWSMessage{Type: "error", Error: "expected initial open message"})
		cancel()
		return
	}

	var openResp protocol.PTYOpenResponse
	if err := t.RPC.Call(r.Context(), protocol.MethodPTYOpen, protocol.PTYOpenRequest{
		Shell: openMsg.Shell,
		Cwd:   openMsg.Cwd,
		Cols:  openMsg.Cols,
		Rows:  openMsg.Rows,
	}, &openResp); err != nil {
		wctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = wsjson.Write(wctx, ws, ptyWSMessage{Type: "error", Error: err.Error()})
		cancel()
		return
	}

	evCh := d.subscribePTY(openResp.PTYID)
	defer func() {
		d.ptyMu.Lock()
		delete(d.ptySubs, openResp.PTYID)
		d.ptyMu.Unlock()
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = t.RPC.Call(closeCtx, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: openResp.PTYID}, nil)
	}()

	wctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	err = wsjson.Write(wctx, ws, ptyWSMessage{
		Type:  "opened",
		PTYID: openResp.PTYID,
		Shell: openResp.Shell,
		Cwd:   openResp.Cwd,
	})
	cancel()
	if err != nil {
		return
	}

	done := make(chan struct{})
	var wsWriteMu sync.Mutex
	writeWS := func(m ptyWSMessage) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		wctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		return wsjson.Write(wctx, ws, m)
	}

	// Forward remote PTY output/exit events -> local WebSocket client.
	go func() {
		defer close(done)
		for {
			select {
			case <-t.Done():
				_ = writeWS(ptyWSMessage{Type: "exit", ExitCode: -1, Error: "P2P tunnel disconnected"})
				return
			case ev := <-evCh:
				switch ev.Method {
				case protocol.EventPTYOutput:
					var p protocol.PTYDataEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						if err := writeWS(ptyWSMessage{Type: "output", PTYID: p.PTYID, DataB64: p.DataBase64}); err != nil {
							return
						}
					}
				case protocol.EventPTYExit:
					var p protocol.PTYExitEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						_ = writeWS(ptyWSMessage{Type: "exit", PTYID: p.PTYID, ExitCode: p.ExitCode, Error: p.Error})
					}
					return
				}
			}
		}
	}()

	// Forward local WebSocket input/resize -> remote P2P tunnel.
	for {
		var msg ptyWSMessage
		if err := wsjson.Read(r.Context(), ws, &msg); err != nil {
			break
		}
		switch msg.Type {
		case "input":
			_ = t.RPC.SendEvent(protocol.EventPTYInput, protocol.PTYDataEvent{
				PTYID:      openResp.PTYID,
				DataBase64: msg.DataB64,
			})
		case "resize":
			_ = t.RPC.SendEvent(protocol.EventPTYResize, protocol.PTYResizeEvent{
				PTYID: openResp.PTYID,
				Cols:  msg.Cols,
				Rows:  msg.Rows,
			})
		}
	}
	<-done
}

// handleTCP upgrades a local Unix-socket HTTP request to a raw binary WebSocket
// tunnel backed by a multiplexed remote TCP connection on the Windows host.
func (d *Daemon) handleTCP(w http.ResponseWriter, r *http.Request) {
	addr := r.URL.Query().Get("addr")
	if addr == "" {
		http.Error(w, "missing addr parameter", http.StatusBadRequest)
		return
	}
	t := d.getTunnel()
	if t == nil {
		http.Error(w, "P2P tunnel is disconnected", http.StatusServiceUnavailable)
		return
	}

	var dialResp protocol.TCPDialResponse
	if err := t.RPC.Call(r.Context(), protocol.MethodTCPDial, protocol.TCPDialRequest{
		Address:    addr,
		TimeoutSec: 10,
	}, &dialResp); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	evCh := d.subscribeTCP(dialResp.StreamID)
	defer func() {
		d.tcpMu.Lock()
		delete(d.tcpSubs, dialResp.StreamID)
		d.tcpMu.Unlock()
		_ = t.RPC.SendEvent(protocol.EventTCPClose, protocol.TCPCloseEvent{StreamID: dialResp.StreamID})
	}()

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	defer ws.CloseNow()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-t.Done():
				_ = ws.CloseNow()
				return
			case ev := <-evCh:
				switch ev.Method {
				case protocol.EventTCPData:
					var p protocol.TCPDataEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						if raw, err := base64.StdEncoding.DecodeString(p.DataBase64); err == nil {
							wctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
							err := ws.Write(wctx, websocket.MessageBinary, raw)
							cancel()
							if err != nil {
								return
							}
						}
					}
				case protocol.EventTCPClose:
					_ = ws.Close(websocket.StatusNormalClosure, "")
					return
				}
			}
		}
	}()

	for {
		mt, data, err := ws.Read(r.Context())
		if err != nil {
			break
		}
		if mt == websocket.MessageBinary || mt == websocket.MessageText {
			if err := t.RPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
				StreamID:   dialResp.StreamID,
				DataBase64: base64.StdEncoding.EncodeToString(data),
			}); err != nil {
				break
			}
		}
	}
	<-done
}

// CallViaTunnel invokes an RPC method directly over an established Tunnel.
func CallViaTunnel(ctx context.Context, t *p2p.Tunnel, method string, params any, out any) error {
	if t == nil || t.RPC == nil {
		return errors.New("p2p tunnel is nil")
	}
	return t.RPC.Call(ctx, method, params, out)
}
