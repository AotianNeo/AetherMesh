package daemon

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// Client calls RPC methods either through a running local Unix-socket daemon
// or by dialing a fresh P2P tunnel directly.
type Client struct {
	sockPath string
	httpCli  *http.Client
	wsCli    *http.Client
	tunnel   *p2p.Tunnel

	routerOnce sync.Once
	ptyMu      sync.RWMutex
	ptySubs    map[string]chan protocol.Envelope
	earlyPTY   []stagedStreamEvent
	tcpMu      sync.RWMutex
	tcpSubs    map[string]chan protocol.Envelope
	earlyTCP   []stagedStreamEvent
}

// NewSocketClient connects to a running `aethermesh connect` local daemon.
func NewSocketClient(sockPath string) *Client {
	if sockPath == "" {
		sockPath = DefaultSocketPath()
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	return &Client{
		sockPath: sockPath,
		httpCli: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Minute,
		},
		wsCli: &http.Client{
			Transport: transport,
		},
	}
}

// NewDirectClient establishes a one-shot P2P tunnel directly to the remote host.
func NewDirectClient(ctx context.Context, opts p2p.DialOptions) (*Client, error) {
	t, err := p2p.DialHost(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &Client{tunnel: t}, nil
}

// Close closes any owned direct P2P tunnel.
func (c *Client) Close() error {
	if c.tunnel != nil {
		return c.tunnel.Close()
	}
	return nil
}

// Call executes an RPC method on the remote Windows host.
func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	if c.tunnel != nil {
		return c.tunnel.RPC.Call(ctx, method, params, out)
	}

	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal params: %w", err)
		}
		rawParams = b
	}

	body, err := json.Marshal(LocalRPCRequest{
		Method: method,
		Params: rawParams,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return fmt.Errorf("connect local daemon (%s): %w (hint: run `aethermesh connect --code <PAIR_CODE>` first or pass `--code` directly)", c.sockPath, err)
	}
	defer resp.Body.Close()

	var rpcResp LocalRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return fmt.Errorf("decode daemon response: %w", err)
	}
	if rpcResp.Error != "" {
		return errors.New(rpcResp.Error)
	}
	if out != nil && len(rpcResp.Result) > 0 {
		if err := json.Unmarshal(rpcResp.Result, out); err != nil {
			return fmt.Errorf("unmarshal rpc result: %w", err)
		}
	}
	return nil
}

// PTYStream provides a full-duplex interactive terminal stream over either the
// local Unix daemon WebSocket or a direct WebRTC P2P tunnel.
type PTYStream struct {
	PTYID  string
	Shell  string
	Cwd    string
	Output <-chan []byte
	Exit   <-chan protocol.PTYExitEvent

	writeFn  func([]byte) error
	resizeFn func(cols, rows int) error
	closeFn  func() error
	once     sync.Once
}

func (p *PTYStream) Write(data []byte) error {
	if p.writeFn == nil {
		return errors.New("pty stream is not writable")
	}
	return p.writeFn(data)
}

func (p *PTYStream) Resize(cols, rows int) error {
	if p.resizeFn == nil {
		return nil
	}
	return p.resizeFn(cols, rows)
}

func (p *PTYStream) Close() error {
	var err error
	p.once.Do(func() {
		if p.closeFn != nil {
			err = p.closeFn()
		}
	})
	return err
}

func (c *Client) ensureDirectRouter() {
	c.routerOnce.Do(func() {
		c.ptyMu.Lock()
		if c.ptySubs == nil {
			c.ptySubs = make(map[string]chan protocol.Envelope)
		}
		c.ptyMu.Unlock()
		c.tcpMu.Lock()
		if c.tcpSubs == nil {
			c.tcpSubs = make(map[string]chan protocol.Envelope)
		}
		c.tcpMu.Unlock()
		if c.tunnel != nil && c.tunnel.RPC != nil {
			c.tunnel.RPC.SetEventHandler(c.dispatchDirectEvent)
		}
	})
}

func (c *Client) subscribeDirectPTY(ptyID string) chan protocol.Envelope {
	evCh := make(chan protocol.Envelope, 256)
	now := time.Now()
	c.ptyMu.Lock()
	if c.ptySubs == nil {
		c.ptySubs = make(map[string]chan protocol.Envelope)
	}
	c.earlyPTY = drainStagedEvents(c.earlyPTY, ptyID, evCh, now)
	c.ptySubs[ptyID] = evCh
	c.ptyMu.Unlock()
	return evCh
}

func (c *Client) unsubscribeDirectPTY(ptyID string) {
	c.ptyMu.Lock()
	delete(c.ptySubs, ptyID)
	c.ptyMu.Unlock()
}

func (c *Client) subscribeDirectTCP(streamID string) chan protocol.Envelope {
	evCh := make(chan protocol.Envelope, 256)
	now := time.Now()
	c.tcpMu.Lock()
	if c.tcpSubs == nil {
		c.tcpSubs = make(map[string]chan protocol.Envelope)
	}
	c.earlyTCP = drainStagedEvents(c.earlyTCP, streamID, evCh, now)
	c.tcpSubs[streamID] = evCh
	c.tcpMu.Unlock()
	return evCh
}

func (c *Client) unsubscribeDirectTCP(streamID string) {
	c.tcpMu.Lock()
	delete(c.tcpSubs, streamID)
	c.tcpMu.Unlock()
}

func (c *Client) dispatchDirectEvent(ev protocol.Envelope) {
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
		c.ptyMu.RLock()
		ch, ok := c.ptySubs[ptyID]
		c.ptyMu.RUnlock()
		if ok {
			select {
			case ch <- ev:
			default:
			}
			return
		}
		c.ptyMu.Lock()
		if ch, ok = c.ptySubs[ptyID]; ok {
			select {
			case ch <- ev:
			default:
			}
		} else {
			c.earlyPTY = appendStagedEvent(c.earlyPTY, ptyID, ev, time.Now())
		}
		c.ptyMu.Unlock()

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
		c.tcpMu.RLock()
		ch, ok := c.tcpSubs[streamID]
		c.tcpMu.RUnlock()
		if ok {
			select {
			case ch <- ev:
			default:
			}
			return
		}
		c.tcpMu.Lock()
		if ch, ok = c.tcpSubs[streamID]; ok {
			select {
			case ch <- ev:
			default:
			}
		} else {
			c.earlyTCP = appendStagedEvent(c.earlyTCP, streamID, ev, time.Now())
		}
		c.tcpMu.Unlock()
	}
}

// OpenPTY starts a remote ConPTY/PTY session and returns a full-duplex PTYStream.
func (c *Client) OpenPTY(ctx context.Context, req protocol.PTYOpenRequest) (*PTYStream, error) {
	if c.tunnel != nil {
		return c.openDirectPTY(ctx, req)
	}
	return c.openSocketPTY(ctx, req)
}

func (c *Client) openDirectPTY(ctx context.Context, req protocol.PTYOpenRequest) (*PTYStream, error) {
	c.ensureDirectRouter()

	var resp protocol.PTYOpenResponse
	if err := c.tunnel.RPC.Call(ctx, protocol.MethodPTYOpen, req, &resp); err != nil {
		return nil, err
	}

	outCh := make(chan []byte, 256)
	exitCh := make(chan protocol.PTYExitEvent, 1)
	stopCh := make(chan struct{})
	var exitOnce sync.Once
	evCh := c.subscribeDirectPTY(resp.PTYID)

	go func() {
		defer c.unsubscribeDirectPTY(resp.PTYID)
		for {
			select {
			case <-stopCh:
				return
			case <-c.tunnel.Done():
				exitOnce.Do(func() {
					exitCh <- protocol.PTYExitEvent{PTYID: resp.PTYID, ExitCode: -1, Error: "P2P tunnel disconnected"}
				})
				return
			case ev := <-evCh:
				switch ev.Method {
				case protocol.EventPTYOutput:
					var p protocol.PTYDataEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						if raw, err := base64.StdEncoding.DecodeString(p.DataBase64); err == nil {
							select {
							case outCh <- raw:
							default:
							}
						}
					}
				case protocol.EventPTYExit:
					var p protocol.PTYExitEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						exitOnce.Do(func() { exitCh <- p })
					}
					return
				}
			}
		}
	}()

	return &PTYStream{
		PTYID:  resp.PTYID,
		Shell:  resp.Shell,
		Cwd:    resp.Cwd,
		Output: outCh,
		Exit:   exitCh,
		writeFn: func(data []byte) error {
			return c.tunnel.RPC.SendEvent(protocol.EventPTYInput, protocol.PTYDataEvent{
				PTYID:      resp.PTYID,
				DataBase64: base64.StdEncoding.EncodeToString(data),
			})
		},
		resizeFn: func(cols, rows int) error {
			return c.tunnel.RPC.SendEvent(protocol.EventPTYResize, protocol.PTYResizeEvent{
				PTYID: resp.PTYID,
				Cols:  cols,
				Rows:  rows,
			})
		},
		closeFn: func() error {
			close(stopCh)
			c.unsubscribeDirectPTY(resp.PTYID)
			closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return c.tunnel.RPC.Call(closeCtx, protocol.MethodPTYClose, protocol.PTYCloseRequest{PTYID: resp.PTYID}, nil)
		},
	}, nil
}

func (c *Client) openSocketPTY(ctx context.Context, req protocol.PTYOpenRequest) (*PTYStream, error) {
	ws, _, err := websocket.Dial(ctx, "ws://unix/pty", &websocket.DialOptions{
		HTTPClient: c.wsCli,
	})
	if err != nil {
		return nil, fmt.Errorf("connect local daemon /pty (%s): %w", c.sockPath, err)
	}
	ws.SetReadLimit(4 << 20)

	if err := wsjson.Write(ctx, ws, ptyWSMessage{
		Type:  "open",
		Shell: req.Shell,
		Cwd:   req.Cwd,
		Cols:  req.Cols,
		Rows:  req.Rows,
	}); err != nil {
		_ = ws.CloseNow()
		return nil, err
	}

	var opened ptyWSMessage
	if err := wsjson.Read(ctx, ws, &opened); err != nil {
		_ = ws.CloseNow()
		return nil, err
	}
	if opened.Type == "error" {
		_ = ws.CloseNow()
		return nil, errors.New(opened.Error)
	}
	if opened.Type != "opened" {
		_ = ws.CloseNow()
		return nil, fmt.Errorf("unexpected pty open response: %s", opened.Type)
	}

	outCh := make(chan []byte, 256)
	exitCh := make(chan protocol.PTYExitEvent, 1)
	var writeMu sync.Mutex
	wsCtx, wsCancel := context.WithCancel(context.Background())

	go func() {
		for {
			var msg ptyWSMessage
			if err := wsjson.Read(wsCtx, ws, &msg); err != nil {
				if wsCtx.Err() != nil || websocket.CloseStatus(err) == websocket.StatusNormalClosure {
					exitCh <- protocol.PTYExitEvent{PTYID: opened.PTYID, ExitCode: 0}
				} else {
					exitCh <- protocol.PTYExitEvent{
						PTYID:    opened.PTYID,
						ExitCode: -1,
						Error:    fmt.Sprintf("daemon websocket closed: %v", err),
					}
				}
				return
			}
			switch msg.Type {
			case "output":
				if raw, err := base64.StdEncoding.DecodeString(msg.DataB64); err == nil {
					select {
					case outCh <- raw:
					case <-wsCtx.Done():
						return
					}
				}
			case "exit":
				exitCh <- protocol.PTYExitEvent{PTYID: opened.PTYID, ExitCode: msg.ExitCode, Error: msg.Error}
				return
			}
		}
	}()

	return &PTYStream{
		PTYID:  opened.PTYID,
		Shell:  opened.Shell,
		Cwd:    opened.Cwd,
		Output: outCh,
		Exit:   exitCh,
		writeFn: func(data []byte) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			wctx, cancel := context.WithTimeout(wsCtx, 10*time.Second)
			defer cancel()
			return wsjson.Write(wctx, ws, ptyWSMessage{
				Type:    "input",
				DataB64: base64.StdEncoding.EncodeToString(data),
			})
		},
		resizeFn: func(cols, rows int) error {
			writeMu.Lock()
			defer writeMu.Unlock()
			wctx, cancel := context.WithTimeout(wsCtx, 10*time.Second)
			defer cancel()
			return wsjson.Write(wctx, ws, ptyWSMessage{
				Type: "resize",
				Cols: cols,
				Rows: rows,
			})
		},
		closeFn: func() error {
			wsCancel()
			return ws.Close(websocket.StatusNormalClosure, "")
		},
	}, nil
}

// DialTCP opens a multiplexed TCP stream to addr on the remote host via the local
// daemon `/tcp` WebSocket endpoint or directly over a P2P tunnel.
func (c *Client) DialTCP(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	if c.tunnel != nil {
		return c.dialDirectTCP(ctx, addr)
	}
	return c.dialSocketTCP(ctx, addr)
}

func (c *Client) dialSocketTCP(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	u := "ws://unix/tcp?addr=" + url.QueryEscape(addr)
	ws, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPClient: c.wsCli,
	})
	if err != nil {
		if resp != nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("daemon /tcp dial %s: %w (%s)", addr, err, string(b))
		}
		return nil, fmt.Errorf("connect local daemon /tcp (%s): %w", c.sockPath, err)
	}
	ws.SetReadLimit(4 << 20)
	wsCtx, wsCancel := context.WithCancel(context.Background())
	return &wsBinaryConn{ws: ws, ctx: wsCtx, cancel: wsCancel}, nil
}

type wsBinaryConn struct {
	ws      *websocket.Conn
	ctx     context.Context
	cancel  context.CancelFunc
	readBuf []byte
	writeMu sync.Mutex
}

func (w *wsBinaryConn) Read(p []byte) (int, error) {
	for len(w.readBuf) == 0 {
		mt, data, err := w.ws.Read(w.ctx)
		if err != nil {
			return 0, io.EOF
		}
		if mt == websocket.MessageBinary || mt == websocket.MessageText {
			w.readBuf = data
		}
	}
	n := copy(p, w.readBuf)
	w.readBuf = w.readBuf[n:]
	return n, nil
}

func (w *wsBinaryConn) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	if err := w.ws.Write(wctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsBinaryConn) Close() error {
	w.cancel()
	return w.ws.Close(websocket.StatusNormalClosure, "")
}

func (c *Client) dialDirectTCP(ctx context.Context, addr string) (io.ReadWriteCloser, error) {
	c.ensureDirectRouter()

	var resp protocol.TCPDialResponse
	if err := c.tunnel.RPC.Call(ctx, protocol.MethodTCPDial, protocol.TCPDialRequest{
		Address:    addr,
		TimeoutSec: 10,
	}, &resp); err != nil {
		return nil, err
	}

	pr, pw := io.Pipe()
	stopCh := make(chan struct{})
	evCh := c.subscribeDirectTCP(resp.StreamID)

	go func() {
		defer c.unsubscribeDirectTCP(resp.StreamID)
		for {
			select {
			case <-stopCh:
				_ = pw.Close()
				return
			case <-c.tunnel.Done():
				_ = pw.CloseWithError(io.ErrUnexpectedEOF)
				return
			case ev := <-evCh:
				switch ev.Method {
				case protocol.EventTCPData:
					var p protocol.TCPDataEvent
					if json.Unmarshal(ev.Params, &p) == nil {
						if raw, err := base64.StdEncoding.DecodeString(p.DataBase64); err == nil {
							if _, werr := pw.Write(raw); werr != nil {
								return
							}
						}
					}
				case protocol.EventTCPClose:
					_ = pw.Close()
					return
				}
			}
		}
	}()

	return &directTCPStream{
		pr:       pr,
		pw:       pw,
		stopCh:   stopCh,
		client:   c,
		streamID: resp.StreamID,
		tunnel:   c.tunnel,
	}, nil
}

type directTCPStream struct {
	pr       *io.PipeReader
	pw       *io.PipeWriter
	stopCh   chan struct{}
	client   *Client
	streamID string
	tunnel   *p2p.Tunnel
	once     sync.Once
}

func (s *directTCPStream) Read(p []byte) (int, error) { return s.pr.Read(p) }
func (s *directTCPStream) Write(p []byte) (int, error) {
	if err := s.tunnel.RPC.SendEvent(protocol.EventTCPData, protocol.TCPDataEvent{
		StreamID:   s.streamID,
		DataBase64: base64.StdEncoding.EncodeToString(p),
	}); err != nil {
		return 0, err
	}
	return len(p), nil
}
func (s *directTCPStream) Close() error {
	s.once.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
		if s.client != nil {
			s.client.unsubscribeDirectTCP(s.streamID)
		}
		_ = s.tunnel.RPC.SendEvent(protocol.EventTCPClose, protocol.TCPCloseEvent{StreamID: s.streamID})
		_ = s.pw.Close()
		_ = s.pr.Close()
	})
	return nil
}
