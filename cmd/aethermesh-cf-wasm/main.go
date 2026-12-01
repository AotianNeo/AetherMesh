//go:build js && wasm && cloudflare

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"syscall/js"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/transport"
)

type cfEdgeAddr string

func (a cfEdgeAddr) Network() string { return "wss" }
func (a cfEdgeAddr) String() string  { return string(a) }

type wasmFrameConn struct {
	connID    string
	recvCh    chan []byte
	closeOnce sync.Once
	closedCh  chan struct{}
}

func newWasmFrameConn(connID string) *wasmFrameConn {
	return &wasmFrameConn{
		connID:   connID,
		recvCh:   make(chan []byte, 128),
		closedCh: make(chan struct{}),
	}
}

func (c *wasmFrameConn) ReadFrame() ([]byte, error) {
	select {
	case frame, ok := <-c.recvCh:
		if !ok {
			return nil, io.EOF
		}
		return frame, nil
	case <-c.closedCh:
		return nil, io.EOF
	}
}

func (c *wasmFrameConn) WriteFrame(data []byte) error {
	select {
	case <-c.closedCh:
		return net.ErrClosed
	default:
	}
	sendFn := js.Global().Get("__cfWSSend")
	if sendFn.Type() != js.TypeFunction {
		return errors.New("__cfWSSend unavailable")
	}
	arr := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(arr, data)
	sendFn.Invoke(c.connID, arr)
	return nil
}

func (c *wasmFrameConn) LocalAddr() net.Addr  { return cfEdgeAddr("cloudflare-edge") }
func (c *wasmFrameConn) RemoteAddr() net.Addr { return cfEdgeAddr("wss-peer:" + c.connID) }
func (c *wasmFrameConn) TransportName() string {
	return "wss"
}

func (c *wasmFrameConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
		if closeFn := js.Global().Get("__cfWSClose"); closeFn.Type() == js.TypeFunction {
			closeFn.Invoke(c.connID)
		}
	})
	return nil
}

type edgeInitConfig struct {
	NodeID      string `json:"node_id"`
	UserKey     string `json:"user_key"`
	Room        string `json:"room"`
	Token       string `json:"token"`
	HideRelay   bool   `json:"hide_relay"`
	StealthLink bool   `json:"stealth_link"`
	RelayOnly   bool   `json:"relay_only"`
}

var (
	runtimeMu   sync.Mutex
	activeNode  *mesh.Node
	replayCache = transport.NewNonceReplayCache()
	connsMu     sync.Mutex
	conns       = make(map[string]*wasmFrameConn)
)

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func main() {
	api := js.Global().Get("Object").New()

	api.Set("init", js.FuncOf(func(_ js.Value, args []js.Value) any {
		var cfg edgeInitConfig
		if len(args) > 0 && args[0].Type() == js.TypeString {
			_ = json.Unmarshal([]byte(args[0].String()), &cfg)
		}
		if cfg.NodeID == "" {
			cfg.NodeID = "cf-edge"
		}

		runtimeMu.Lock()
		if activeNode != nil {
			_ = activeNode.Close()
			activeNode = nil
		}
		node := mesh.NewNode(mesh.Config{
			NodeID:        cfg.NodeID,
			UserKey:       cfg.UserKey,
			Room:          cfg.Room,
			Token:         cfg.Token,
			CanRelay:      true,
			RelayOnly:     cfg.RelayOnly,
			HideRelay:     cfg.HideRelay,
			StealthLink:   cfg.StealthLink,
			TransportMode: "webrtc", // Disable raw TCP/VisionTCP listeners; attach WSS links dynamically.
		}, p2p.ICEOptions{DisableSTUN: true})
		if err := node.Start(context.Background()); err != nil {
			runtimeMu.Unlock()
			return mustJSON(map[string]any{"ok": false, "error": err.Error()})
		}
		activeNode = node
		runtimeMu.Unlock()

		return mustJSON(map[string]any{
			"ok":       true,
			"route_id": node.NodeID(),
			"stealth":  len(node.DeriveStealthLinkKey()) > 0,
		})
	}))

	api.Set("onConnect", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return false
		}
		connID := args[0].String()
		fc := newWasmFrameConn(connID)
		connsMu.Lock()
		conns[connID] = fc
		connsMu.Unlock()

		go func() {
			runtimeMu.Lock()
			node := activeNode
			runtimeMu.Unlock()
			if node == nil {
				_ = fc.Close()
				return
			}
			var linkKey []byte
			if node != nil {
				// Only enforce stealth link handshake when enabled on node config.
				linkKey = node.DeriveStealthLinkKey()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			remoteID, err := transport.ExchangeRouteIDServer(ctx, fc, node.NodeID(), linkKey, replayCache)
			cancel()
			if err != nil {
				// Silent rejection (0 bytes sent) on probe/auth failure.
				connsMu.Lock()
				delete(conns, connID)
				connsMu.Unlock()
				_ = fc.Close()
				return
			}
			if err := node.AttachFrameConn(remoteID, fc); err != nil {
				connsMu.Lock()
				delete(conns, connID)
				connsMu.Unlock()
				_ = fc.Close()
				return
			}
			if cb := js.Global().Get("__cfOnAuthed"); cb.Type() == js.TypeFunction {
				cb.Invoke(connID, remoteID)
			}
		}()
		return true
	}))

	api.Set("onMessage", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 2 {
			return false
		}
		connID := args[0].String()
		arr := args[1]
		buf := make([]byte, arr.Get("byteLength").Int())
		js.CopyBytesToGo(buf, arr)

		connsMu.Lock()
		fc := conns[connID]
		connsMu.Unlock()
		if fc == nil {
			return false
		}
		select {
		case fc.recvCh <- buf:
			return true
		case <-fc.closedCh:
			return false
		default:
			return false
		}
	}))

	api.Set("onDisconnect", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 {
			return nil
		}
		connID := args[0].String()
		connsMu.Lock()
		fc := conns[connID]
		delete(conns, connID)
		connsMu.Unlock()
		if fc != nil {
			_ = fc.Close()
		}
		return nil
	}))

	api.Set("peers", js.FuncOf(func(_ js.Value, _ []js.Value) any {
		runtimeMu.Lock()
		node := activeNode
		runtimeMu.Unlock()
		if node == nil {
			return "[]"
		}
		return mustJSON(node.Peers())
	}))

	js.Global().Set("aethermeshWasm", api)
	select {}
}
