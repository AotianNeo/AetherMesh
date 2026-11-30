package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

type desktopViewer struct {
	mu      sync.Mutex
	node    *mesh.Node
	target  string
	sessID  string
	unsub   func()
	clients map[*wsClient]struct{}
}

func newDesktopViewer() *desktopViewer {
	return &desktopViewer{
		clients: make(map[*wsClient]struct{}),
	}
}

func (d *desktopViewer) Start(ctx context.Context, node *mesh.Node, target string, fps, quality, maxWidth int) (protocol.DesktopStartResponse, error) {
	if node == nil {
		return protocol.DesktopStartResponse{}, fmt.Errorf("Mesh 未连接")
	}
	if target == "" {
		return protocol.DesktopStartResponse{}, fmt.Errorf("请先选择目标Agent")
	}

	var resp protocol.DesktopStartResponse
	_, err := node.Call(ctx, target, protocol.MethodDesktopStart, protocol.DesktopStartRequest{
		FPS:      fps,
		Quality:  quality,
		MaxWidth: maxWidth,
	}, &resp)
	if err != nil {
		return protocol.DesktopStartResponse{}, err
	}

	d.mu.Lock()
	if d.unsub != nil {
		d.unsub()
		d.unsub = nil
	}
	d.node = node
	d.target = target
	d.sessID = resp.SessionID
	d.unsub = node.SubscribeEvents("desktop-viewer:"+target, func(pkt mesh.Packet) {
		if pkt.Envelope.Method != protocol.EventDesktopFrame {
			return
		}
		var ev protocol.DesktopFrameEvent
		if json.Unmarshal(pkt.Envelope.Params, &ev) != nil {
			return
		}
		raw, err := base64.StdEncoding.DecodeString(ev.DataBase64)
		if err != nil || len(raw) == 0 {
			return
		}
		d.broadcastBinary(raw)
	})
	d.mu.Unlock()
	return resp, nil
}

func (d *desktopViewer) Stop(node *mesh.Node, target string) {
	d.mu.Lock()
	if target == "" {
		target = d.target
	}
	unsub := d.unsub
	d.unsub = nil
	sessID := d.sessID
	d.sessID = ""
	d.target = ""
	clients := make([]*wsClient, 0, len(d.clients))
	for c := range d.clients {
		clients = append(clients, c)
	}
	d.clients = make(map[*wsClient]struct{})
	d.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	for _, c := range clients {
		_ = c.conn.CloseNow()
	}
	if node != nil && target != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		var dummy map[string]any
		_, _ = node.Call(ctx, target, protocol.MethodDesktopStop, protocol.DesktopStopRequest{SessionID: sessID}, &dummy)
		cancel()
	}
}

func (d *desktopViewer) broadcastBinary(raw []byte) {
	d.mu.Lock()
	clients := make([]*wsClient, 0, len(d.clients))
	for c := range d.clients {
		clients = append(clients, c)
	}
	d.mu.Unlock()

	for _, c := range clients {
		if err := c.writeBinary(raw); err != nil {
			d.mu.Lock()
			delete(d.clients, c)
			d.mu.Unlock()
			_ = c.conn.CloseNow()
		}
	}
}

func (d *desktopViewer) handleWS(w http.ResponseWriter, r *http.Request, accept func(http.ResponseWriter, *http.Request) (*websocket.Conn, error), getNode func() *mesh.Node) {
	conn, err := accept(w, r)
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20)
	client := &wsClient{conn: conn}
	d.mu.Lock()
	d.clients[client] = struct{}{}
	d.mu.Unlock()

	defer func() {
		d.mu.Lock()
		delete(d.clients, client)
		d.mu.Unlock()
		_ = conn.CloseNow()
	}()

	for {
		_, msg, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var ev protocol.DesktopInputEvent
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		d.mu.Lock()
		target := d.target
		sessID := d.sessID
		d.mu.Unlock()
		node := getNode()
		if node != nil && target != "" {
			ev.SessionID = sessID
			_ = node.SendEvent(context.Background(), target, protocol.EventDesktopInput, ev)
		}
	}
}
