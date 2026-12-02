package mobileengine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

const (
	desktopClipboardMaxBytes = 30 * 1024
	desktopFileWriteMaxBytes = 16 * 1024 * 1024
	desktopSmallBodyMaxBytes = 1 * 1024 * 1024
	desktopWriteBodyMaxBytes = 24 * 1024 * 1024
	desktopWSFrameQueueMax   = 3
	desktopWSWriteTimeout    = 5 * time.Second

	methodDesktopClipboard = "desktop_clipboard"
	methodDesktopAction    = "desktop_action"
)

type desktopMeshClient interface {
	Call(ctx context.Context, dstNodeID, method string, params any, out any) ([]string, error)
	SendEvent(ctx context.Context, dstNodeID, method string, params any) error
	SubscribeEvents(key string, fn func(mesh.Packet)) func()
}

type desktopStartHTTPRequest struct {
	Target     string `json:"target"`
	FPS        int    `json:"fps,omitempty"`
	Quality    int    `json:"quality,omitempty"`
	MaxWidth   int    `json:"max_width,omitempty"`
	ViewOnly   bool   `json:"view_only,omitempty"`
	ShowCursor *bool  `json:"show_cursor,omitempty"`
}

type wireDesktopStartRequest struct {
	FPS        int   `json:"fps,omitempty"`
	Quality    int   `json:"quality,omitempty"`
	MaxWidth   int   `json:"max_width,omitempty"`
	ViewOnly   bool  `json:"view_only,omitempty"`
	ShowCursor *bool `json:"show_cursor,omitempty"`
}

type wireDesktopStartResponse struct {
	SessionID string `json:"session_id"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	ViewOnly  *bool  `json:"view_only,omitempty"`
}

type wireDesktopStopRequest struct {
	SessionID string `json:"session_id,omitempty"`
}

type desktopInputPayload struct {
	Target    string   `json:"target,omitempty"`
	SessionID string   `json:"session_id,omitempty"`
	Kind      string   `json:"kind"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	DX        float64  `json:"dx,omitempty"`
	DY        float64  `json:"dy,omitempty"`
	Button    int      `json:"button,omitempty"`
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Code      string   `json:"code,omitempty"`
	Text      string   `json:"text,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Combo     string   `json:"combo,omitempty"`
	Pressed   bool     `json:"pressed,omitempty"`
}

type wireDesktopInputEvent struct {
	SessionID string   `json:"session_id,omitempty"`
	Kind      string   `json:"kind"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	DX        float64  `json:"dx,omitempty"`
	DY        float64  `json:"dy,omitempty"`
	Button    int      `json:"button,omitempty"`
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Code      string   `json:"code,omitempty"`
	Text      string   `json:"text,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Combo     string   `json:"combo,omitempty"`
	Pressed   bool     `json:"pressed,omitempty"`
}

type wireDesktopFrameEvent struct {
	SessionID  string `json:"session_id"`
	Seq        uint64 `json:"seq"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	Format     string `json:"format"`
	DataBase64 string `json:"data_b64"`
	Timestamp  int64  `json:"ts"`
}

type wireDesktopClipboardRequest struct {
	Op   string `json:"op"`
	Text string `json:"text,omitempty"`
}

type wireDesktopClipboardResponse struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

type wireDesktopActionRequest struct {
	Action  string `json:"action"`
	Confirm bool   `json:"confirm,omitempty"`
}

type wireDesktopActionResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

type desktopWSConnEntry struct {
	target    string
	sessionID string
	cancel    context.CancelFunc
}

type wsFrameQueue struct {
	mu     sync.Mutex
	closed bool
	maxLen int
	frames [][]byte
	notify chan struct{}
}

func newWSFrameQueue(maxLen int) *wsFrameQueue {
	if maxLen <= 0 {
		maxLen = 2
	}
	return &wsFrameQueue{
		maxLen: maxLen,
		notify: make(chan struct{}, 1),
	}
}

func (q *wsFrameQueue) push(frame []byte) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	for len(q.frames) >= q.maxLen {
		q.frames[0] = nil
		q.frames = q.frames[1:]
	}
	q.frames = append(q.frames, frame)
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *wsFrameQueue) pop(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		if len(q.frames) > 0 {
			frame := q.frames[0]
			q.frames[0] = nil
			q.frames = q.frames[1:]
			q.mu.Unlock()
			return frame, true
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, false
		case <-q.notify:
		}
	}
}

func (q *wsFrameQueue) close() {
	q.mu.Lock()
	q.closed = true
	for i := range q.frames {
		q.frames[i] = nil
	}
	q.frames = nil
	q.mu.Unlock()
}

type mobileDesktopBridge struct {
	mu         sync.Mutex
	lastTarget string
	sessions   map[string]string // target -> session_id
	wsConns    map[string]*desktopWSConnEntry
}

func newMobileDesktopBridge() *mobileDesktopBridge {
	return &mobileDesktopBridge{
		sessions: make(map[string]string),
		wsConns:  make(map[string]*desktopWSConnEntry),
	}
}

func (b *mobileDesktopBridge) recordSession(target, sessionID string) {
	b.mu.Lock()
	b.lastTarget = target
	if sessionID != "" {
		b.sessions[target] = sessionID
	}
	b.mu.Unlock()
}

func (b *mobileDesktopBridge) resolveTargetAndSession(target, sessionID string) (string, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if target == "" {
		target = b.lastTarget
	}
	if sessionID == "" && target != "" {
		sessionID = b.sessions[target]
	}
	return target, sessionID
}

func (b *mobileDesktopBridge) clearAndCancelTarget(target, sessionID string) (string, string) {
	b.mu.Lock()
	if target == "" {
		target = b.lastTarget
	}
	if sessionID == "" && target != "" {
		sessionID = b.sessions[target]
	}
	if target != "" {
		delete(b.sessions, target)
		if b.lastTarget == target {
			b.lastTarget = ""
		}
	}
	var cancels []context.CancelFunc
	for id, entry := range b.wsConns {
		if (target != "" && entry.target == target) || (sessionID != "" && entry.sessionID == sessionID) || (target == "" && sessionID == "") {
			cancels = append(cancels, entry.cancel)
			delete(b.wsConns, id)
		}
	}
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	return target, sessionID
}

func (b *mobileDesktopBridge) registerWS(id, target, sessionID string, cancel context.CancelFunc) {
	b.mu.Lock()
	b.wsConns[id] = &desktopWSConnEntry{
		target:    target,
		sessionID: sessionID,
		cancel:    cancel,
	}
	b.mu.Unlock()
}

func (b *mobileDesktopBridge) unregisterWS(id string) {
	b.mu.Lock()
	delete(b.wsConns, id)
	b.mu.Unlock()
}

func (b *mobileDesktopBridge) CloseAll() {
	b.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(b.wsConns))
	for id, entry := range b.wsConns {
		cancels = append(cancels, entry.cancel)
		delete(b.wsConns, id)
	}
	b.sessions = make(map[string]string)
	b.lastTarget = ""
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

func decodeMobileJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) bool {
	if maxBytes <= 0 {
		maxBytes = desktopSmallBodyMaxBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return false
	}
	return true
}

func isAllowedMobileHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isAllowedMobileWSOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if !isAllowedMobileHost(u.Host) {
		return false
	}
	if r.Host != "" && !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	return true
}

func toWireDesktopInput(req desktopInputPayload, sessionID string) wireDesktopInputEvent {
	return wireDesktopInputEvent{
		SessionID: sessionID,
		Kind:      strings.TrimSpace(req.Kind),
		X:         req.X,
		Y:         req.Y,
		DX:        req.DX,
		DY:        req.DY,
		Button:    req.Button,
		DeltaX:    req.DeltaX,
		DeltaY:    req.DeltaY,
		Key:       req.Key,
		Code:      req.Code,
		Text:      req.Text,
		Modifiers: append([]string(nil), req.Modifiers...),
		Combo:     req.Combo,
		Pressed:   req.Pressed,
	}
}

func (e *Engine) handleDesktopStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req desktopStartHTTPRequest
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var out wireDesktopStartResponse
	via, err := client.Call(ctx, target, protocol.MethodDesktopStart, wireDesktopStartRequest{
		FPS:        req.FPS,
		Quality:    req.Quality,
		MaxWidth:   req.MaxWidth,
		ViewOnly:   req.ViewOnly,
		ShowCursor: req.ShowCursor,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	viewOnly := req.ViewOnly
	if out.ViewOnly != nil {
		viewOnly = *out.ViewOnly
	}
	e.desktopBridge.recordSession(target, out.SessionID)
	sessPayload := map[string]any{
		"session_id": out.SessionID,
		"width":      out.Width,
		"height":     out.Height,
		"view_only":  viewOnly,
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"session_id": out.SessionID,
		"width":      out.Width,
		"height":     out.Height,
		"view_only":  viewOnly,
		"via":        via,
		"session":    sessPayload,
	})
}

func (e *Engine) handleDesktopStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target    string `json:"target"`
		SessionID string `json:"session_id"`
	}
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, true) {
		return
	}
	target, sessionID := e.desktopBridge.clearAndCancelTarget(strings.TrimSpace(req.Target), strings.TrimSpace(req.SessionID))
	client := e.activeDesktopClient()
	if client != nil && target != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		var dummy map[string]any
		_, _ = client.Call(ctx, target, protocol.MethodDesktopStop, wireDesktopStopRequest{SessionID: sessionID}, &dummy)
		cancel()
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stopped": true,
	})
}

func (e *Engine) handleDesktopInput(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req desktopInputPayload
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target, sessionID := e.desktopBridge.resolveTargetAndSession(strings.TrimSpace(req.Target), strings.TrimSpace(req.SessionID))
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Kind) == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "kind is required"})
		return
	}
	if len(req.Text) > desktopClipboardMaxBytes {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "input text exceeds 30 KiB limit"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := client.SendEvent(ctx, target, protocol.EventDesktopInput, toWireDesktopInput(req, sessionID)); err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (e *Engine) handleDesktopWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !isAllowedMobileWSOrigin(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	target, sessionID := e.desktopBridge.resolveTargetAndSession(
		strings.TrimSpace(r.URL.Query().Get("target")),
		strings.TrimSpace(r.URL.Query().Get("session_id")),
	)
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin explicitly verified above via isAllowedMobileWSOrigin
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20)

	ctx, cancel := context.WithCancel(r.Context())
	wsID := uuid.NewString()[:8]
	e.desktopBridge.registerWS(wsID, target, sessionID, cancel)

	var srcMu sync.Mutex
	var lastFrameSrc string

	queue := newWSFrameQueue(desktopWSFrameQueueMax)
	unsub := client.SubscribeEvents("mobile-desktop-ws:"+wsID, func(pkt mesh.Packet) {
		if pkt.Envelope.Method != protocol.EventDesktopFrame {
			return
		}
		var ev wireDesktopFrameEvent
		if json.Unmarshal(pkt.Envelope.Params, &ev) != nil {
			return
		}
		if sessionID != "" && ev.SessionID != sessionID {
			return
		}
		if ev.DataBase64 == "" {
			return
		}
		if ev.Format == "" {
			ev.Format = "jpeg"
		}
		if pkt.Src != "" {
			srcMu.Lock()
			lastFrameSrc = pkt.Src
			srcMu.Unlock()
		}
		rawJSON, merr := json.Marshal(ev)
		if merr != nil {
			return
		}
		queue.push(rawJSON)
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			frame, ok := queue.pop(ctx)
			if !ok {
				return
			}
			wCtx, wCancel := context.WithTimeout(ctx, desktopWSWriteTimeout)
			wErr := conn.Write(wCtx, websocket.MessageText, frame)
			wCancel()
			if wErr != nil {
				cancel()
				return
			}
		}
	}()

	defer func() {
		cancel()
		queue.close()
		if unsub != nil {
			unsub()
		}
		e.desktopBridge.unregisterWS(wsID)
		_ = conn.CloseNow()
		wg.Wait()
	}()

	for {
		_, msg, rerr := conn.Read(ctx)
		if rerr != nil {
			return
		}
		var ev desktopInputPayload
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		if strings.TrimSpace(ev.Kind) == "" || len(ev.Text) > desktopClipboardMaxBytes {
			continue
		}
		evTarget := strings.TrimSpace(ev.Target)
		evSID := strings.TrimSpace(ev.SessionID)
		if evTarget == "" || evSID == "" {
			fallbackTarget, fallbackSID := e.desktopBridge.resolveTargetAndSession(target, sessionID)
			if evTarget == "" {
				evTarget = fallbackTarget
			}
			if evTarget == "" {
				srcMu.Lock()
				evTarget = lastFrameSrc
				srcMu.Unlock()
			}
			if evSID == "" {
				evSID = fallbackSID
			}
		}
		if evTarget == "" {
			continue
		}
		c := e.activeDesktopClient()
		if c == nil {
			continue
		}
		sendCtx, sendCancel := context.WithTimeout(ctx, 3*time.Second)
		_ = c.SendEvent(sendCtx, evTarget, protocol.EventDesktopInput, toWireDesktopInput(ev, evSID))
		sendCancel()
	}
}

func (e *Engine) handleDesktopClipboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Op     string `json:"op"`
		Text   string `json:"text"`
	}
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	op := strings.ToLower(strings.TrimSpace(req.Op))
	if op != "get" && op != "set" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "op must be get or set"})
		return
	}
	if len(req.Text) > desktopClipboardMaxBytes {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "clipboard text exceeds 30 KiB limit"})
		return
	}
	text := req.Text
	if op == "get" {
		text = ""
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var out wireDesktopClipboardResponse
	via, err := client.Call(ctx, target, methodDesktopClipboard, wireDesktopClipboardRequest{
		Op:   op,
		Text: text,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"ok":   out.OK,
		"text": out.Text,
		"via":  via,
	})
}

func (e *Engine) handleDesktopAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target  string `json:"target"`
		Action  string `json:"action"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "action is required"})
		return
	}
	if (action == "reboot" || action == "shutdown") && !req.Confirm {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "reboot and shutdown require confirm=true"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var out wireDesktopActionResponse
	via, err := client.Call(ctx, target, methodDesktopAction, wireDesktopActionRequest{
		Action:  action,
		Confirm: req.Confirm,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"ok":      out.OK,
		"message": out.Message,
		"via":     via,
	})
}

func (e *Engine) handleFilesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Path   string `json:"path"`
	}
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var out protocol.FileListResponse
	via, err := client.Call(ctx, target, protocol.MethodFileList, protocol.FileListRequest{
		Path: req.Path,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	entries := out.Entries
	if entries == nil {
		entries = []protocol.FileEntry{}
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"path":    out.Path,
		"entries": entries,
		"via":     via,
	})
}

func (e *Engine) handleFilesRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target   string `json:"target"`
		Path     string `json:"path"`
		MaxBytes int    `json:"max_bytes,omitempty"`
	}
	if !decodeMobileJSONBody(w, r, desktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "path is required"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var out protocol.FileReadResponse
	via, err := client.Call(ctx, target, protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     req.Path,
		MaxBytes: req.MaxBytes,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"path":           out.Path,
		"size":           out.Size,
		"truncated":      out.Truncated,
		"content_base64": out.ContentBase64,
		"via":            via,
	})
}

func (e *Engine) handleFilesWrite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMobileJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target        string `json:"target"`
		Path          string `json:"path"`
		ContentBase64 string `json:"content_base64"`
		DataB64       string `json:"data_b64"`
		CreateDirs    bool   `json:"create_dirs,omitempty"`
		Append        bool   `json:"append,omitempty"`
	}
	if !decodeMobileJSONBody(w, r, desktopWriteBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "path is required"})
		return
	}
	b64 := strings.TrimSpace(req.ContentBase64)
	if b64 == "" {
		b64 = strings.TrimSpace(req.DataB64)
	}
	maxEncodedLen := base64.StdEncoding.EncodedLen(desktopFileWriteMaxBytes)
	if len(b64) > maxEncodedLen {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "file write payload exceeds 16 MiB limit"})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid base64 content: " + err.Error()})
		return
	}
	if len(raw) > desktopFileWriteMaxBytes {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "file write payload exceeds 16 MiB limit"})
		return
	}
	client := e.activeDesktopClient()
	if client == nil {
		writeMobileJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var out protocol.FileWriteResponse
	via, err := client.Call(ctx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          req.Path,
		ContentBase64: b64,
		CreateDirs:    req.CreateDirs,
		Append:        req.Append,
	}, &out)
	if err != nil {
		writeMobileJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeMobileJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"path":          out.Path,
		"written":       out.BytesWritten,
		"bytes_written": out.BytesWritten,
		"via":           via,
	})
}
