package mobileengine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
	"github.com/coder/websocket"
)

type stubCallRecord struct {
	Target string
	Method string
	Params json.RawMessage
}

type stubEventRecord struct {
	Target string
	Method string
	Params json.RawMessage
}

type stubDesktopMeshClient struct {
	mu      sync.Mutex
	calls   []stubCallRecord
	events  []stubEventRecord
	subs    map[string]func(mesh.Packet)
	callFn  func(target, method string, rawParams json.RawMessage) (any, []string, error)
	eventCh chan stubEventRecord
}

func newStubDesktopMeshClient() *stubDesktopMeshClient {
	return &stubDesktopMeshClient{
		subs:    make(map[string]func(mesh.Packet)),
		eventCh: make(chan stubEventRecord, 32),
	}
}

func (s *stubDesktopMeshClient) Call(_ context.Context, dstNodeID, method string, params any, out any) ([]string, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	s.mu.Lock()
	s.calls = append(s.calls, stubCallRecord{
		Target: dstNodeID,
		Method: method,
		Params: raw,
	})
	fn := s.callFn
	s.mu.Unlock()

	if fn == nil {
		return []string{"direct"}, nil
	}
	res, via, err := fn(dstNodeID, method, raw)
	if err != nil {
		return via, err
	}
	if out != nil && res != nil {
		b, err := json.Marshal(res)
		if err != nil {
			return via, err
		}
		if err := json.Unmarshal(b, out); err != nil {
			return via, err
		}
	}
	return via, nil
}

func (s *stubDesktopMeshClient) SendEvent(_ context.Context, dstNodeID, method string, params any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	rec := stubEventRecord{
		Target: dstNodeID,
		Method: method,
		Params: raw,
	}
	s.mu.Lock()
	s.events = append(s.events, rec)
	s.mu.Unlock()
	select {
	case s.eventCh <- rec:
	default:
	}
	return nil
}

func (s *stubDesktopMeshClient) SubscribeEvents(key string, fn func(mesh.Packet)) func() {
	s.mu.Lock()
	s.subs[key] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.subs, key)
		s.mu.Unlock()
	}
}

func (s *stubDesktopMeshClient) emit(pkt mesh.Packet) {
	s.mu.Lock()
	fns := make([]func(mesh.Packet), 0, len(s.subs))
	for _, fn := range s.subs {
		fns = append(fns, fn)
	}
	s.mu.Unlock()
	for _, fn := range fns {
		fn(pkt)
	}
}

func (s *stubDesktopMeshClient) subCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

func doMobileBridgeJSON(t *testing.T, h http.Handler, method, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:18089"+path, reader)
	req.RemoteAddr = "127.0.0.1:51234"
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("X-Aether-Token", tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestMobileDesktopAndFilesAuthAndCapabilities(t *testing.T) {
	const tok = "mobile-bridge-auth-token"
	eng := NewEngine(t.TempDir(), tok)
	defer eng.Close()
	h := eng.Handler()

	// 1. /api/state exposes remote_desktop and file_transfer capabilities.
	code, state := doMobileBridgeJSON(t, h, http.MethodGet, "/api/state", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/state failed: code=%d state=%v", code, state)
	}
	caps, ok := state["ui_capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("missing ui_capabilities: %#v", state)
	}
	if caps["remote_desktop"] != true || caps["file_transfer"] != true {
		t.Fatalf("expected remote_desktop=true and file_transfer=true, got %#v", caps)
	}

	// 2. Unauthenticated requests to all new endpoints must be rejected with 401.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/desktop/start"},
		{http.MethodPost, "/api/desktop/stop"},
		{http.MethodPost, "/api/desktop/input"},
		{http.MethodGet, "/api/desktop/ws?target=pc1&session_id=s1"},
		{http.MethodPost, "/api/desktop/clipboard"},
		{http.MethodPost, "/api/desktop/action"},
		{http.MethodPost, "/api/files/list"},
		{http.MethodPost, "/api/files/read"},
		{http.MethodPost, "/api/files/write"},
	} {
		unauthCode, _ := doMobileBridgeJSON(t, h, tc.method, tc.path, "", map[string]any{"target": "pc1"})
		if unauthCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: got %d, want 401", tc.method, tc.path, unauthCode)
		}
		badCode, _ := doMobileBridgeJSON(t, h, tc.method, tc.path, "wrong-token", map[string]any{"target": "pc1"})
		if badCode != http.StatusUnauthorized {
			t.Fatalf("%s %s with wrong token: got %d, want 401", tc.method, tc.path, badCode)
		}
	}

	// 3. /api/desktop/ws rejects foreign Origin with 403 while allowing authenticated requests.
	srv := httptest.NewServer(h)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/desktop/ws?target=pc1&session_id=s1&token=" + tok
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"https://evil.example"}},
	})
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign origin on /api/desktop/ws, got resp=%v err=%v", resp, err)
	}
}

func TestMobileDesktopValidationClipboardActionAndFiles(t *testing.T) {
	const tok = "mobile-bridge-ops-token"
	eng := NewEngine(t.TempDir(), tok)
	defer eng.Close()

	stub := newStubDesktopMeshClient()
	stub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		switch method {
		case protocol.MethodDesktopStart:
			var p wireDesktopStartRequest
			_ = json.Unmarshal(rawParams, &p)
			vo := p.ViewOnly
			return wireDesktopStartResponse{
				SessionID: "sess-42",
				Width:     1920,
				Height:    1080,
				ViewOnly:  &vo,
			}, []string{"visiontcp"}, nil
		case protocol.MethodDesktopStop:
			return map[string]any{"stopped": true}, []string{"visiontcp"}, nil
		case methodDesktopClipboard:
			var p wireDesktopClipboardRequest
			_ = json.Unmarshal(rawParams, &p)
			if p.Op == "get" {
				return wireDesktopClipboardResponse{OK: true, Text: "remote-clipboard-data"}, []string{"direct"}, nil
			}
			return wireDesktopClipboardResponse{OK: true, Text: p.Text}, []string{"direct"}, nil
		case methodDesktopAction:
			var p wireDesktopActionRequest
			_ = json.Unmarshal(rawParams, &p)
			return wireDesktopActionResponse{OK: true, Message: "executed " + p.Action}, []string{"direct"}, nil
		case protocol.MethodFileList:
			var p protocol.FileListRequest
			_ = json.Unmarshal(rawParams, &p)
			return protocol.FileListResponse{
				Path: p.Path,
				Entries: []protocol.FileEntry{
					{Name: "notes.txt", IsDir: false, Size: 123, ModTime: "2026-12-03T04:00:00Z"},
				},
			}, []string{"direct"}, nil
		case protocol.MethodFileRead:
			var p protocol.FileReadRequest
			_ = json.Unmarshal(rawParams, &p)
			return protocol.FileReadResponse{
				Path:          p.Path,
				Size:          5,
				Truncated:     false,
				ContentBase64: base64.StdEncoding.EncodeToString([]byte("hello")),
			}, []string{"direct"}, nil
		case protocol.MethodFileWrite:
			var p protocol.FileWriteRequest
			_ = json.Unmarshal(rawParams, &p)
			raw, _ := base64.StdEncoding.DecodeString(p.ContentBase64)
			return protocol.FileWriteResponse{
				Path:         p.Path,
				BytesWritten: len(raw),
			}, []string{"direct"}, nil
		default:
			return nil, nil, nil
		}
	}
	eng.mu.Lock()
	eng.desktopClientOverride = stub
	eng.mu.Unlock()

	h := eng.Handler()

	// 1. Desktop start with view_only & show_cursor + hot update.
	showCursor := true
	code, startResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/start", tok, map[string]any{
		"target":      "mac-studio",
		"fps":         20,
		"quality":     78,
		"max_width":   1920,
		"view_only":   true,
		"show_cursor": &showCursor,
	})
	if code != http.StatusOK || startResp["session_id"] != "sess-42" || startResp["view_only"] != true {
		t.Fatalf("desktop start failed: code=%d resp=%#v", code, startResp)
	}

	// 2. Desktop input forwards extended fields.
	code, inpResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/input", tok, map[string]any{
		"target":    "mac-studio",
		"kind":      "combo",
		"combo":     "Cmd+C",
		"modifiers": []string{"meta"},
		"dx":        0.15,
		"dy":        -0.05,
		"delta_x":   2,
		"code":      "KeyC",
		"text":      "你好",
	})
	if code != http.StatusOK || inpResp["ok"] != true {
		t.Fatalf("desktop input failed: code=%d resp=%#v", code, inpResp)
	}
	select {
	case ev := <-stub.eventCh:
		if ev.Method != protocol.EventDesktopInput || ev.Target != "mac-studio" {
			t.Fatalf("unexpected input event record: %#v", ev)
		}
		var sent wireDesktopInputEvent
		if err := json.Unmarshal(ev.Params, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.SessionID != "sess-42" || sent.Combo != "Cmd+C" || sent.Text != "你好" || sent.DeltaX != 2 || sent.DX != 0.15 {
			t.Fatalf("missing extended fields in sent input: %+v", sent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for desktop_input event")
	}

	// 3. Clipboard > 30 KiB rejected; <= 30 KiB & get succeed.
	overLimit := strings.Repeat("A", 30*1024+1)
	code, _ = doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/clipboard", tok, map[string]any{
		"target": "mac-studio",
		"op":     "set",
		"text":   overLimit,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for clipboard > 30 KiB, got %d", code)
	}

	exactLimit := strings.Repeat("B", 30*1024)
	code, clipSet := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/clipboard", tok, map[string]any{
		"target": "mac-studio",
		"op":     "set",
		"text":   exactLimit,
	})
	if code != http.StatusOK || clipSet["ok"] != true {
		t.Fatalf("expected 200 for 30 KiB clipboard set, got code=%d resp=%#v", code, clipSet)
	}

	code, clipGet := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/clipboard", tok, map[string]any{
		"target": "mac-studio",
		"op":     "get",
	})
	if code != http.StatusOK || clipGet["ok"] != true || clipGet["text"] != "remote-clipboard-data" {
		t.Fatalf("clipboard get failed: code=%d resp=%#v", code, clipGet)
	}

	// 4. Desktop action enforces confirm=true for reboot/shutdown.
	code, _ = doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/action", tok, map[string]any{
		"target":  "mac-studio",
		"action":  "reboot",
		"confirm": false,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfirmed reboot, got %d", code)
	}
	code, actResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/action", tok, map[string]any{
		"target":  "mac-studio",
		"action":  "lock",
		"confirm": false,
	})
	if code != http.StatusOK || actResp["ok"] != true {
		t.Fatalf("desktop action lock failed: code=%d resp=%#v", code, actResp)
	}

	// 5. Files list/read/write (including data_b64 alias and 16 MiB cap).
	code, listResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/files/list", tok, map[string]any{
		"target": "mac-studio",
		"path":   "/Users/alice",
	})
	if code != http.StatusOK || listResp["path"] != "/Users/alice" {
		t.Fatalf("files list failed: code=%d resp=%#v", code, listResp)
	}
	entries, ok := listResp["entries"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("unexpected entries in files/list: %#v", listResp["entries"])
	}

	code, readResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/files/read", tok, map[string]any{
		"target": "mac-studio",
		"path":   "/Users/alice/notes.txt",
	})
	if code != http.StatusOK || readResp["content_base64"] != base64.StdEncoding.EncodeToString([]byte("hello")) {
		t.Fatalf("files read failed: code=%d resp=%#v", code, readResp)
	}

	// Write using data_b64 alias.
	code, writeResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/files/write", tok, map[string]any{
		"target":   "mac-studio",
		"path":     "/tmp/out.bin",
		"data_b64": base64.StdEncoding.EncodeToString([]byte("world!")),
	})
	if code != http.StatusOK || writeResp["ok"] != true || writeResp["written"] != float64(6) {
		t.Fatalf("files write (data_b64) failed: code=%d resp=%#v", code, writeResp)
	}

	// Reject > 16 MiB write.
	tooBigB64 := base64.StdEncoding.EncodeToString(make([]byte, 16*1024*1024+1))
	code, _ = doMobileBridgeJSON(t, h, http.MethodPost, "/api/files/write", tok, map[string]any{
		"target":         "mac-studio",
		"path":           "/tmp/huge.bin",
		"content_base64": tooBigB64,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for > 16 MiB file write, got %d", code)
	}

	// 6. Desktop stop returns stopped: true.
	code, stopResp := doMobileBridgeJSON(t, h, http.MethodPost, "/api/desktop/stop", tok, map[string]any{
		"target": "mac-studio",
	})
	if code != http.StatusOK || stopResp["stopped"] != true {
		t.Fatalf("desktop stop failed: code=%d resp=%#v", code, stopResp)
	}
}

func TestMobileDesktopWebSocketStreamInputBackpressureAndCleanup(t *testing.T) {
	const tok = "mobile-bridge-ws-token"
	eng := NewEngine(t.TempDir(), tok)
	defer eng.Close()

	stub := newStubDesktopMeshClient()
	eng.mu.Lock()
	eng.desktopClientOverride = stub
	eng.mu.Unlock()

	srv := httptest.NewServer(eng.Handler())
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/desktop/ws?target=mac-1&session_id=sid-1&token=" + tok
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Empty Origin (WebView compatible) + ?token= must succeed.
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("WS dial failed: %v", err)
	}

	// Wait for subscription registration.
	deadline := time.Now().Add(2 * time.Second)
	for stub.subCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stub.subCount() != 1 {
		t.Fatalf("expected 1 active desktop WS subscriber, got %d", stub.subCount())
	}

	// Emit a non-matching session frame and a non-desktop event; both must be ignored.
	otherFrame, _ := json.Marshal(wireDesktopFrameEvent{
		SessionID:  "other-sid",
		Seq:        1,
		Width:      100,
		Height:     100,
		Format:     "jpeg",
		DataBase64: "AAAA",
		Timestamp:  1000,
	})
	stub.emit(mesh.Packet{
		Src:      "mac-1",
		Envelope: protocol.Envelope{Method: protocol.EventDesktopFrame, Params: otherFrame},
	})
	stub.emit(mesh.Packet{
		Src:      "mac-1",
		Envelope: protocol.Envelope{Method: protocol.EventPTYOutput, Params: json.RawMessage(`{}`)},
	})

	// Rapidly emit 80 realistic-sized (~22 KiB JSON) frames without reading to verify bounded backpressure drops
	// stale frames deterministically even under -race (exceeds loopback TCP buffer while staying under WS 32 KiB read limit).
	const totalFrames = 80
	dummyFrame := make([]byte, 16*1024)
	for seq := uint64(1); seq <= totalFrames; seq++ {
		dummyFrame[0] = byte(seq)
		frameRaw, _ := json.Marshal(wireDesktopFrameEvent{
			SessionID:  "sid-1",
			Seq:        seq,
			Width:      1280,
			Height:     720,
			Format:     "jpeg",
			DataBase64: base64.StdEncoding.EncodeToString(dummyFrame),
			Timestamp:  int64(1000 + seq),
		})
		stub.emit(mesh.Packet{
			Src:      "mac-1",
			Envelope: protocol.Envelope{Method: protocol.EventDesktopFrame, Params: frameRaw},
		})
	}

	// Drain available frames until we observe seq=totalFrames, verifying stale frames were dropped.
	var receivedSeqs []uint64
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	defer readCancel()
	for {
		typ, data, rerr := conn.Read(readCtx)
		if rerr != nil {
			t.Fatalf("WS read failed: %v (received=%v)", rerr, receivedSeqs)
		}
		if typ != websocket.MessageText {
			t.Fatalf("expected JSON text frame, got type=%v", typ)
		}
		var got wireDesktopFrameEvent
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("unmarshal WS frame JSON: %v", err)
		}
		if got.SessionID != "sid-1" {
			t.Fatalf("received frame from wrong session_id=%q", got.SessionID)
		}
		receivedSeqs = append(receivedSeqs, got.Seq)
		if got.Seq == totalFrames {
			break
		}
	}
	if len(receivedSeqs) >= totalFrames {
		t.Fatalf("expected backpressure to drop old frames out of %d, got all %d: %v", totalFrames, len(receivedSeqs), receivedSeqs)
	}

	// Client sends extended DesktopInputEvent JSON -> forwarded via SendEvent.
	inputPayload, _ := json.Marshal(desktopInputPayload{
		Kind:      "rel_move",
		DX:        0.05,
		DY:        -0.02,
		DeltaX:    1,
		Code:      "Space",
		Text:      "abc",
		Modifiers: []string{"shift"},
		Combo:     "Shift+Space",
	})
	if err := conn.Write(ctx, websocket.MessageText, inputPayload); err != nil {
		t.Fatalf("WS write input failed: %v", err)
	}
	select {
	case ev := <-stub.eventCh:
		if ev.Method != protocol.EventDesktopInput || ev.Target != "mac-1" {
			t.Fatalf("unexpected forwarded WS event: %#v", ev)
		}
		var sent wireDesktopInputEvent
		if err := json.Unmarshal(ev.Params, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.SessionID != "sid-1" || sent.Kind != "rel_move" || sent.DX != 0.05 || sent.Combo != "Shift+Space" {
			t.Fatalf("unexpected WS forwarded input fields: %+v", sent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WS input SendEvent")
	}

	// Closing WS must unsubscribe cleanly with zero subscriber leaks.
	_ = conn.Close(websocket.StatusNormalClosure, "done")
	cleanDeadline := time.Now().Add(2 * time.Second)
	for stub.subCount() > 0 && time.Now().Before(cleanDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stub.subCount() != 0 {
		t.Fatalf("expected subscriber cleanup after WS close, still have %d", stub.subCount())
	}
}
