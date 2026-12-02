package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

func TestValidateLoopbackUIAddr(t *testing.T) {
	allowed := []string{
		"127.0.0.1:10809",
		"127.0.0.2:10809",
		"[::1]:10809",
		"localhost:10809",
	}
	for _, addr := range allowed {
		if err := validateLoopbackUIAddr(addr); err != nil {
			t.Fatalf("expected %q to be allowed, got error: %v", addr, err)
		}
	}

	rejected := []string{
		"0.0.0.0:10809",
		":10809",
		"[::]:10809",
		"192.168.1.50:10809",
		"10.0.0.1:10809",
		"evil.example:10809",
		"127.0.0.1",
		"127.0.0.1:",
	}
	for _, addr := range rejected {
		if err := validateLoopbackUIAddr(addr); err == nil {
			t.Fatalf("expected %q to be rejected", addr)
		}
	}
}

func TestGUIMiddlewareRejectsNonLoopbackAndSpoofedHost(t *testing.T) {
	st := newAppState(guiConfig{})
	st.listenPort = "10809"
	handler := st.routes()

	// 1. Non-loopback RemoteAddr with spoofed Host header must be rejected (403).
	for _, path := range []string{"/", "/api/state"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809"+path, nil)
		req.RemoteAddr = "203.0.113.10:55555"
		req.Host = "127.0.0.1:10809"
		req.Header.Set("X-Aether-Token", st.sessionToken)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("path %s non-loopback RemoteAddr with spoofed Host: got %d, want 403", path, rec.Code)
		}
	}

	// 2. Malformed RemoteAddr (missing port) must be rejected (403).
	reqMalformed := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/", nil)
	reqMalformed.RemoteAddr = "127.0.0.1"
	reqMalformed.Host = "127.0.0.1:10809"
	recMalformed := httptest.NewRecorder()
	handler.ServeHTTP(recMalformed, reqMalformed)
	if recMalformed.Code != http.StatusForbidden {
		t.Fatalf("malformed RemoteAddr: got %d, want 403", recMalformed.Code)
	}

	// 3. Loopback RemoteAddr with spoofed/wrong Host header must be rejected (403).
	for _, badHost := range []string{"evil.example:10809", "127.0.0.1:9999", "192.168.1.5:10809", ""} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/", nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = badHost
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad Host %q: got %d, want 403", badHost, rec.Code)
		}
	}

	// 4. Loopback IPv4 and IPv6 RemoteAddr + allowed Host succeed with security headers.
	for _, tc := range []struct {
		remote string
		host   string
	}{
		{"127.0.0.1:54321", "127.0.0.1:10809"},
		{"[::1]:54321", "[::1]:10809"},
		{"127.0.0.1:54321", "localhost:10809"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/api/state", nil)
		req.RemoteAddr = tc.remote
		req.Host = tc.host
		req.Header.Set("X-Aether-Token", st.sessionToken)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("valid loopback (%s, %s): got %d, want 200 (body=%s)", tc.remote, tc.host, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("missing or wrong X-Content-Type-Options: %q", got)
		}
		csp := rec.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("missing or weak Content-Security-Policy: %q", csp)
		}
	}
}

func TestRedactGUIConfigStealthFields(t *testing.T) {
	cfg := guiConfig{
		UserKey:    "0123456789abcdef0123456789abcdef",
		NodeName:   "test-node",
		HideRelay:  true,
		GuardPeers: []string{"guard-a", "guard-b"},
	}
	red := redactGUIConfig(cfg)
	if !red.HideRelay {
		t.Fatalf("expected HideRelay preserved in redacted config: %+v", red)
	}
	if len(red.GuardPeers) != 2 || red.GuardPeers[0] != "guard-a" || red.GuardPeers[1] != "guard-b" {
		t.Fatalf("expected GuardPeers preserved in redacted config: %+v", red.GuardPeers)
	}
	b, err := json.Marshal(red)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"hide_relay":true`) || !strings.Contains(s, `"guard_peers":["guard-a","guard-b"]`) {
		t.Fatalf("unexpected JSON serialization: %s", s)
	}
}

func TestFrontendShellServesLocalAssetsAndForwardsAPI(t *testing.T) {
	const backendTok = "backend-secret-token"
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "aether_token", Value: backendTok, Path: "/"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"role":"backend"}`))
			return
		}
		if r.URL.Path == "/api/state" {
			if r.Header.Get("X-Aether-Token") != backendTok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"connected":true,"node_id":"mock-root-backend","visiontcp_supported":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer backend.Close()

	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	uiURL, closeShell, err := startFrontendShell(backendAddr)
	if err != nil {
		t.Fatalf("startFrontendShell: %v", err)
	}
	defer func() { _ = closeShell() }()

	// 1. GET / serves local embedded index.html and issues frontend session cookie
	resp, err := http.Get(uiURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "<title>AetherMesh</title>") {
		t.Fatalf("expected local index.html, got status=%d len=%d", resp.StatusCode, len(bodyBytes))
	}
	var frontTok string
	for _, c := range resp.Cookies() {
		if c.Name == "aether_token" {
			frontTok = c.Value
			break
		}
	}
	if frontTok == "" {
		t.Fatalf("frontend shell did not issue aether_token cookie")
	}

	// 2. Unauthenticated /api/state is rejected by frontend shell
	unauthResp, err := http.Get(uiURL + "/api/state")
	if err != nil {
		t.Fatalf("unauth GET /api/state: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	// 3. Authenticated /api/state forwards to backend and returns backend JSON with desktop UI metadata
	req, _ := http.NewRequest(http.MethodGet, uiURL+"/api/state", nil)
	req.Header.Set("X-Aether-Token", frontTok)
	authResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth GET /api/state: %v", err)
	}
	authBody, _ := io.ReadAll(authResp.Body)
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK || !strings.Contains(string(authBody), "mock-root-backend") {
		t.Fatalf("expected forwarded backend JSON, got status=%d body=%s", authResp.StatusCode, string(authBody))
	}
	var forwardedState map[string]any
	if err := json.Unmarshal(authBody, &forwardedState); err != nil {
		t.Fatalf("decode forwarded /api/state: %v", err)
	}
	assertDesktopUIProfileAndCaps(t, forwardedState)

	// 4. Shared static assets are served cleanly from internal/webui
	for _, asset := range []struct {
		path      string
		wantCType string
	}{
		{"/styles.css", "text/css"},
		{"/app.js", "javascript"},
		{"/api.js", "javascript"},
		{"/topology.js", "javascript"},
		{"/terminal.js", "javascript"},
		{"/xterm.min.js", "javascript"},
		{"/xterm.css", "text/css"},
		{"/xterm-addon-fit.min.js", "javascript"},
	} {
		ar, err := http.Get(uiURL + asset.path)
		if err != nil {
			t.Fatalf("GET %s: %v", asset.path, err)
		}
		ab, _ := io.ReadAll(ar.Body)
		_ = ar.Body.Close()
		if ar.StatusCode != http.StatusOK || len(ab) == 0 {
			t.Fatalf("GET %s: status=%d len=%d", asset.path, ar.StatusCode, len(ab))
		}
		if ct := ar.Header.Get("Content-Type"); !strings.Contains(strings.ToLower(ct), asset.wantCType) {
			t.Fatalf("GET %s: Content-Type=%q want containing %q", asset.path, ct, asset.wantCType)
		}
		if got := ar.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s: X-Content-Type-Options=%q want nosniff", asset.path, got)
		}
	}

	missResp, err := http.Get(uiURL + "/missing-asset.js")
	if err != nil {
		t.Fatalf("GET /missing-asset.js: %v", err)
	}
	_ = missResp.Body.Close()
	if missResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing asset, got %d", missResp.StatusCode)
	}
}

func assertDesktopUIProfileAndCaps(t *testing.T, state map[string]any) {
	t.Helper()
	if state["ui_profile"] != "desktop" {
		t.Fatalf("expected ui_profile=desktop, got %#v", state["ui_profile"])
	}
	rawCaps, ok := state["ui_capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("expected ui_capabilities map, got %#v", state["ui_capabilities"])
	}
	wantKeys := []string{
		"terminal_ws",
		"remote_desktop",
		"file_transfer",
		"daemon_service",
		"dock_replay",
		"tun_desktop",
		"account_session",
		"chat",
		"topology",
	}
	for _, k := range wantKeys {
		if rawCaps[k] != true {
			t.Fatalf("expected ui_capabilities[%q]=true, got %#v", k, rawCaps[k])
		}
	}
}

func TestDesktopAppStateProfileCapabilitiesAndAssets(t *testing.T) {
	st := newAppState(guiConfig{})
	st.listenPort = "10809"
	handler := st.routes()

	// 1. /api/state includes desktop ui_profile and ui_capabilities.
	reqState := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/state", nil)
	reqState.RemoteAddr = "127.0.0.1:54321"
	reqState.Host = "127.0.0.1:10809"
	reqState.Header.Set("X-Aether-Token", st.sessionToken)
	recState := httptest.NewRecorder()
	handler.ServeHTTP(recState, reqState)
	if recState.Code != http.StatusOK {
		t.Fatalf("GET /api/state: status=%d body=%s", recState.Code, recState.Body.String())
	}
	var state map[string]any
	if err := json.Unmarshal(recState.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode /api/state: %v", err)
	}
	assertDesktopUIProfileAndCaps(t, state)

	// 2. Root / and shared assets succeed with security headers and session cookie.
	reqRoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/", nil)
	reqRoot.RemoteAddr = "127.0.0.1:54321"
	reqRoot.Host = "127.0.0.1:10809"
	recRoot := httptest.NewRecorder()
	handler.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK || !strings.Contains(recRoot.Body.String(), "<title>AetherMesh</title>") {
		t.Fatalf("GET /: status=%d body=%q", recRoot.Code, recRoot.Body.String())
	}
	var hasTokenCookie bool
	for _, c := range recRoot.Result().Cookies() {
		if c.Name == "aether_token" && c.Value == st.sessionToken {
			hasTokenCookie = true
		}
	}
	if !hasTokenCookie {
		t.Fatalf("GET / did not set matching aether_token cookie")
	}

	for _, p := range []string{"/styles.css", "/app.js", "/api.js", "/topology.js", "/terminal.js", "/xterm.min.js", "/xterm.css", "/xterm-addon-fit.min.js"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809"+p, nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = "127.0.0.1:10809"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s: status=%d len=%d", p, rec.Code, rec.Body.Len())
		}
	}

	// 3. Traversal/unknown paths never succeed (404 or safe redirect to 404).
	for _, p := range []string{"/missing.js", "/etc/passwd", "/embed.go"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809"+p, nil)
		req.RemoteAddr = "127.0.0.1:54321"
		req.Host = "127.0.0.1:10809"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d", p, rec.Code)
		}
	}
	reqTrav := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/../etc/passwd", nil)
	reqTrav.RemoteAddr = "127.0.0.1:54321"
	reqTrav.Host = "127.0.0.1:10809"
	recTrav := httptest.NewRecorder()
	handler.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code == http.StatusOK {
		t.Fatalf("GET /../etc/passwd must never succeed, got 200")
	}

	// 4. Headless mode returns JSON on / and 404 on static assets.
	st.headless = true
	reqHeadless := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/", nil)
	reqHeadless.RemoteAddr = "127.0.0.1:54321"
	reqHeadless.Host = "127.0.0.1:10809"
	recHeadless := httptest.NewRecorder()
	handler.ServeHTTP(recHeadless, reqHeadless)
	if recHeadless.Code != http.StatusOK || !strings.Contains(recHeadless.Body.String(), `"role":"backend"`) {
		t.Fatalf("headless GET /: status=%d body=%s", recHeadless.Code, recHeadless.Body.String())
	}
}

type stubGUICallRecord struct {
	Target string
	Method string
	Params json.RawMessage
}

type stubGUIEventRecord struct {
	Target string
	Method string
	Params json.RawMessage
}

type stubGUIDesktopMeshClient struct {
	mu      sync.Mutex
	calls   []stubGUICallRecord
	events  []stubGUIEventRecord
	subs    map[string]func(mesh.Packet)
	callFn  func(target, method string, rawParams json.RawMessage) (any, []string, error)
	eventCh chan stubGUIEventRecord
}

func newStubGUIDesktopMeshClient() *stubGUIDesktopMeshClient {
	return &stubGUIDesktopMeshClient{
		subs:    make(map[string]func(mesh.Packet)),
		eventCh: make(chan stubGUIEventRecord, 32),
	}
}

func (s *stubGUIDesktopMeshClient) Call(_ context.Context, dstNodeID, method string, params any, out any) ([]string, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	s.mu.Lock()
	s.calls = append(s.calls, stubGUICallRecord{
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

func (s *stubGUIDesktopMeshClient) SendEvent(_ context.Context, dstNodeID, method string, params any) error {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	rec := stubGUIEventRecord{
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

func (s *stubGUIDesktopMeshClient) SubscribeEvents(key string, fn func(mesh.Packet)) func() {
	s.mu.Lock()
	s.subs[key] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.subs, key)
		s.mu.Unlock()
	}
}

func (s *stubGUIDesktopMeshClient) emit(pkt mesh.Packet) {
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

func (s *stubGUIDesktopMeshClient) subCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

func doGUIJSON(t *testing.T, h http.Handler, host, method, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://"+host+path, reader)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Host = host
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

func TestDesktopAndFilesEndpointsAndFrontendForwarding(t *testing.T) {
	st := newAppState(guiConfig{})
	stub := newStubGUIDesktopMeshClient()
	stub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		switch method {
		case protocol.MethodDesktopStart:
			var p guiWireDesktopStartRequest
			_ = json.Unmarshal(rawParams, &p)
			vo := p.ViewOnly
			return guiWireDesktopStartResponse{
				SessionID: "gui-sess-1",
				Width:     1920,
				Height:    1200,
				ViewOnly:  &vo,
			}, []string{"visiontcp"}, nil
		case protocol.MethodDesktopStop:
			return map[string]any{"stopped": true}, []string{"visiontcp"}, nil
		case guiMethodDesktopClipboard:
			var p guiWireDesktopClipboardRequest
			_ = json.Unmarshal(rawParams, &p)
			if p.Op == "get" {
				return guiWireDesktopClipboardResponse{OK: true, Text: "desk-clip"}, []string{"direct"}, nil
			}
			return guiWireDesktopClipboardResponse{OK: true, Text: p.Text}, []string{"direct"}, nil
		case guiMethodDesktopAction:
			var p guiWireDesktopActionRequest
			_ = json.Unmarshal(rawParams, &p)
			return guiWireDesktopActionResponse{OK: true, Message: "ok:" + p.Action}, []string{"direct"}, nil
		case protocol.MethodFileList:
			var p protocol.FileListRequest
			_ = json.Unmarshal(rawParams, &p)
			return protocol.FileListResponse{
				Path: p.Path,
				Entries: []protocol.FileEntry{
					{Name: "app.log", IsDir: false, Size: 42, ModTime: "2026-12-03T04:30:00Z"},
				},
			}, []string{"direct"}, nil
		case protocol.MethodFileRead:
			var p protocol.FileReadRequest
			_ = json.Unmarshal(rawParams, &p)
			return protocol.FileReadResponse{
				Path:          p.Path,
				Size:          3,
				Truncated:     false,
				ContentBase64: base64.StdEncoding.EncodeToString([]byte("abc")),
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
	st.mu.Lock()
	st.desktopClientOverride = stub
	st.headless = true
	st.mu.Unlock()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	st.listenPort = port
	backendSrv := &http.Server{Handler: st.routes()}
	go func() { _ = backendSrv.Serve(ln) }()
	defer func() { _ = backendSrv.Close() }()

	// Direct backend auth checks.
	h := st.routes()
	for _, ep := range []string{
		"/api/desktop/start",
		"/api/desktop/stop",
		"/api/desktop/input",
		"/api/desktop/clipboard",
		"/api/desktop/action",
		"/api/files/list",
		"/api/files/read",
		"/api/files/write",
	} {
		code, _ := doGUIJSON(t, h, ln.Addr().String(), http.MethodPost, ep, "", map[string]any{"target": "win-host"})
		if code != http.StatusUnauthorized {
			t.Fatalf("POST %s without token: got %d, want 401", ep, code)
		}
	}

	// Start frontendShell forwarding to the privileged backend.
	uiURL, closeShell, err := startFrontendShell(ln.Addr().String())
	if err != nil {
		t.Fatalf("startFrontendShell: %v", err)
	}
	defer func() { _ = closeShell() }()

	resp, err := http.Get(uiURL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	var frontTok string
	for _, c := range resp.Cookies() {
		if c.Name == "aether_token" {
			frontTok = c.Value
			break
		}
	}
	if frontTok == "" {
		t.Fatal("missing frontend shell aether_token cookie")
	}

	callShell := func(path string, body any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPost, uiURL+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aether-Token", frontTok)
		req.Header.Set("Origin", uiURL)
		r, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("POST %s: %v", path, rerr)
		}
		defer r.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(r.Body).Decode(&out)
		return r.StatusCode, out
	}

	// 1. Desktop start with view_only & show_cursor + hot update via frontendShell.
	showCursor := false
	code, startOut := callShell("/api/desktop/start", map[string]any{
		"target":      "win-host",
		"fps":         30,
		"quality":     90,
		"max_width":   2560,
		"view_only":   true,
		"show_cursor": &showCursor,
	})
	if code != http.StatusOK || startOut["session_id"] != "gui-sess-1" || startOut["view_only"] != true {
		t.Fatalf("forwarded desktop start failed: code=%d out=%#v", code, startOut)
	}
	if sessMap, ok := startOut["session"].(map[string]any); !ok || sessMap["session_id"] != "gui-sess-1" {
		t.Fatalf("expected nested session compatibility object, got %#v", startOut["session"])
	}

	// Hot update view_only=false without breaking session.
	code, hotOut := callShell("/api/desktop/start", map[string]any{
		"target":    "win-host",
		"fps":       15,
		"quality":   72,
		"max_width": 1440,
		"view_only": false,
	})
	if code != http.StatusOK || hotOut["view_only"] != false {
		t.Fatalf("hot update failed: code=%d out=%#v", code, hotOut)
	}

	// 2. /api/desktop/input extended fields.
	code, inpOut := callShell("/api/desktop/input", map[string]any{
		"target":    "win-host",
		"kind":      "text",
		"dx":        0.25,
		"dy":        0.5,
		"delta_x":   -3,
		"code":      "Enter",
		"text":      "测试文本",
		"modifiers": []string{"ctrl", "shift"},
		"combo":     "Ctrl+Shift+V",
	})
	if code != http.StatusOK || inpOut["ok"] != true {
		t.Fatalf("forwarded desktop input failed: code=%d out=%#v", code, inpOut)
	}
	select {
	case ev := <-stub.eventCh:
		var sent guiWireDesktopInputEvent
		if err := json.Unmarshal(ev.Params, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.SessionID != "gui-sess-1" || sent.Text != "测试文本" || sent.Combo != "Ctrl+Shift+V" || sent.DeltaX != -3 {
			t.Fatalf("unexpected forwarded input fields: %+v", sent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for forwarded desktop input event")
	}

	// 3. /api/desktop/ws via frontendShell: pushes JSON frames and forwards extended WS input.
	wsURL := "ws" + strings.TrimPrefix(uiURL, "http") + "/api/desktop/ws?target=win-host&session_id=gui-sess-1&token=" + frontTok
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Missing Origin must be rejected 403 by desktop WS guard.
	_, badResp, badErr := websocket.Dial(ctx, wsURL, nil)
	if badErr == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for missing Origin on desktop WS, got resp=%v err=%v", badResp, badErr)
	}

	wsConn, _, werr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{uiURL}},
	})
	if werr != nil {
		t.Fatalf("desktop WS dial failed: %v", werr)
	}
	deadline := time.Now().Add(2 * time.Second)
	for stub.subCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stub.subCount() != 1 {
		t.Fatalf("expected 1 subscriber, got %d", stub.subCount())
	}

	frameRaw, _ := json.Marshal(guiWireDesktopFrameEvent{
		SessionID:  "gui-sess-1",
		Seq:        7,
		Width:      1920,
		Height:     1200,
		Format:     "jpeg",
		DataBase64: base64.StdEncoding.EncodeToString([]byte("jpeg-bytes")),
		Timestamp:  12345678,
	})
	stub.emit(mesh.Packet{
		Src:      "win-host",
		Envelope: protocol.Envelope{Method: protocol.EventDesktopFrame, Params: frameRaw},
	})

	typ, gotBytes, rerr := wsConn.Read(ctx)
	if rerr != nil || typ != websocket.MessageText {
		t.Fatalf("WS read frame failed: typ=%v err=%v", typ, rerr)
	}
	var gotFrame guiWireDesktopFrameEvent
	if err := json.Unmarshal(gotBytes, &gotFrame); err != nil {
		t.Fatalf("decode WS frame JSON: %v", err)
	}
	if gotFrame.SessionID != "gui-sess-1" || gotFrame.Seq != 7 {
		t.Fatalf("unexpected WS frame: %+v", gotFrame)
	}

	wsInput, _ := json.Marshal(guiDesktopInputPayload{
		Kind:      "combo",
		Combo:     "Alt+Tab",
		Modifiers: []string{"alt"},
		Code:      "Tab",
	})
	if err := wsConn.Write(ctx, websocket.MessageText, wsInput); err != nil {
		t.Fatalf("WS write input: %v", err)
	}
	select {
	case ev := <-stub.eventCh:
		var sent guiWireDesktopInputEvent
		_ = json.Unmarshal(ev.Params, &sent)
		if sent.Combo != "Alt+Tab" || sent.Code != "Tab" || sent.SessionID != "gui-sess-1" {
			t.Fatalf("unexpected WS forwarded input: %+v", sent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WS forwarded input")
	}
	_ = wsConn.Close(websocket.StatusNormalClosure, "bye")

	cleanDeadline := time.Now().Add(2 * time.Second)
	for stub.subCount() > 0 && time.Now().Before(cleanDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if stub.subCount() != 0 {
		t.Fatalf("expected 0 subscribers after WS close, got %d", stub.subCount())
	}

	// 4. Clipboard, Action, and Files endpoints via frontendShell.
	code, _ = callShell("/api/desktop/clipboard", map[string]any{
		"target": "win-host",
		"op":     "set",
		"text":   strings.Repeat("x", 30*1024+1),
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized clipboard, got %d", code)
	}
	code, clipOut := callShell("/api/desktop/clipboard", map[string]any{
		"target": "win-host",
		"op":     "get",
	})
	if code != http.StatusOK || clipOut["ok"] != true || clipOut["text"] != "desk-clip" {
		t.Fatalf("clipboard get failed: code=%d out=%#v", code, clipOut)
	}

	code, _ = callShell("/api/desktop/action", map[string]any{
		"target":  "win-host",
		"action":  "shutdown",
		"confirm": false,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unconfirmed shutdown, got %d", code)
	}
	code, actOut := callShell("/api/desktop/action", map[string]any{
		"target":  "win-host",
		"action":  "shutdown",
		"confirm": true,
	})
	if code != http.StatusOK || actOut["ok"] != true {
		t.Fatalf("confirmed shutdown failed: code=%d out=%#v", code, actOut)
	}

	code, flOut := callShell("/api/files/list", map[string]any{
		"target": "win-host",
		"path":   "C:\\Logs",
	})
	if code != http.StatusOK || flOut["path"] != "C:\\Logs" {
		t.Fatalf("files list failed: code=%d out=%#v", code, flOut)
	}
	code, frOut := callShell("/api/files/read", map[string]any{
		"target": "win-host",
		"path":   "C:\\Logs\\app.log",
	})
	if code != http.StatusOK || frOut["content_base64"] != base64.StdEncoding.EncodeToString([]byte("abc")) {
		t.Fatalf("files read failed: code=%d out=%#v", code, frOut)
	}
	code, fwOut := callShell("/api/files/write", map[string]any{
		"target":         "win-host",
		"path":           "C:\\Logs\\new.txt",
		"content_base64": base64.StdEncoding.EncodeToString([]byte("xyz123")),
	})
	if code != http.StatusOK || fwOut["ok"] != true || fwOut["written"] != float64(6) {
		t.Fatalf("files write failed: code=%d out=%#v", code, fwOut)
	}

	code, stopOut := callShell("/api/desktop/stop", map[string]any{"target": "win-host"})
	if code != http.StatusOK || stopOut["stopped"] != true {
		t.Fatalf("desktop stop failed: code=%d out=%#v", code, stopOut)
	}
}
