package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
