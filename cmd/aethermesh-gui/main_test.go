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
		UserKey:     "0123456789abcdef0123456789abcdef",
		NodeName:    "test-node",
		HideRelay:   true,
		StealthLink: true,
		GuardPeers:  []string{"guard-a", "guard-b"},
	}
	red := redactGUIConfig(cfg)
	if !red.HideRelay || !red.StealthLink {
		t.Fatalf("expected HideRelay and StealthLink preserved in redacted config: %+v", red)
	}
	if len(red.GuardPeers) != 2 || red.GuardPeers[0] != "guard-a" || red.GuardPeers[1] != "guard-b" {
		t.Fatalf("expected GuardPeers preserved in redacted config: %+v", red.GuardPeers)
	}
	b, err := json.Marshal(red)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"hide_relay":true`) || !strings.Contains(s, `"stealth_link":true`) || !strings.Contains(s, `"guard_peers":["guard-a","guard-b"]`) {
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

	// 3. Authenticated /api/state forwards to backend and returns backend JSON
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
}
