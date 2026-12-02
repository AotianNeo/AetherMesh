package mobileengine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMobileStateProfileCapabilitiesAndAuth(t *testing.T) {
	const tok = "mobile-test-token-abcdef"
	eng := NewEngine(t.TempDir(), tok)
	defer eng.Close()

	h := eng.Handler()

	// Unauthenticated /api/state must be rejected.
	reqUnauth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/api/state", nil)
	reqUnauth.RemoteAddr = "127.0.0.1:51001"
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	// Authenticate via header, aether_mobile_token cookie, and aether_token cookie.
	authRequests := []func(*http.Request){
		func(r *http.Request) { r.Header.Set("X-Aether-Token", tok) },
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "aether_mobile_token", Value: tok}) },
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "aether_token", Value: tok}) },
	}
	wantCaps := []string{
		"terminal_poll",
		"mobile_vpn",
		"mobile_root_prompt",
		"termux_wizard",
		"bootstrap_seeds",
		"contacts_manager",
		"account_onboarding",
		"chat",
		"topology",
	}

	for i, applyAuth := range authRequests {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/api/state", nil)
		req.RemoteAddr = "127.0.0.1:51002"
		applyAuth(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("auth case %d: got status=%d body=%s", i, rec.Code, rec.Body.String())
		}
		var state map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
			t.Fatalf("auth case %d: decode json: %v", i, err)
		}
		if state["ui_profile"] != "mobile" {
			t.Fatalf("auth case %d: expected ui_profile=mobile, got %#v", i, state["ui_profile"])
		}
		caps, ok := state["ui_capabilities"].(map[string]any)
		if !ok {
			t.Fatalf("auth case %d: expected ui_capabilities map, got %#v", i, state["ui_capabilities"])
		}
		for _, k := range wantCaps {
			if caps[k] != true {
				t.Fatalf("auth case %d: expected ui_capabilities[%q]=true, got %#v", i, k, caps[k])
			}
		}
	}
}

func TestMobileServesSharedAssetsAndSecurityHeaders(t *testing.T) {
	const tok = "mobile-test-token-assets"
	eng := NewEngine(t.TempDir(), tok)
	defer eng.Close()

	h := eng.Handler()

	// 1. Root with ?token= query serves shared index.html, sets both session cookies, and includes CSP + nosniff.
	reqRoot := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/?token="+tok, nil)
	reqRoot.RemoteAddr = "127.0.0.1:52001"
	recRoot := httptest.NewRecorder()
	h.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusOK || !strings.Contains(recRoot.Body.String(), "<title>AetherMesh</title>") {
		t.Fatalf("GET /?token=...: status=%d body=%q", recRoot.Code, recRoot.Body.String())
	}
	if got := recRoot.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	csp := recRoot.Header().Get("Content-Security-Policy")
	for _, needle := range []string{"script-src 'self'", "style-src 'self'", "img-src 'self'", "connect-src 'self'", "http://127.0.0.1:*", "http://localhost:*"} {
		if !strings.Contains(csp, needle) {
			t.Fatalf("CSP %q missing %q", csp, needle)
		}
	}
	cookies := map[string]string{}
	for _, c := range recRoot.Result().Cookies() {
		cookies[c.Name] = c.Value
	}
	if cookies["aether_mobile_token"] != tok || cookies["aether_token"] != tok {
		t.Fatalf("expected both mobile session cookies set, got %#v", cookies)
	}

	// 2. All shared static assets load cleanly from same origin.
	for _, asset := range []struct {
		path      string
		wantCType string
	}{
		{"/index.html", "text/html"},
		{"/styles.css", "text/css"},
		{"/app.js", "javascript"},
		{"/api.js", "javascript"},
		{"/topology.js", "javascript"},
		{"/terminal.js", "javascript"},
		{"/xterm.min.js", "javascript"},
		{"/xterm.css", "text/css"},
		{"/xterm-addon-fit.min.js", "javascript"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089"+asset.path, nil)
		req.RemoteAddr = "127.0.0.1:52002"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s: status=%d len=%d", asset.path, rec.Code, rec.Body.Len())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(strings.ToLower(ct), asset.wantCType) {
			t.Fatalf("GET %s: Content-Type=%q want containing %q", asset.path, ct, asset.wantCType)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s: X-Content-Type-Options=%q want nosniff", asset.path, got)
		}
	}

	// 3. /healthz remains unauthenticated JSON on loopback.
	reqHealth := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/healthz", nil)
	reqHealth.RemoteAddr = "127.0.0.1:52003"
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK || !strings.Contains(recHealth.Body.String(), `"ok":true`) {
		t.Fatalf("GET /healthz: status=%d body=%s", recHealth.Code, recHealth.Body.String())
	}

	// 4. Unknown and traversal paths never succeed (404 or safe redirect to 404); non-loopback returns 403.
	for _, p := range []string{"/missing-asset.js", "/etc/passwd", "/embed.go"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089"+p, nil)
		req.RemoteAddr = "127.0.0.1:52004"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d", p, rec.Code)
		}
	}
	reqTrav := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/../etc/passwd", nil)
	reqTrav.RemoteAddr = "127.0.0.1:52004"
	recTrav := httptest.NewRecorder()
	h.ServeHTTP(recTrav, reqTrav)
	if recTrav.Code == http.StatusOK {
		t.Fatalf("GET /../etc/passwd must never succeed, got 200")
	}

	reqRemote := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089/", nil)
	reqRemote.RemoteAddr = "203.0.113.10:55555"
	recRemote := httptest.NewRecorder()
	h.ServeHTTP(recRemote, reqRemote)
	if recRemote.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback RemoteAddr, got %d", recRemote.Code)
	}
}
