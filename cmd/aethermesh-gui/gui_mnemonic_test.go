package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"aethermesh/internal/mesh"
)

func TestDesktopMnemonicForLegacyUserKeyAndFrontendBridge(t *testing.T) {
	origOverride := guiConfigPathOverride
	defer func() { guiConfigPathOverride = origOverride }()

	tmpDir := t.TempDir()
	guiConfigPathOverride = filepath.Join(tmpDir, "gui-config.json")

	legacyKey := "aether-fedcba9876543210fedcba98"
	cfg := guiConfig{
		UserKey:  legacyKey,
		NodeName: "mac-test",
	}
	saveGUIConfig(cfg)

	// 1. Direct appState returns has_session_mnemonic=true and a 12-word mnemonic restoring the exact UserKey.
	st := newAppState(cfg)
	ts := httptest.NewServer(st.routes())
	defer ts.Close()
	if _, port, err := splitHostPortSafe(ts.Listener.Addr().String()); err == nil {
		st.listenPort = port
	}

	reqState, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/state", nil)
	reqState.Header.Set("X-Aether-Token", st.sessionToken)
	respState, err := http.DefaultClient.Do(reqState)
	if err != nil {
		t.Fatalf("GET /api/state: %v", err)
	}
	defer respState.Body.Close()
	var stateBody map[string]any
	if err := json.NewDecoder(respState.Body).Decode(&stateBody); err != nil {
		t.Fatalf("decode /api/state: %v", err)
	}
	if stateBody["has_session_mnemonic"] != true {
		t.Fatalf("expected has_session_mnemonic=true, got %v", stateBody["has_session_mnemonic"])
	}

	reqMnem, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/session/mnemonic", nil)
	reqMnem.Header.Set("X-Aether-Token", st.sessionToken)
	respMnem, err := http.DefaultClient.Do(reqMnem)
	if err != nil {
		t.Fatalf("GET /api/session/mnemonic: %v", err)
	}
	defer respMnem.Body.Close()
	if respMnem.StatusCode != 200 {
		t.Fatalf("expected 200 from /api/session/mnemonic, got %d", respMnem.StatusCode)
	}
	var mnemBody map[string]any
	if err := json.NewDecoder(respMnem.Body).Decode(&mnemBody); err != nil {
		t.Fatalf("decode /api/session/mnemonic: %v", err)
	}
	phrase, _ := mnemBody["mnemonic"].(string)
	if len(strings.Fields(phrase)) != mesh.SessionMnemonicWords {
		t.Fatalf("expected 12 mnemonic words, got %d (%q)", len(strings.Fields(phrase)), phrase)
	}
	restored, err := mesh.SessionAccountFromMnemonic(phrase, "phone-test")
	if err != nil {
		t.Fatalf("SessionAccountFromMnemonic: %v", err)
	}
	defer restored.Wipe()
	if restored.MeshUserKey != legacyKey {
		t.Fatalf("restored MeshUserKey mismatch: got %q want %q", restored.MeshUserKey, legacyKey)
	}

	// 2. Frontend shell fallback works even when an older backend daemon returns 404.
	oldBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "aether_token", Value: "old-tok", Path: "/"})
			w.WriteHeader(200)
		case "/api/state":
			writeJSON(w, 200, map[string]any{"connected": true, "has_session_mnemonic": false})
		case "/api/session/mnemonic":
			writeJSON(w, 404, map[string]any{"error": "not found"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer oldBackend.Close()

	sh := newFrontendShell(oldBackend.Listener.Addr().String())
	frontSrv := httptest.NewServer(sh.routes())
	defer frontSrv.Close()
	if _, port, err := splitHostPortSafe(frontSrv.Listener.Addr().String()); err == nil {
		sh.listenPort = port
	}

	reqF, _ := http.NewRequest(http.MethodGet, frontSrv.URL+"/api/session/mnemonic", nil)
	reqF.Header.Set("X-Aether-Token", sh.sessionToken)
	respF, err := http.DefaultClient.Do(reqF)
	if err != nil {
		t.Fatalf("frontend GET /api/session/mnemonic: %v", err)
	}
	defer respF.Body.Close()
	if respF.StatusCode != 200 {
		t.Fatalf("expected 200 from frontend fallback /api/session/mnemonic, got %d", respF.StatusCode)
	}
	var frontBody map[string]any
	if err := json.NewDecoder(respF.Body).Decode(&frontBody); err != nil {
		t.Fatalf("decode frontend mnemonic: %v", err)
	}
	if frontBody["mnemonic"] != phrase {
		t.Fatalf("frontend fallback mnemonic mismatch")
	}
}

func splitHostPortSafe(addr string) (string, string, error) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 {
		return addr, "", nil
	}
	return addr[:idx], addr[idx+1:], nil
}
