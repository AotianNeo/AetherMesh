package mobileengine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

func TestMobileDNSRebindingOriginAndLoopbackListenGuards(t *testing.T) {
	eng := NewEngine(t.TempDir(), "mobile-guard-token-2026")
	defer eng.Close()

	// Non-loopback StartHTTP addresses MUST be rejected before binding any socket.
	for _, badAddr := range []string{"0.0.0.0:0", ":0", "[::]:0", "192.168.1.10:18089", "127.0.0.1:70000", "bad-addr"} {
		if _, err := eng.StartHTTP(badAddr); err == nil {
			t.Fatalf("expected StartHTTP(%q) to be rejected", badAddr)
		}
	}
	bound, err := eng.StartHTTP("127.0.0.1:0")
	if err != nil || bound == "" {
		t.Fatalf("StartHTTP(127.0.0.1:0) failed: %v", err)
	}

	h := eng.Handler()

	// 1. DNS rebinding via spoofed Host header must be blocked even on root "/" (protecting session cookie).
	for _, path := range []string{"/", "/api/state"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18089"+path, nil)
		req.RemoteAddr = "127.0.0.1:51234"
		req.Host = "rebind.attacker.example:18089"
		req.Header.Set("X-Aether-Token", "mobile-guard-token-2026")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for DNS rebinding Host on %s, got %d", path, rec.Code)
		}
		if len(rec.Result().Cookies()) > 0 {
			t.Fatalf("must not issue session cookie on rejected Host header")
		}
	}

	// 2. Cross-site Origin header on /api/* must be rejected with 403.
	reqOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18089/api/account/logout", bytes.NewBufferString(`{}`))
	reqOrigin.RemoteAddr = "127.0.0.1:51234"
	reqOrigin.Host = "127.0.0.1:18089"
	reqOrigin.Header.Set("Origin", "http://evil.attacker.example")
	reqOrigin.Header.Set("X-Aether-Token", "mobile-guard-token-2026")
	recOrigin := httptest.NewRecorder()
	h.ServeHTTP(recOrigin, reqOrigin)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-origin /api/account/logout, got %d", recOrigin.Code)
	}
}

func TestMobileStreamFileUploadDownloadAndControlScope(t *testing.T) {
	eng := NewEngine(t.TempDir(), "mobile-stream-token-2026")
	defer eng.Close()

	files := make(map[string][]byte)
	stub := newStubDesktopMeshClient()
	stub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		switch method {
		case protocol.MethodFileWrite:
			var p protocol.FileWriteRequest
			_ = json.Unmarshal(rawParams, &p)
			chunk, _ := base64.StdEncoding.DecodeString(p.ContentBase64)
			if p.Append {
				files[p.Path] = append(files[p.Path], chunk...)
			} else {
				files[p.Path] = append([]byte(nil), chunk...)
			}
			return protocol.FileWriteResponse{
				Path:         p.Path,
				BytesWritten: len(files[p.Path]),
			}, []string{"direct"}, nil
		case protocol.MethodFileRead:
			var p protocol.FileReadRequest
			_ = json.Unmarshal(rawParams, &p)
			data := files[p.Path]
			return protocol.FileReadResponse{
				Path:          p.Path,
				Size:          int64(len(data)),
				Truncated:     false,
				ContentBase64: base64.StdEncoding.EncodeToString(data),
			}, []string{"direct"}, nil
		default:
			return nil, nil, nil
		}
	}
	eng.mu.Lock()
	eng.desktopClientOverride = stub
	eng.mu.Unlock()

	srv := httptest.NewServer(eng.Handler())
	defer srv.Close()

	// 1. Multipart /api/files/upload (>256 KiB chunked RPC fallback) + /api/files/download.
	payload := bytes.Repeat([]byte("mobile-upload-stream-data-"), 12000) // ~312 KB
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("target", "office-pc")
	_ = mw.WriteField("path", `C:\Users\Public\mobile.bin`)
	fw, err := mw.CreateFormFile("file", "mobile.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(payload)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/files/upload", &mp)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("X-Aether-Token", "mobile-stream-token-2026")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	var upOut map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || upOut["ok"] != true || int(upOut["bytes_written"].(float64)) != len(payload) {
		t.Fatalf("mobile /api/files/upload failed: status=%d out=%#v", upResp.StatusCode, upOut)
	}

	dlReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/files/download", bytes.NewBufferString(`{"target":"office-pc","path":"C:\\Users\\Public\\mobile.bin"}`))
	dlReq.Header.Set("Content-Type", "application/json")
	dlReq.Header.Set("X-Aether-Token", "mobile-stream-token-2026")
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	dlRaw, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlRaw, payload) {
		t.Fatalf("mobile /api/files/download mismatch: status=%d len=%d want=%d", dlResp.StatusCode, len(dlRaw), len(payload))
	}

	// 2. Contact scope "control" must be preserved, not downgraded to "chat".
	friend, err := mesh.GenerateSessionAccount("friend-ctrl")
	if err != nil {
		t.Fatal(err)
	}
	defer friend.Wipe()

	addBody, _ := json.Marshal(map[string]any{
		"account_id": friend.AccountID,
		"alias":      "CtrlPeer",
		"scope":      "control",
	})
	addReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/contacts/add", bytes.NewReader(addBody))
	addReq.Header.Set("Content-Type", "application/json")
	addReq.Header.Set("X-Aether-Token", "mobile-stream-token-2026")
	addResp, err := http.DefaultClient.Do(addReq)
	if err != nil {
		t.Fatal(err)
	}
	var added map[string]any
	_ = json.NewDecoder(addResp.Body).Decode(&added)
	_ = addResp.Body.Close()
	if addResp.StatusCode != http.StatusOK || added["scope"] != "control" {
		t.Fatalf("expected contact scope=control, got status=%d resp=%#v", addResp.StatusCode, added)
	}
}

func TestStartStandaloneTunnelLoadsPersistedVPNSettings(t *testing.T) {
	dir := t.TempDir()
	acc, err := mesh.GenerateSessionAccount("iphone-pro")
	if err != nil {
		t.Fatal(err)
	}
	defer acc.Wipe()
	if err := mesh.SaveSessionAccount(filepath.Join(dir, mesh.SessionAccountFileName), acc); err != nil {
		t.Fatal(err)
	}

	vstBytes, _ := json.Marshal(vpnSettings{
		Mode:           "global",
		ExitPeer:       "hk-exit",
		BootstrapAddrs: []string{"127.0.0.1:1"},
	})
	if err := os.WriteFile(filepath.Join(dir, "vpn_settings.json"), vstBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	tun, err := StartStandaloneTunnel(dir, "", "", "")
	if err != nil {
		t.Fatalf("StartStandaloneTunnel failed: %v", err)
	}
	defer func() { _ = tun.Close() }()

	if vip := tun.VirtualIP(); vip == "" {
		t.Fatal("expected non-empty VirtualIP from StandaloneTunnel")
	}
	tun.router.mu.RLock()
	gotMode := tun.router.mode
	gotExit := tun.router.exitPeer
	tun.router.mu.RUnlock()
	if gotMode != "global" || gotExit != "hk-exit" {
		t.Fatalf("expected StandaloneTunnel to load mode=global exitPeer=hk-exit from vpn_settings.json, got mode=%q exit=%q", gotMode, gotExit)
	}
}
