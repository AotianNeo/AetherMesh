package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aethermesh/internal/protocol"
)

func TestMultipartUploadDownloadAndPeerUpdateViaFrontendShell(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	st := newAppState(guiConfig{
		UserKey:        "gui-audit-secret-key-2026",
		NodeName:       "mac-studio",
		TrustRaw:       "friend1:control",
		BootstrapAddrs: []string{"198.51.100.10:8443", "203.0.113.20:443"},
		GuardPeers:     []string{"guard-1"},
	})

	var uploadedMu sync.Mutex
	uploadedFiles := make(map[string][]byte)

	stub := newStubGUIDesktopMeshClient()
	stub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		switch method {
		case protocol.MethodFileWrite:
			var p protocol.FileWriteRequest
			_ = json.Unmarshal(rawParams, &p)
			chunk, _ := base64.StdEncoding.DecodeString(p.ContentBase64)
			uploadedMu.Lock()
			if p.Append {
				uploadedFiles[p.Path] = append(uploadedFiles[p.Path], chunk...)
			} else {
				uploadedFiles[p.Path] = append([]byte(nil), chunk...)
			}
			total := len(uploadedFiles[p.Path])
			uploadedMu.Unlock()
			return protocol.FileWriteResponse{
				Path:         p.Path,
				BytesWritten: total,
			}, []string{"direct"}, nil
		case protocol.MethodFileRead:
			var p protocol.FileReadRequest
			_ = json.Unmarshal(rawParams, &p)
			uploadedMu.Lock()
			raw := append([]byte(nil), uploadedFiles[p.Path]...)
			uploadedMu.Unlock()
			return protocol.FileReadResponse{
				Path:          p.Path,
				Size:          int64(len(raw)),
				Truncated:     false,
				ContentBase64: base64.StdEncoding.EncodeToString(raw),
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

	uiURL, closeShell, err := startFrontendShell(ln.Addr().String())
	if err != nil {
		t.Fatalf("startFrontendShell: %v", err)
	}
	defer closeShell()

	parsedUI, _ := url.Parse(uiURL)
	respRoot, err := http.Get(uiURL + "/")
	if err != nil {
		t.Fatalf("GET shell /: %v", err)
	}
	_, _ = io.Copy(io.Discard, respRoot.Body)
	_ = respRoot.Body.Close()
	var shellTok string
	for _, c := range respRoot.Cookies() {
		if c.Name == "aether_token" {
			shellTok = c.Value
		}
	}
	if shellTok == "" {
		t.Fatal("missing frontendShell session cookie")
	}

	// 1. /api/state preserves redacted BootstrapAddrs and GuardPeers while masking UserKey/TrustRaw.
	reqState, _ := http.NewRequest(http.MethodGet, uiURL+"/api/state", nil)
	reqState.Header.Set("X-Aether-Token", shellTok)
	respState, err := http.DefaultClient.Do(reqState)
	if err != nil {
		t.Fatal(err)
	}
	var stateMap map[string]any
	_ = json.NewDecoder(respState.Body).Decode(&stateMap)
	_ = respState.Body.Close()
	cfgMap, _ := stateMap["config"].(map[string]any)
	if cfgMap["user_key"] != secretMask || cfgMap["trust_raw"] != secretMask {
		t.Fatalf("expected masked secrets in /api/state, got %#v", cfgMap)
	}
	gotBoot, _ := cfgMap["bootstrap_addrs"].([]any)
	if len(gotBoot) != 2 || gotBoot[0] != "198.51.100.10:8443" {
		t.Fatalf("expected bootstrap_addrs in /api/state config, got %#v", cfgMap["bootstrap_addrs"])
	}

	// 2. Cookie-only POST without X-Aether-Token on frontendShell must be rejected (401),
	// and spoofed Origin on POST must be rejected (403).
	csrfReq, _ := http.NewRequest(http.MethodPost, uiURL+"/api/disconnect", strings.NewReader(`{}`))
	csrfReq.Header.Set("Content-Type", "application/json")
	csrfReq.AddCookie(&http.Cookie{Name: "aether_token", Value: shellTok})
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for cookie-only POST without X-Aether-Token, got %d", csrfResp.StatusCode)
	}

	badOriginReq, _ := http.NewRequest(http.MethodPost, uiURL+"/api/disconnect", strings.NewReader(`{}`))
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("X-Aether-Token", shellTok)
	badOriginReq.Header.Set("Origin", "http://evil.example")
	badOriginResp, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", badOriginResp.StatusCode)
	}

	// 3. Multipart /api/files/upload (>256 KiB multi-chunk RPC fallback) + /api/files/download via frontendShell.
	bigPayload := bytes.Repeat([]byte("AetherMeshStreamChunk-"), 15000) // ~330 KB (> 256 KB chunkSz)
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("target", "win-host")
	_ = mw.WriteField("path", `C:\Temp\big.bin`)
	fw, err := mw.CreateFormFile("file", "big.bin")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(bigPayload)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, uiURL+"/api/files/upload", &mpBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("X-Aether-Token", shellTok)
	upReq.Header.Set("Origin", "http://"+parsedUI.Host)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil {
		t.Fatalf("multipart /api/files/upload failed: %v", err)
	}
	var upOut map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || upOut["ok"] != true || int(upOut["bytes_written"].(float64)) != len(bigPayload) {
		t.Fatalf("unexpected /api/files/upload response: status=%d out=%#v", upResp.StatusCode, upOut)
	}

	dlReq, _ := http.NewRequest(http.MethodPost, uiURL+"/api/files/download", strings.NewReader(`{"target":"win-host","path":"C:\\Temp\\big.bin"}`))
	dlReq.Header.Set("Content-Type", "application/json")
	dlReq.Header.Set("X-Aether-Token", shellTok)
	dlReq.Header.Set("Origin", "http://"+parsedUI.Host)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatalf("/api/files/download failed: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBytes, bigPayload) {
		t.Fatalf("downloaded payload mismatch: status=%d got=%d want=%d", dlResp.StatusCode, len(dlBytes), len(bigPayload))
	}

	// 4. Multipart /api/peer/update/start (previously rejected with 415!) succeeds through frontendShell.
	fakeAPK := append([]byte("PK\x03\x04"), bytes.Repeat([]byte{0x42}, 128)...)
	var updBuf bytes.Buffer
	umw := multipart.NewWriter(&updBuf)
	_ = umw.WriteField("target", "pixel-phone")
	_ = umw.WriteField("target_os", "android")
	_ = umw.WriteField("target_arch", "arm64")
	ufw, _ := umw.CreateFormFile("file", "AetherMesh-arm64.apk")
	_, _ = ufw.Write(fakeAPK)
	_ = umw.Close()

	updReq, _ := http.NewRequest(http.MethodPost, uiURL+"/api/peer/update/start", &updBuf)
	updReq.Header.Set("Content-Type", umw.FormDataContentType())
	updReq.Header.Set("X-Aether-Token", shellTok)
	updReq.Header.Set("Origin", "http://"+parsedUI.Host)
	updResp, err := http.DefaultClient.Do(updReq)
	if err != nil {
		t.Fatalf("multipart /api/peer/update/start failed: %v", err)
	}
	var updOut map[string]any
	_ = json.NewDecoder(updResp.Body).Decode(&updOut)
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK || updOut["ok"] != true {
		t.Fatalf("expected 200 OK for multipart /api/peer/update/start, got status=%d body=%#v", updResp.StatusCode, updOut)
	}
}

func TestHeadlessPeerUpdateBlocksArbitraryPackagePathAndSymlinks(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)

	secretZip := filepath.Join(tmp, "root-secret.docx")
	if err := os.WriteFile(secretZip, append([]byte("PK\x03\x04"), bytes.Repeat([]byte("S"), 128)...), 0o600); err != nil {
		t.Fatal(err)
	}

	st := newAppState(guiConfig{})
	st.listenPort = "10809"
	st.headless = true
	st.desktopClientOverride = newStubGUIDesktopMeshClient()
	h := st.routes()

	// 1. Headless daemon MUST block arbitrary local package_path exfiltration (403).
	code, out := doGUIJSON(t, h, "127.0.0.1:10809", http.MethodPost, "/api/peer/update/start", st.sessionToken, map[string]any{
		"target":       "pixel-phone",
		"target_os":    "android",
		"target_arch":  "arm64",
		"package_path": secretZip,
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for arbitrary package_path in headless mode, got %d (%#v)", code, out)
	}

	// 2. Relative package_path must be rejected (400).
	code, _ = doGUIJSON(t, h, "127.0.0.1:10809", http.MethodPost, "/api/peer/update/start", st.sessionToken, map[string]any{
		"target":       "pixel-phone",
		"target_os":    "android",
		"package_path": "../relative.apk",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for relative package_path, got %d", code)
	}

	// 3. Symlink package_path must be rejected even in non-headless desktop mode (400).
	st.mu.Lock()
	st.headless = false
	st.mu.Unlock()
	symAPK := filepath.Join(tmp, "linked.apk")
	if err := os.Symlink(secretZip, symAPK); err == nil {
		code, _ = doGUIJSON(t, h, "127.0.0.1:10809", http.MethodPost, "/api/peer/update/start", st.sessionToken, map[string]any{
			"target":       "pixel-phone",
			"target_os":    "android",
			"package_path": symAPK,
		})
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for symlink package_path, got %d", code)
		}
	}
}

func TestPeerSpeedtestManagerAndHTTPHandlers(t *testing.T) {
	mgr := newPeerSpeedtestManager()
	var canceledOldest atomic.Bool

	for i := 0; i < 26; i++ {
		id := newPeerSpeedtestJobID()
		var cancelFn context.CancelFunc = func() {}
		if i == 0 {
			cancelFn = func() { canceledOldest.Store(true) }
		}
		mgr.put(&peerSpeedtestJob{
			ID:        id,
			Target:    "peer-a",
			State:     "running",
			StartedAt: int64(1000 + i),
		}, cancelFn)
	}
	if !canceledOldest.Load() {
		t.Fatalf("expected oldest speedtest job beyond 24-cap to be canceled and evicted")
	}

	var activeCanceled atomic.Bool
	jobID := "spd-unit-test"
	mgr.put(&peerSpeedtestJob{
		ID:        jobID,
		Target:    "peer-b",
		State:     "running",
		StartedAt: time.Now().UnixMilli() - 50,
	}, func() { activeCanceled.Store(true) })

	mgr.update(jobID, func(j *peerSpeedtestJob) {
		j.Step = 2
		j.Percent = 45
		j.LiveMbps = 312.5
	})
	snap, ok := mgr.get(jobID)
	if !ok || snap.Step != 2 || snap.Percent != 45 || snap.DurationMs < 0 {
		t.Fatalf("unexpected speedtest job snapshot: ok=%v snap=%+v", ok, snap)
	}
	if !mgr.cancel(jobID) || !activeCanceled.Load() {
		t.Fatalf("expected mgr.cancel to invoke cancel func")
	}

	// Verify HTTP handlers on appState.
	st := newAppState(guiConfig{})
	st.listenPort = "10809"
	st.peerSpeedtest = mgr
	h := st.routes()

	// Start without connected Mesh node -> 400.
	code, _ := doGUIJSON(t, h, "127.0.0.1:10809", http.MethodPost, "/api/peer/speedtest/start", st.sessionToken, map[string]any{
		"target": "peer-b",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when Mesh node disconnected, got %d", code)
	}

	// Status GET for existing job -> 200; missing job -> 404.
	reqGet := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/speedtest/status?job_id="+jobID, nil)
	reqGet.RemoteAddr = "127.0.0.1:54321"
	reqGet.Host = "127.0.0.1:10809"
	reqGet.Header.Set("X-Aether-Token", st.sessionToken)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on speedtest status, got %d", recGet.Code)
	}

	code, cancelOut := doGUIJSON(t, h, "127.0.0.1:10809", http.MethodPost, "/api/peer/speedtest/cancel", st.sessionToken, map[string]any{
		"job_id": jobID,
	})
	if code != http.StatusOK || cancelOut["ok"] != true {
		t.Fatalf("expected 200 on speedtest cancel, got %d (%#v)", code, cancelOut)
	}
}

func TestPTYManagerConcurrentCloseTabAndDetachAll(t *testing.T) {
	pm := newPTYManager()
	var unsubCalls atomic.Int32
	for i := 0; i < 16; i++ {
		id := newPeerSpeedtestJobID()
		pm.sessions[id] = &ptyTabSession{
			info: ptyTabInfo{ID: id, Target: "peer-1", PTYID: "pty-" + id},
			unsub: func() {
				unsubCalls.Add(1)
			},
			clients: make(map[*wsClient]struct{}),
		}
		pm.order = append(pm.order, id)
	}

	ids := append([]string(nil), pm.order...)
	var wg sync.WaitGroup
	wg.Add(len(ids) + 4)
	for _, id := range ids {
		go func(tabID string) {
			defer wg.Done()
			pm.CloseTab(nil, tabID)
		}(id)
	}
	for i := 0; i < 4; i++ {
		go func() {
			defer wg.Done()
			pm.DetachAll()
		}()
	}
	wg.Wait()
	if got := unsubCalls.Load(); got != 16 {
		t.Fatalf("expected each session unsub called exactly once (16), got %d", got)
	}
}

func TestWindowsServiceHelpersAndRedaction(t *testing.T) {
	if !isWindowsSchtasksRunning(`"\AetherMeshDaemon","N/A","Running"`) {
		t.Fatal("expected English Running status to return true")
	}
	if !isWindowsSchtasksRunning(`"\AetherMeshDaemon","下次运行时间","正在运行"`) {
		t.Fatal("expected Chinese 正在运行 status to return true")
	}
	if isWindowsSchtasksRunning(`"\AetherMeshDaemon","N/A","Ready"`) {
		t.Fatal("expected Ready status to return false")
	}

	rawPS := `& schtasks.exe /Create /TR '\"C:\Program Files\AetherMesh\aethermesh-daemon.exe\"'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`
	escaped := escapePowerShellDoubleQuoted(rawPS)
	if strings.Contains(escaped, "$LASTEXITCODE") && !strings.Contains(escaped, "`$LASTEXITCODE") {
		t.Fatalf("expected $LASTEXITCODE to be backtick-escaped, got %q", escaped)
	}
	if !strings.Contains(escaped, "`\"") {
		t.Fatalf("expected double quotes to be backtick-escaped, got %q", escaped)
	}

	red := redactGUIConfig(guiConfig{
		UserKey:        "secret-user-key-123456",
		TrustRaw:       "friend:all",
		BootstrapAddrs: []string{"198.51.100.1:443"},
		GuardPeers:     []string{"gp-1"},
	})
	if red.UserKey != secretMask || !red.HasUserKey || !reflect.DeepEqual(red.BootstrapAddrs, []string{"198.51.100.1:443"}) {
		t.Fatalf("unexpected redactedGUIConfig: %+v", red)
	}
}
