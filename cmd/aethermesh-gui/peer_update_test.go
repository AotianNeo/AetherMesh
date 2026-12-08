package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aethermesh/internal/protocol"
)

func makeFakeAPK(size int) []byte {
	buf := make([]byte, size)
	copy(buf[:4], []byte{'P', 'K', 0x03, 0x04})
	for i := 4; i < len(buf); i++ {
		buf[i] = byte((i * 31) & 0xff)
	}
	return buf
}

func makePeerUpdateStub(uid string, corruptHash bool) (*stubGUIDesktopMeshClient, *sync.Mutex, map[string][]byte, *int, *[]string) {
	stub := newStubGUIDesktopMeshClient()
	var mu sync.Mutex
	written := make(map[string][]byte)
	chunks := 0
	dispatched := false
	var execCmds []string

	stub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch method {
		case protocol.MethodSysInfo:
			pid := 1234
			if dispatched {
				pid = 5678
			}
			return protocol.SysInfoResponse{
				OS:        "android",
				Arch:      "arm64",
				IsAdmin:   uid == "0",
				Cwd:       "/data/user/0/net.aethermesh.mobile/files/aethermesh",
				PID:       pid,
				BuildHash: "abcdef0123456789",
			}, []string{"direct-lan"}, nil
		case protocol.MethodFileWrite:
			var req protocol.FileWriteRequest
			if err := json.Unmarshal(rawParams, &req); err != nil {
				return nil, nil, err
			}
			raw, err := base64.StdEncoding.DecodeString(req.ContentBase64)
			if err != nil {
				return nil, nil, err
			}
			if req.Append {
				written[req.Path] = append(written[req.Path], raw...)
			} else {
				written[req.Path] = append([]byte(nil), raw...)
			}
			chunks++
			return protocol.FileWriteResponse{Path: req.Path, BytesWritten: len(raw)}, []string{"direct-lan"}, nil

		case protocol.MethodExec:
			var req protocol.ExecRequest
			if err := json.Unmarshal(rawParams, &req); err != nil {
				return nil, nil, err
			}
			execCmds = append(execCmds, req.Command)
			var stdout string
			switch {
			case strings.Contains(req.Command, "UID="):
				stdout = "UID=" + uid + "\nDATA_DIR=/data/user/0/net.aethermesh.mobile/files/aethermesh\nHOME_DIR=/data/user/0/net.aethermesh.mobile/files/aethermesh\nSU_BIN=/system/bin/su\n"
			case strings.Contains(req.Command, "sha256sum"):
				for _, b := range written {
					sum := sha256.Sum256(b)
					h := hex.EncodeToString(sum[:])
					if corruptHash {
						h = strings.Repeat("0", 64)
					}
					stdout = h + "\n"
					break
				}
			case strings.Contains(req.Command, "aethermesh-do-install.sh"):
				dispatched = true
				stdout = "DISPATCHED\n"
			}
			return protocol.ExecResponse{Stdout: stdout, ExitCode: 0}, []string{"direct-lan"}, nil
		}
		return map[string]any{"ok": true}, []string{"direct-lan"}, nil
	}
	return stub, &mu, written, &chunks, &execCmds
}

func TestPeerUpdateAPKFlowRootSilentAndHashMismatch(t *testing.T) {
	tmpDir := t.TempDir()
	apkPath := filepath.Join(tmpDir, "AetherMesh-arm64.apk")
	apkData := makeFakeAPK(peerUpdateChunkSize*2 + 12345) // 3 chunks
	if err := os.WriteFile(apkPath, apkData, 0o644); err != nil {
		t.Fatalf("write fake apk: %v", err)
	}
	t.Setenv("AETHERMESH_APK_PATH", apkPath)

	st := newAppState(guiConfig{NodeName: "mac-host"})
	st.peerUpdater.settleDelay = 10 * time.Millisecond
	st.peerUpdater.reconnectInterval = 10 * time.Millisecond
	st.peerUpdater.reconnectTimeout = 2 * time.Second
	stub, mu, written, chunks, _ := makePeerUpdateStub("0", false)
	st.desktopClientOverride = stub
	handler := st.routes()

	// 1. Local package discovery
	reqPkg := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/update/local-package", nil)
	reqPkg.RemoteAddr = "127.0.0.1:54321"
	reqPkg.Host = "127.0.0.1:10809"
	reqPkg.Header.Set("X-Aether-Token", st.sessionToken)
	recPkg := httptest.NewRecorder()
	handler.ServeHTTP(recPkg, reqPkg)
	if recPkg.Code != http.StatusOK {
		t.Fatalf("local-package status=%d body=%s", recPkg.Code, recPkg.Body.String())
	}
	var pkgInfo localPackageInfo
	if err := json.Unmarshal(recPkg.Body.Bytes(), &pkgInfo); err != nil {
		t.Fatalf("unmarshal pkg info: %v", err)
	}
	if !pkgInfo.Found || pkgInfo.Size != int64(len(apkData)) || pkgInfo.Path != apkPath {
		t.Fatalf("unexpected local package info: %+v", pkgInfo)
	}

	// 2. Start one-click update
	reqStart := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/peer/update/start", bytes.NewBufferString(`{"target":"Xiaomi-17-Pro"}`))
	reqStart.RemoteAddr = "127.0.0.1:54321"
	reqStart.Host = "127.0.0.1:10809"
	reqStart.Header.Set("Content-Type", "application/json")
	reqStart.Header.Set("X-Aether-Token", st.sessionToken)
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusOK {
		t.Fatalf("start status=%d body=%s", recStart.Code, recStart.Body.String())
	}
	var startResp struct {
		OK  bool          `json:"ok"`
		Job peerUpdateJob `json:"job"`
	}
	if err := json.Unmarshal(recStart.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("unmarshal start resp: %v", err)
	}

	var finalJob peerUpdateJob
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		reqSt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/update/status?job_id="+startResp.Job.ID, nil)
		reqSt.RemoteAddr = "127.0.0.1:54321"
		reqSt.Host = "127.0.0.1:10809"
		reqSt.Header.Set("X-Aether-Token", st.sessionToken)
		recSt := httptest.NewRecorder()
		handler.ServeHTTP(recSt, reqSt)
		if err := json.Unmarshal(recSt.Body.Bytes(), &finalJob); err != nil {
			t.Fatalf("unmarshal status: %v", err)
		}
		if finalJob.State == "done" || finalJob.State == "error" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalJob.State != "done" || finalJob.InstallMode != "root_silent" || finalJob.Percent != 100 {
		t.Fatalf("expected root_silent done job, got: %+v", finalJob)
	}
	mu.Lock()
	gotBytes := written["/data/local/tmp/aethermesh-update.apk"]
	gotChunks := *chunks
	mu.Unlock()
	if gotChunks != 3 {
		t.Fatalf("expected 3 chunks, got %d", gotChunks)
	}
	if !bytes.Equal(gotBytes, apkData) {
		t.Fatalf("remote written apk bytes mismatch: got %d want %d", len(gotBytes), len(apkData))
	}

	// 3. Corrupt SHA-256 must abort before pm install
	corruptStub, cMu, _, _, cExecCmds := makePeerUpdateStub("0", true)
	st.desktopClientOverride = corruptStub
	reqBad := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/peer/update/start", bytes.NewBufferString(`{"target":"Xiaomi-17-Pro"}`))
	reqBad.RemoteAddr = "127.0.0.1:54321"
	reqBad.Host = "127.0.0.1:10809"
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("X-Aether-Token", st.sessionToken)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	var badStart struct {
		Job peerUpdateJob `json:"job"`
	}
	_ = json.Unmarshal(recBad.Body.Bytes(), &badStart)

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		reqSt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/update/status?job_id="+badStart.Job.ID, nil)
		reqSt.RemoteAddr = "127.0.0.1:54321"
		reqSt.Host = "127.0.0.1:10809"
		reqSt.Header.Set("X-Aether-Token", st.sessionToken)
		recSt := httptest.NewRecorder()
		handler.ServeHTTP(recSt, reqSt)
		_ = json.Unmarshal(recSt.Body.Bytes(), &finalJob)
		if finalJob.State == "done" || finalJob.State == "error" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if finalJob.State != "error" || !strings.Contains(finalJob.Error, "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got: %+v", finalJob)
	}
	cMu.Lock()
	for _, cmd := range *cExecCmds {
		if strings.Contains(cmd, "aethermesh-do-install.sh") {
			t.Fatalf("install script should not execute when SHA-256 mismatches: %s", cmd)
		}
	}
	cMu.Unlock()
}

func TestPeerUpdateWindowsDiscoveryAndRejectAPK(t *testing.T) {
	tmp := t.TempDir()
	winExe := make([]byte, 128*1024)
	winExe[0] = 'M'
	winExe[1] = 'Z'
	winPath := filepath.Join(tmp, "AetherMesh-Setup.exe")
	if err := os.WriteFile(winPath, winExe, 0o644); err != nil {
		t.Fatal(err)
	}
	apkPath := filepath.Join(tmp, "AetherMesh-arm64.apk")
	if err := os.WriteFile(apkPath, makeFakeAPK(4096), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AETHERMESH_WIN_SETUP_PATH", winPath)
	t.Setenv("AETHERMESH_APK_PATH", apkPath)

	var (
		mu       sync.Mutex
		written  = map[string][]byte{}
		sysCalls int
	)
	winStub := newStubGUIDesktopMeshClient()
	winStub.callFn = func(target, method string, rawParams json.RawMessage) (any, []string, error) {
		switch method {
		case protocol.MethodSysInfo:
			mu.Lock()
			sysCalls++
			n := sysCalls
			mu.Unlock()
			return protocol.SysInfoResponse{
				OS:        "windows",
				Arch:      "amd64",
				IsAdmin:   true,
				PID:       4000 + n,
				StartedAt: 1000 + int64(n),
				BuildHash: "newwinhash",
			}, []string{"direct"}, nil
		case protocol.MethodFileWrite:
			var req protocol.FileWriteRequest
			if err := json.Unmarshal(rawParams, &req); err != nil {
				return nil, nil, err
			}
			raw, err := base64.StdEncoding.DecodeString(req.ContentBase64)
			if err != nil {
				return nil, nil, err
			}
			mu.Lock()
			if req.Append {
				written[req.Path] = append(written[req.Path], raw...)
			} else {
				written[req.Path] = append([]byte(nil), raw...)
			}
			mu.Unlock()
			return protocol.FileWriteResponse{Path: req.Path, BytesWritten: len(raw)}, []string{"direct"}, nil
		case protocol.MethodExec:
			var req protocol.ExecRequest
			if err := json.Unmarshal(rawParams, &req); err != nil {
				return nil, nil, err
			}
			var stdout string
			if strings.Contains(req.Command, "TEMP=") {
				stdout = "TEMP=C:\\Temp\nDESK=C:\\Users\\Admin\\Desktop\nEXE=C:\\Program Files\\AetherMesh\\AetherMesh.exe\n"
			} else if strings.Contains(req.Command, "Get-FileHash") {
				mu.Lock()
				var data []byte
				for _, v := range written {
					data = v
				}
				mu.Unlock()
				sum := sha256.Sum256(data)
				stdout = hex.EncodeToString(sum[:]) + "\n"
			} else if strings.Contains(req.Command, "WIN_SETUP_LAUNCHED") {
				stdout = "WIN_SETUP_LAUNCHED\n"
			}
			return protocol.ExecResponse{Stdout: stdout, ExitCode: 0}, []string{"direct"}, nil
		default:
			return map[string]any{"ok": true}, []string{"direct"}, nil
		}
	}

	st := newAppState(guiConfig{NodeName: "mac-host"})
	st.desktopClientOverride = winStub
	st.peerUpdater.settleDelay = 5 * time.Millisecond
	st.peerUpdater.reconnectInterval = 10 * time.Millisecond
	st.peerUpdater.reconnectTimeout = 2 * time.Second
	handler := st.routes()

	// 1. local-package?os=windows must discover AetherMesh-Setup.exe (NOT APK).
	reqPkg := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/update/local-package?os=windows&arch=amd64", nil)
	reqPkg.RemoteAddr = "127.0.0.1:54321"
	reqPkg.Host = "127.0.0.1:10809"
	reqPkg.Header.Set("X-Aether-Token", st.sessionToken)
	recPkg := httptest.NewRecorder()
	handler.ServeHTTP(recPkg, reqPkg)
	if recPkg.Code != http.StatusOK {
		t.Fatalf("windows local-package status=%d body=%s", recPkg.Code, recPkg.Body.String())
	}
	var pkgInfo localPackageInfo
	if err := json.Unmarshal(recPkg.Body.Bytes(), &pkgInfo); err != nil {
		t.Fatal(err)
	}
	if !pkgInfo.Found || pkgInfo.Platform != "windows" || pkgInfo.Kind != "exe" || pkgInfo.Filename != "AetherMesh-Setup.exe" {
		t.Fatalf("unexpected windows local package: %+v", pkgInfo)
	}

	// 2. Attempting to push an APK to a Windows target must be rejected with HTTP 400.
	badBody := `{"target":"DESKTOP-WIN","target_os":"windows","package_path":"` + filepath.ToSlash(apkPath) + `"}`
	reqReject := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/peer/update/start", bytes.NewBufferString(badBody))
	reqReject.RemoteAddr = "127.0.0.1:54321"
	reqReject.Host = "127.0.0.1:10809"
	reqReject.Header.Set("Content-Type", "application/json")
	reqReject.Header.Set("X-Aether-Token", st.sessionToken)
	recReject := httptest.NewRecorder()
	handler.ServeHTTP(recReject, reqReject)
	if recReject.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 when pushing APK to Windows, got %d body=%s", recReject.Code, recReject.Body.String())
	}

	// 3. Pushing valid Windows Setup EXE completes end-to-end with silent install & reconnect.
	reqStart := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:10809/api/peer/update/start", bytes.NewBufferString(`{"target":"DESKTOP-WIN","target_os":"windows","target_arch":"amd64"}`))
	reqStart.RemoteAddr = "127.0.0.1:54321"
	reqStart.Host = "127.0.0.1:10809"
	reqStart.Header.Set("Content-Type", "application/json")
	reqStart.Header.Set("X-Aether-Token", st.sessionToken)
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, reqStart)
	if recStart.Code != http.StatusOK {
		t.Fatalf("windows start status=%d body=%s", recStart.Code, recStart.Body.String())
	}
	var startResp struct {
		Job peerUpdateJob `json:"job"`
	}
	_ = json.Unmarshal(recStart.Body.Bytes(), &startResp)
	var finalJob peerUpdateJob
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		reqSt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:10809/api/peer/update/status?job_id="+startResp.Job.ID, nil)
		reqSt.RemoteAddr = "127.0.0.1:54321"
		reqSt.Host = "127.0.0.1:10809"
		reqSt.Header.Set("X-Aether-Token", st.sessionToken)
		recSt := httptest.NewRecorder()
		handler.ServeHTTP(recSt, reqSt)
		_ = json.Unmarshal(recSt.Body.Bytes(), &finalJob)
		if finalJob.State == "done" || finalJob.State == "error" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if finalJob.State != "done" || finalJob.InstallMode != "win_setup_silent" || finalJob.Percent != 100 {
		t.Fatalf("expected win_setup_silent done job, got: %+v", finalJob)
	}
}
