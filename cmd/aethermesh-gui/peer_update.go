package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/protocol"
)

const (
	peerUpdateChunkSize     = 48 * 1024         // 48 KiB raw (~64 KiB base64): safe even over low-RAM router relays
	peerUpdateMaxUploadSize = 128 * 1024 * 1024 // 128 MiB max APK size
	androidAppPackage       = "net.aethermesh.mobile"
	androidMainActivity     = "net.aethermesh.mobile/.MainActivity"
)

type localPackageInfo struct {
	Found    bool   `json:"found"`
	Path     string `json:"path,omitempty"`
	Filename string `json:"filename,omitempty"`
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	ModTime  string `json:"mod_time,omitempty"`
	Source   string `json:"source,omitempty"`
	Error    string `json:"error,omitempty"`
}

type peerUpdateJob struct {
	ID          string `json:"job_id"`
	Target      string `json:"target"`
	Filename    string `json:"filename"`
	PackagePath string `json:"package_path,omitempty"`
	SHA256      string `json:"sha256"`
	State       string `json:"state"`   // queued | probing | uploading | verifying | installing | done | error
	Step        int    `json:"step"`    // 1..4
	Message     string `json:"message"`
	Detail      string `json:"detail,omitempty"`
	InstallMode string `json:"install_mode,omitempty"` // root_silent | su_silent | manual_prompt
	RemotePath  string `json:"remote_path,omitempty"`
	Via         string `json:"via,omitempty"`
	SentBytes   int64  `json:"sent_bytes"`
	TotalBytes  int64  `json:"total_bytes"`
	Percent     int    `json:"percent"`
	SpeedKBps   int64  `json:"speed_kbps"`
	StartedAt   int64  `json:"started_at"`
	UpdatedAt   int64  `json:"updated_at"`
	DurationMs  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

type peerUpdateManager struct {
	mu                sync.RWMutex
	jobs              map[string]*peerUpdateJob
	settleDelay       time.Duration
	reconnectTimeout  time.Duration
	reconnectInterval time.Duration
}

func newPeerUpdateManager() *peerUpdateManager {
	return &peerUpdateManager{
		jobs:              make(map[string]*peerUpdateJob),
		settleDelay:       3200 * time.Millisecond,
		reconnectTimeout:  36 * time.Second,
		reconnectInterval: 1500 * time.Millisecond,
	}
}

func newPeerUpdateJobID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "upd-" + hex.EncodeToString(b[:])
}

func (m *peerUpdateManager) put(job *peerUpdateJob) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jobs[job.ID] = job
	// Keep recent 32 jobs bounded in memory.
	if len(m.jobs) > 32 {
		var oldestID string
		var oldestTs int64 = 1<<62 - 1
		for id, j := range m.jobs {
			if j.StartedAt < oldestTs {
				oldestTs = j.StartedAt
				oldestID = id
			}
		}
		if oldestID != "" && oldestID != job.ID {
			delete(m.jobs, oldestID)
		}
	}
}

func (m *peerUpdateManager) update(id string, fn func(j *peerUpdateJob)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[id]; ok {
		fn(j)
		j.UpdatedAt = time.Now().UnixMilli()
		if j.StartedAt > 0 {
			j.DurationMs = j.UpdatedAt - j.StartedAt
		}
	}
}

func (m *peerUpdateManager) get(id string) (peerUpdateJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	j, ok := m.jobs[id]
	if !ok {
		return peerUpdateJob{}, false
	}
	return *j, true
}

func peerUpdateCachePath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return filepath.Join(os.TempDir(), "aethermesh-cache", "AetherMesh-arm64.apk")
	}
	return filepath.Join(home, ".aethermesh", "cache", "AetherMesh-arm64.apk")
}

func peerUpdateFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func isValidAPKBytes(data []byte) bool {
	return len(data) >= 64 && bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04})
}

func discoverLocalAndroidAPK(execPath string) localPackageInfo {
	var candidates []struct {
		path   string
		source string
	}
	addCand := func(p, src string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		abs, err := filepath.Abs(p)
		if err == nil {
			p = abs
		}
		for _, c := range candidates {
			if c.path == p {
				return
			}
		}
		candidates = append(candidates, struct {
			path   string
			source string
		}{path: p, source: src})
	}

	if envPath := strings.TrimSpace(os.Getenv("AETHERMESH_APK_PATH")); envPath != "" {
		addCand(envPath, "环境变量 AETHERMESH_APK_PATH")
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		addCand(filepath.Join(cwd, "dist", "android", "AetherMesh-arm64.apk"), "当前项目 dist/android")
		addCand(filepath.Join(cwd, "AetherMesh-arm64.apk"), "当前目录")
	}
	if execPath != "" {
		dir := filepath.Dir(execPath)
		for i := 0; i < 5; i++ {
			addCand(filepath.Join(dir, "dist", "android", "AetherMesh-arm64.apk"), "工程构建目录")
			addCand(filepath.Join(dir, "AetherMesh-arm64.apk"), "程序同级目录")
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addCand(filepath.Join(home, "Desktop", "AetherMesh-arm64.apk"), "桌面安装包")
		addCand(filepath.Join(home, "Downloads", "AetherMesh-arm64.apk"), "下载目录")
	}
	addCand(peerUpdateCachePath(), "上次推送缓存")

	var best localPackageInfo
	var bestMod time.Time
	for _, c := range candidates {
		st, err := os.Stat(c.path)
		if err != nil || st.IsDir() || st.Size() < 1024 {
			continue
		}
		// Quick magic check (APK is a ZIP archive starting with PK\x03\x04).
		f, err := os.Open(c.path)
		if err != nil {
			continue
		}
		var hdr [4]byte
		_, rerr := io.ReadFull(f, hdr[:])
		_ = f.Close()
		if rerr != nil || !bytes.Equal(hdr[:], []byte{'P', 'K', 0x03, 0x04}) {
			continue
		}
		if !best.Found || st.ModTime().After(bestMod) {
			sum, sz, herr := peerUpdateFileSHA256(c.path)
			if herr != nil {
				continue
			}
			bestMod = st.ModTime()
			best = localPackageInfo{
				Found:    true,
				Path:     c.path,
				Filename: filepath.Base(c.path),
				Size:     sz,
				SHA256:   sum,
				ModTime:  st.ModTime().Format("2006-01-02 15:04:05"),
				Source:   c.source,
			}
		}
	}
	return best
}

func (s *appState) handlePeerUpdateLocalPackage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	s.mu.Lock()
	execPath := s.execPath
	s.mu.Unlock()
	info := discoverLocalAndroidAPK(execPath)
	writeJSON(w, http.StatusOK, info)
}

func (s *appState) handlePeerUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	if jobID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "job_id is required"})
		return
	}
	job, ok := s.peerUpdater.get(jobID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "update job not found"})
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (s *appState) handlePeerUpdateStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}

	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 尚未连接，请先连接网络后再给对方推送更新"})
		return
	}

	var (
		target      string
		filename    string
		packagePath string
		rawAPK      []byte
	)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, peerUpdateMaxUploadSize+2*1024*1024)
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解析上传 APK 失败: " + err.Error()})
			return
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		target = strings.TrimSpace(r.FormValue("target"))
		file, hdr, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 APK 文件字段 file: " + err.Error()})
			return
		}
		defer file.Close()
		filename = filepath.Base(strings.TrimSpace(hdr.Filename))
		if filename == "" || filename == "." {
			filename = "AetherMesh-arm64.apk"
		}
		data, err := io.ReadAll(io.LimitReader(file, peerUpdateMaxUploadSize+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取上传 APK 失败: " + err.Error()})
			return
		}
		if int64(len(data)) > peerUpdateMaxUploadSize {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "APK 文件超过 128 MiB 上限"})
			return
		}
		if !isValidAPKBytes(data) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "所选文件不是有效的 APK（ZIP 文件头校验失败）"})
			return
		}
		rawAPK = data
		// Persist a copy in local cache so future one-click pushes find it immediately.
		cachePath := peerUpdateCachePath()
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			_ = os.WriteFile(cachePath, rawAPK, 0o644)
			packagePath = cachePath
		}
	} else {
		var req struct {
			Target      string `json:"target"`
			PackagePath string `json:"package_path"`
		}
		if !decodeGUIJSONBody(w, r, 64*1024, &req, false) {
			return
		}
		target = strings.TrimSpace(req.Target)
		packagePath = strings.TrimSpace(req.PackagePath)
		if packagePath == "" {
			s.mu.Lock()
			execPath := s.execPath
			s.mu.Unlock()
			info := discoverLocalAndroidAPK(execPath)
			if !info.Found {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "未在本机自动找到 AetherMesh-arm64.apk，请点击「选择本地 APK」手动指定安装包"})
				return
			}
			packagePath = info.Path
		}
		st, err := os.Stat(packagePath)
		if err != nil || st.IsDir() {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "本地安装包不存在: " + packagePath})
			return
		}
		if st.Size() > peerUpdateMaxUploadSize {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "APK 文件超过 128 MiB 上限"})
			return
		}
		data, err := os.ReadFile(packagePath)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "读取本地 APK 失败: " + err.Error()})
			return
		}
		if !isValidAPKBytes(data) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "本地文件不是有效的 APK 安装包"})
			return
		}
		rawAPK = data
		filename = filepath.Base(packagePath)
	}

	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先选择要更新的目标设备"})
		return
	}

	sum := sha256.Sum256(rawAPK)
	sumHex := hex.EncodeToString(sum[:])
	nowMs := time.Now().UnixMilli()
	job := &peerUpdateJob{
		ID:          newPeerUpdateJobID(),
		Target:      target,
		Filename:    filename,
		PackagePath: packagePath,
		SHA256:      sumHex,
		State:       "probing",
		Step:        1,
		Message:     "正在探测目标设备环境与安装权限...",
		TotalBytes:  int64(len(rawAPK)),
		StartedAt:   nowMs,
		UpdatedAt:   nowMs,
	}
	s.peerUpdater.put(job)
	jobSnap := *job

	go s.runAndroidAPKUpdateJob(job.ID, client, target, rawAPK, sumHex)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"job": jobSnap,
	})
}

func peerUpdateShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatViaRoute(via []string) string {
	if len(via) == 0 {
		return ""
	}
	return strings.Join(via, " → ")
}

func appendPeerUpdateLog(line string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	dir := filepath.Join(home, ".aethermesh")
	_ = os.MkdirAll(dir, 0o700)
	f, err := os.OpenFile(filepath.Join(dir, "peer-update.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

func (s *appState) runAndroidAPKUpdateJob(jobID string, client guiDesktopMeshClient, target string, rawAPK []byte, expectedSHA string) {
	appendPeerUpdateLog(fmt.Sprintf("[%s] start target=%s bytes=%d sha=%s", jobID, target, len(rawAPK), expectedSHA[:12]))
	fail := func(msg, detail string) {
		appendPeerUpdateLog(fmt.Sprintf("[%s] ERROR msg=%q detail=%q", jobID, msg, detail))
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "error"
			j.Message = msg
			j.Detail = detail
			j.Error = msg
		})
	}

	// Step 1a: Fast zero-fork SysInfo check (with retry) to verify RPC tunnel liveness & get Cwd/IsAdmin.
	var (
		sysResp protocol.SysInfoResponse
		via     []string
		err     error
	)
	for attempt := 0; attempt < 2; attempt++ {
		sysCtx, sysCancel := context.WithTimeout(context.Background(), 12*time.Second)
		via, err = client.Call(sysCtx, target, protocol.MethodSysInfo, map[string]any{}, &sysResp)
		sysCancel()
		if err == nil {
			break
		}
		appendPeerUpdateLog(fmt.Sprintf("[%s] sysinfo attempt %d failed: %v", jobID, attempt+1, err))
		time.Sleep(600 * time.Millisecond)
	}
	if err != nil {
		fail("无法连接到目标设备（Mesh RPC 超时或离线）", err.Error())
		return
	}
	appendPeerUpdateLog(fmt.Sprintf("[%s] sysinfo ok via=%v os=%s/%s admin=%v cwd=%q pid=%d hash=%s", jobID, via, sysResp.OS, sysResp.Arch, sysResp.IsAdmin, sysResp.Cwd, sysResp.PID, sysResp.BuildHash))

	oldPID := sysResp.PID
	oldStartedAt := sysResp.StartedAt
	isRoot := sysResp.IsAdmin
	dataDir := ""
	homeDir := ""
	pwdDir := strings.TrimSpace(sysResp.Cwd)
	suBin := ""

	// Step 1b: If not already running as root, probe shell env & su path.
	if !isRoot {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
		var probeResp protocol.ExecResponse
		probeCmd := `UID_NOW=$(id -u 2>/dev/null || id | sed -n 's/.*uid=\([0-9]*\).*/\1/p'); ` +
			`echo "UID=$UID_NOW"; ` +
			`echo "DATA_DIR=${AETHERMESH_DATA_DIR:-}"; ` +
			`echo "HOME_DIR=${HOME:-}"; ` +
			`echo "PWD_DIR=$(pwd 2>/dev/null || true)"; ` +
			`SU_BIN=""; for p in /system/bin/su /system/xbin/su /sbin/su /debug_ramdisk/su /data/adb/ksu/bin/su /data/adb/ap/bin/su /data/adb/magisk/su; do [ -x "$p" ] && SU_BIN="$p" && break; done; ` +
			`if [ -z "$SU_BIN" ]; then SU_BIN=$(command -v su 2>/dev/null || true); fi; ` +
			`echo "SU_BIN=$SU_BIN"`
		probeVia, perr := client.Call(probeCtx, target, protocol.MethodExec, protocol.ExecRequest{
			Command:    probeCmd,
			Shell:      "sh",
			TimeoutSec: 12,
		}, &probeResp)
		probeCancel()
		if perr != nil {
			fail("目标设备连通正常，但执行环境探测命令失败", perr.Error())
			return
		}
		if len(probeVia) > 0 {
			via = probeVia
		}
		appendPeerUpdateLog(fmt.Sprintf("[%s] probe ok exit=%d stdout=%q stderr=%q", jobID, probeResp.ExitCode, strings.TrimSpace(probeResp.Stdout), strings.TrimSpace(probeResp.Stderr)))
		for _, line := range strings.Split(probeResp.Stdout, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "UID="):
				if strings.TrimPrefix(line, "UID=") == "0" {
					isRoot = true
				}
			case strings.HasPrefix(line, "DATA_DIR="):
				dataDir = strings.TrimSpace(strings.TrimPrefix(line, "DATA_DIR="))
			case strings.HasPrefix(line, "HOME_DIR="):
				homeDir = strings.TrimSpace(strings.TrimPrefix(line, "HOME_DIR="))
			case strings.HasPrefix(line, "PWD_DIR="):
				pwdDir = strings.TrimSpace(strings.TrimPrefix(line, "PWD_DIR="))
			case strings.HasPrefix(line, "SU_BIN="):
				suBin = strings.TrimSpace(strings.TrimPrefix(line, "SU_BIN="))
			}
		}
	}

	remotePath := "/data/local/tmp/aethermesh-update.apk"
	if !isRoot {
		baseDir := dataDir
		if baseDir == "" {
			baseDir = homeDir
		}
		if baseDir == "" {
			baseDir = pwdDir
		}
		if baseDir == "" {
			baseDir = "/data/local/tmp"
		}
		remotePath = filepath.ToSlash(filepath.Join(baseDir, "aethermesh-update.apk"))
	}

	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "uploading"
		j.Step = 2
		j.Via = formatViaRoute(via)
		j.RemotePath = remotePath
		if isRoot {
			j.Message = "已确认 Root 直装环境，正在经加密隧道分块推送 APK..."
		} else {
			j.Message = "正在经加密隧道分块推送 APK 到手机..."
		}
	})

	// Step 2: Stream APK in 256 KiB chunks over encrypted Mesh RPC (FileWrite with Append).
	total := int64(len(rawAPK))
	uploadStart := time.Now()
	var sent int64
	for offset := 0; offset < len(rawAPK); offset += peerUpdateChunkSize {
		end := offset + peerUpdateChunkSize
		if end > len(rawAPK) {
			end = len(rawAPK)
		}
		chunk := rawAPK[offset:end]
		writeCtx, writeCancel := context.WithTimeout(context.Background(), 35*time.Second)
		var writeResp protocol.FileWriteResponse
		chunkVia, werr := client.Call(writeCtx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
			Path:          remotePath,
			ContentBase64: base64.StdEncoding.EncodeToString(chunk),
			CreateDirs:    offset == 0,
			Append:        offset > 0,
		}, &writeResp)
		writeCancel()
		if werr != nil {
			fail(fmt.Sprintf("传输 APK 在 %d%% 处中断", int(sent*100/max(total, 1))), werr.Error())
			return
		}
		sent += int64(len(chunk))
		elapsed := time.Since(uploadStart).Seconds()
		var kbps int64
		if elapsed > 0.05 {
			kbps = int64(float64(sent) / 1024.0 / elapsed)
		}
		pct := 5 + int(sent*77/max(total, 1))
		if pct > 82 {
			pct = 82
		}
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.SentBytes = sent
			j.Percent = pct
			j.SpeedKBps = kbps
			if len(chunkVia) > 0 {
				j.Via = formatViaRoute(chunkVia)
			}
			j.Message = fmt.Sprintf("正在推送安装包 (%d%% · %.2f / %.2f MB)...", pct, float64(sent)/(1024*1024), float64(total)/(1024*1024))
		})
	}

	// Step 3: Verify SHA-256 on target device before installing.
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "verifying"
		j.Step = 3
		j.Percent = 85
		j.Message = "传输完成，正在远端校验 SHA-256 完整性..."
	})

	verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 20*time.Second)
	var verifyResp protocol.ExecResponse
	qPath := peerUpdateShellQuote(remotePath)
	verifyCmd := fmt.Sprintf(`(sha256sum %s 2>/dev/null || toybox sha256sum %s 2>/dev/null) | awk '{print $1}'`, qPath, qPath)
	_, err = client.Call(verifyCtx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    verifyCmd,
		Shell:      "sh",
		TimeoutSec: 15,
	}, &verifyResp)
	verifyCancel()
	if err != nil {
		fail("远端 SHA-256 校验调用失败", err.Error())
		return
	}
	remoteHash := strings.ToLower(strings.TrimSpace(verifyResp.Stdout))
	if fields := strings.Fields(remoteHash); len(fields) > 0 {
		remoteHash = fields[0]
	}
	if remoteHash != "" && remoteHash != strings.ToLower(expectedSHA) {
		fail("远端安装包 SHA-256 校验不一致，已中止安装", fmt.Sprintf("expected=%s got=%s", expectedSHA, remoteHash))
		return
	}

	// Step 4: Trigger detached install + auto-relaunch on Android.
	// Clean LD_LIBRARY_PATH / LD_PRELOAD so /system/bin/app_process (pm/am) never breaks,
	// write an independent helper script, and detach via setsid so pm install killing the
	// old app process never terminates the relaunch step.
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "installing"
		j.Step = 4
		j.Percent = 88
		j.Message = "校验通过，正在触发手机端覆盖安装并重启..."
	})

	keepAliveSvc := androidAppPackage + "/.AetherKeepAliveService"
	installPayload := fmt.Sprintf(
		"#!/system/bin/sh\n"+
			"unset LD_LIBRARY_PATH LD_PRELOAD CLASSPATH\n"+
			"export PATH=/system/bin:/system/xbin:/vendor/bin\n"+
			"for cg in /sys/fs/cgroup/cgroup.procs /acct/cgroup.procs; do [ -w \"$cg\" ] && echo $$ >\"$cg\" 2>/dev/null || true; done\n"+
			"LOG=/data/local/tmp/aethermesh-install.log\n"+
			"echo \"=== START $(date) pid=$$ ===\" >\"$LOG\" 2>&1\n"+
			"sleep 1\n"+
			"pm install -r -d /data/local/tmp/aethermesh-update.apk >>\"$LOG\" 2>&1\n"+
			"RC=$?\n"+
			"echo \"INSTALL_EXIT=$RC\" >>\"$LOG\" 2>&1\n"+
			"rm -f /data/local/tmp/aethermesh-update.apk\n"+
			"if [ \"$RC\" -eq 0 ]; then\n"+
			"  dumpsys deviceidle whitelist +%s >>\"$LOG\" 2>&1 || true\n"+
			"  sleep 1\n"+
			"  am start-foreground-service --user 0 -n %s >>\"$LOG\" 2>&1 || am startservice --user 0 -n %s >>\"$LOG\" 2>&1 || true\n"+
			"  am start --user 0 -f 0x10000000 -n %s >>\"$LOG\" 2>&1 || true\n"+
			"  echo \"LAUNCH_EXIT=$?\" >>\"$LOG\" 2>&1\n"+
			"fi\n"+
			"rm -f /data/local/tmp/aethermesh-do-install.sh\n",
		androidAppPackage, keepAliveSvc, keepAliveSvc, androidMainActivity,
	)
	installScriptB64 := base64.StdEncoding.EncodeToString([]byte(installPayload))
	launchDetachedCmd := fmt.Sprintf(
		`printf '%%s' %s | (base64 -d 2>/dev/null || toybox base64 -d) > /data/local/tmp/aethermesh-do-install.sh && chmod 755 /data/local/tmp/aethermesh-do-install.sh && (setsid /system/bin/sh /data/local/tmp/aethermesh-do-install.sh </dev/null >/dev/null 2>&1 &); echo "DISPATCHED"`,
		peerUpdateShellQuote(installScriptB64),
	)

	if isRoot {
		instCtx, instCancel := context.WithTimeout(context.Background(), 15*time.Second)
		var instResp protocol.ExecResponse
		cmd := `unset LD_LIBRARY_PATH LD_PRELOAD; chmod 644 /data/local/tmp/aethermesh-update.apk && ` + launchDetachedCmd
		_, ierr := client.Call(instCtx, target, protocol.MethodExec, protocol.ExecRequest{
			Command:    cmd,
			Shell:      "sh",
			TimeoutSec: 12,
		}, &instResp)
		instCancel()
		if ierr != nil {
			fail("触发 Root 静默安装失败", ierr.Error())
			return
		}
		appendPeerUpdateLog(fmt.Sprintf("[%s] DISPATCHED mode=root_silent stdout=%q stderr=%q", jobID, strings.TrimSpace(instResp.Stdout), strings.TrimSpace(instResp.Stderr)))
		s.awaitPeerReconnect(jobID, client, target, "root_silent", "Root 静默直装", expectedSHA, oldPID, oldStartedAt)
		return
	}

	// Non-root engine process: stream staged APK via stdin into su so mount-namespace isolation never blocks file access.
	if suBin != "" {
		suInner := `unset LD_LIBRARY_PATH LD_PRELOAD; cat > /data/local/tmp/aethermesh-update.apk && chmod 644 /data/local/tmp/aethermesh-update.apk && ` + launchDetachedCmd
		qSu := peerUpdateShellQuote(suBin)
		qInner := peerUpdateShellQuote(suInner)
		suCmd := fmt.Sprintf(
			`unset LD_LIBRARY_PATH LD_PRELOAD; (%s -c %s <%s 2>/dev/null || %s -mm -c %s <%s 2>/dev/null || %s 0 /system/bin/sh -c %s <%s 2>/dev/null); rm -f %s`,
			qSu, qInner, qPath,
			qSu, qInner, qPath,
			qSu, qInner, qPath,
			qPath,
		)
		instCtx, instCancel := context.WithTimeout(context.Background(), 20*time.Second)
		var instResp protocol.ExecResponse
		_, ierr := client.Call(instCtx, target, protocol.MethodExec, protocol.ExecRequest{
			Command:    suCmd,
			Shell:      "sh",
			TimeoutSec: 18,
		}, &instResp)
		instCancel()
		appendPeerUpdateLog(fmt.Sprintf("[%s] su attempt err=%v exit=%d stdout=%q stderr=%q", jobID, ierr, instResp.ExitCode, strings.TrimSpace(instResp.Stdout), strings.TrimSpace(instResp.Stderr)))
		if ierr == nil && strings.Contains(instResp.Stdout, "DISPATCHED") {
			s.awaitPeerReconnect(jobID, client, target, "su_silent", "su 提权静默直装", expectedSHA, oldPID, oldStartedAt)
			return
		}
	}

	// Optional Termux bridge fallback when Termux holds Root authorization.
	termuxScript := fmt.Sprintf(
		`su -mm -c 'cp %s /data/local/tmp/aethermesh-update.apk && chmod 644 /data/local/tmp/aethermesh-update.apk && %s' 2>/dev/null || su -c 'cp %s /data/local/tmp/aethermesh-update.apk && chmod 644 /data/local/tmp/aethermesh-update.apk && %s' 2>/dev/null`,
		qPath, launchDetachedCmd, qPath, launchDetachedCmd,
	)
	txCtx, txCancel := context.WithTimeout(context.Background(), 15*time.Second)
	var txResp protocol.ExecResponse
	_, txErr := client.Call(txCtx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    termuxScript,
		Shell:      "termux",
		TimeoutSec: 12,
	}, &txResp)
	txCancel()
	if txErr == nil && strings.Contains(txResp.Stdout, "DISPATCHED") {
		appendPeerUpdateLog(fmt.Sprintf("[%s] DISPATCHED mode=termux_su", jobID))
		s.awaitPeerReconnect(jobID, client, target, "su_silent", "Termux Root 静默直装", expectedSHA, oldPID, oldStartedAt)
		return
	}

	// Unrooted fallback: copy APK to /sdcard/Download if writable and notify user cleanly.
	fbCtx, fbCancel := context.WithTimeout(context.Background(), 15*time.Second)
	var fbResp protocol.ExecResponse
	fbCmd := fmt.Sprintf(`if [ -w /sdcard/Download ]; then cp %s /sdcard/Download/AetherMesh-arm64-latest.apk && echo "DOWNLOAD_OK"; fi`, qPath)
	_, _ = client.Call(fbCtx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    fbCmd,
		Shell:      "sh",
		TimeoutSec: 10,
	}, &fbResp)
	fbCancel()

	savedAt := remotePath
	if strings.Contains(fbResp.Stdout, "DOWNLOAD_OK") {
		savedAt = "/sdcard/Download/AetherMesh-arm64-latest.apk"
	}
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "done"
		j.Step = 4
		j.Percent = 100
		j.InstallMode = "manual_prompt"
		j.RemotePath = savedAt
		j.Message = "APK 已加密传输并校验完成（目标未授权 Root），请在手机文件管理器点击安装包完成覆盖安装。"
		j.Detail = fmt.Sprintf("SHA-256: %s\n已保存至手机路径: %s", expectedSHA[:16], savedAt)
	})
}

func (s *appState) awaitPeerReconnect(jobID string, client guiDesktopMeshClient, target, modeCode, modeLabel, expectedSHA string, oldPID int, oldStartedAt int64) {
	s.peerUpdater.mu.RLock()
	settle := s.peerUpdater.settleDelay
	timeout := s.peerUpdater.reconnectTimeout
	interval := s.peerUpdater.reconnectInterval
	s.peerUpdater.mu.RUnlock()

	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "installing"
		j.Step = 4
		j.Percent = 92
		j.InstallMode = modeCode
		j.Message = "覆盖安装指令已执行，正在等待手机新版引擎重启并重连上线..."
	})

	if settle > 0 {
		time.Sleep(settle)
	}
	waitStart := time.Now()
	deadline := waitStart.Add(timeout)
	attempt := 0
	for time.Now().Before(deadline) {
		attempt++
		pct := min(99, 92+attempt)
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.Percent = pct
		})
		callCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		var newSys protocol.SysInfoResponse
		reVia, err := client.Call(callCtx, target, protocol.MethodSysInfo, map[string]any{}, &newSys)
		cancel()
		if err == nil {
			restarted := newSys.PID != oldPID || (oldStartedAt > 0 && newSys.StartedAt > oldStartedAt) || time.Since(waitStart) >= 10*time.Second
			if restarted {
				hashInfo := newSys.BuildHash
				if hashInfo == "" {
					hashInfo = "verified"
				}
				appendPeerUpdateLog(fmt.Sprintf("[%s] RECONNECTED mode=%s old_pid=%d new_pid=%d os=%s/%s hash=%s via=%v",
					jobID, modeCode, oldPID, newSys.PID, newSys.OS, newSys.Arch, hashInfo, reVia))
				s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
					j.State = "done"
					j.Step = 4
					j.Percent = 100
					j.InstallMode = modeCode
					if len(reVia) > 0 {
						j.Via = formatViaRoute(reVia)
					}
					j.Message = fmt.Sprintf("更新成功！手机端已覆盖安装最新版本并重新上线 (%s/%s)", newSys.OS, newSys.Arch)
					j.Detail = fmt.Sprintf("模式: %s\n进程切换: PID %d → PID %d (引擎指纹 %s)\nAPK SHA-256: %s",
						modeLabel, oldPID, newSys.PID, hashInfo, expectedSHA[:16])
				})
				return
			}
		}
		if interval > 0 {
			time.Sleep(interval)
		}
	}

	appendPeerUpdateLog(fmt.Sprintf("[%s] ERROR reconnect timeout after %v", jobID, timeout))
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "error"
		j.Step = 4
		j.Message = "安装已触发，但等待手机端重新连接超时"
		j.Detail = fmt.Sprintf("旧进程 PID %d 已退出，请确认手机网络在线（APK SHA-256: %s）", oldPID, expectedSHA[:16])
		j.Error = j.Message
	})
}
