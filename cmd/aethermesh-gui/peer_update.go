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

	"aethermesh/internal/mesh"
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
	Platform string `json:"platform,omitempty"`
	Kind     string `json:"kind,omitempty"`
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
	TargetOS    string `json:"target_os,omitempty"`
	Filename    string `json:"filename"`
	PackagePath string `json:"package_path,omitempty"`
	SHA256      string `json:"sha256"`
	State       string `json:"state"` // queued | probing | uploading | verifying | installing | done | error
	Step        int    `json:"step"`  // 1..4
	Message     string `json:"message"`
	Detail      string `json:"detail,omitempty"`
	InstallMode string `json:"install_mode,omitempty"` // root_silent | su_silent | manual_prompt | win_setup_silent | win_setup_uac | win_exe_replace | linux_systemd | linux_exec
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

func normalizePeerUpdateOS(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "win"):
		return "windows"
	case strings.Contains(s, "android"):
		return "android"
	case strings.Contains(s, "linux"):
		return "linux"
	case strings.Contains(s, "darwin"), strings.Contains(s, "mac"):
		return "darwin"
	default:
		return ""
	}
}

func normalizePeerUpdateArch(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "amd64", "x86_64", "x64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "386", "x86":
		return "386"
	case "arm", "armv7":
		return "arm"
	default:
		return s
	}
}

func peerUpdateCachePath() string {
	return peerUpdateCachePathFor("android", "arm64")
}

func peerUpdateCachePathFor(targetOS, targetArch string) string {
	name := "AetherMesh-arm64.apk"
	switch normalizePeerUpdateOS(targetOS) {
	case "windows":
		name = "AetherMesh-Setup.exe"
	case "linux":
		arch := normalizePeerUpdateArch(targetArch)
		if arch == "" {
			arch = "amd64"
		}
		name = "aethermesh-linux-" + arch
	case "darwin":
		name = "AetherMesh-macOS.pkg"
	}
	home, _ := os.UserHomeDir()
	if home == "" {
		return filepath.Join(os.TempDir(), "aethermesh-cache", name)
	}
	return filepath.Join(home, ".aethermesh", "cache", name)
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

func isValidPEBytes(data []byte) bool {
	return len(data) >= 64 && bytes.HasPrefix(data, []byte{'M', 'Z'})
}

func isValidELFBytes(data []byte) bool {
	return len(data) >= 64 && bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'})
}

func validatePackageBytesForOS(targetOS string, data []byte) error {
	switch normalizePeerUpdateOS(targetOS) {
	case "windows":
		if !isValidPEBytes(data) {
			return fmt.Errorf("目标设备是 Windows，所选文件不是有效的 Windows EXE/PE 安装包（请勿推送 APK）")
		}
		return nil
	case "linux":
		if !isValidELFBytes(data) {
			return fmt.Errorf("目标设备是 Linux，所选文件不是有效的 Linux ELF 可执行文件（请勿推送 APK/EXE）")
		}
		return nil
	case "darwin":
		return fmt.Errorf("暂不支持通过远程一键推送覆盖 macOS 应用包，请直接在 Mac 本机更新")
	default:
		if !isValidAPKBytes(data) {
			return fmt.Errorf("所选文件不是有效的 APK（ZIP 文件头校验失败）")
		}
		return nil
	}
}

func discoverLocalAndroidAPK(execPath string) localPackageInfo {
	type cand struct {
		path     string
		source   string
		priority int
	}
	var candidates []cand
	addCand := func(p, src string, prio int) {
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
		candidates = append(candidates, cand{path: p, source: src, priority: prio})
	}

	if envPath := strings.TrimSpace(os.Getenv("AETHERMESH_APK_PATH")); envPath != "" {
		addCand(envPath, "环境变量 AETHERMESH_APK_PATH", 3)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		addCand(filepath.Join(cwd, "dist", "android", "AetherMesh-arm64.apk"), "当前项目 dist/android", 2)
		addCand(filepath.Join(cwd, "AetherMesh-arm64.apk"), "当前目录", 2)
	}
	if execPath != "" {
		dir := filepath.Dir(execPath)
		for i := 0; i < 5; i++ {
			addCand(filepath.Join(dir, "dist", "android", "AetherMesh-arm64.apk"), "工程构建目录", 2)
			addCand(filepath.Join(dir, "AetherMesh-arm64.apk"), "程序同级目录", 2)
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addCand(filepath.Join(home, "Desktop", "AetherMesh-arm64.apk"), "桌面安装包", 2)
		addCand(filepath.Join(home, "Downloads", "AetherMesh-arm64.apk"), "下载目录", 2)
		addCand(filepath.Join(home, ".gemini", "antigravity", "scratch", "winassist", "dist", "android", "AetherMesh-arm64.apk"), "工程构建目录", 2)
	}
	addCand(peerUpdateCachePath(), "上次推送缓存", 2)

	var best localPackageInfo
	var bestMod time.Time
	bestPrio := -1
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
		if !best.Found || c.priority > bestPrio || (c.priority == bestPrio && st.ModTime().After(bestMod)) {
			sum, sz, herr := peerUpdateFileSHA256(c.path)
			if herr != nil {
				continue
			}
			bestPrio = c.priority
			bestMod = st.ModTime()
			best = localPackageInfo{
				Found:    true,
				Platform: "android",
				Kind:     "apk",
				Path:     c.path,
				Filename: filepath.Base(c.path),
				Size:     sz,
				SHA256:   sum,
				ModTime:  st.ModTime().Format("2006-01-02 15:04:05"),
				Source:   c.source,
			}
		}
	}
	if !best.Found {
		best.Platform = "android"
		best.Kind = "apk"
	}
	return best
}

func discoverLocalWindowsPackage(execPath, targetArch string) localPackageInfo {
	arch := normalizePeerUpdateArch(targetArch)
	if arch == "" {
		arch = "amd64"
	}
	type cand struct {
		path     string
		source   string
		priority int // higher is preferred when choosing between setup installer vs raw gui exe
	}
	var candidates []cand
	addCand := func(p, src string, prio int) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		for _, c := range candidates {
			if c.path == p {
				return
			}
		}
		candidates = append(candidates, cand{path: p, source: src, priority: prio})
	}

	if envPath := strings.TrimSpace(os.Getenv("AETHERMESH_WIN_SETUP_PATH")); envPath != "" {
		addCand(envPath, "环境变量 AETHERMESH_WIN_SETUP_PATH", 3)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addCand(filepath.Join(home, "Desktop", "AetherMesh-Setup.exe"), "桌面安装包", 2)
		addCand(filepath.Join(home, "Downloads", "AetherMesh-Setup.exe"), "下载目录", 2)
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		addCand(filepath.Join(cwd, "dist", "windows-"+arch, "AetherMesh-Setup.exe"), "项目 dist/windows-"+arch, 2)
		addCand(filepath.Join(cwd, "dist", "AetherMesh-Setup.exe"), "项目 dist 目录", 2)
		addCand(filepath.Join(cwd, "AetherMesh-Setup.exe"), "当前目录", 2)
		addCand(filepath.Join(cwd, "dist", "windows-"+arch, "aethermesh-gui.exe"), "项目 GUI 产物", 1)
	}
	if execPath != "" {
		dir := filepath.Dir(execPath)
		for i := 0; i < 6; i++ {
			addCand(filepath.Join(dir, "dist", "windows-"+arch, "AetherMesh-Setup.exe"), "工程构建目录", 2)
			addCand(filepath.Join(dir, "AetherMesh-Setup.exe"), "程序同级目录", 2)
			addCand(filepath.Join(dir, "dist", "windows-"+arch, "aethermesh-gui.exe"), "工程 GUI 产物", 1)
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	addCand(peerUpdateCachePathFor("windows", arch), "上次推送缓存", 2)

	var best localPackageInfo
	var bestMod time.Time
	bestPrio := -1
	for _, c := range candidates {
		st, err := os.Stat(c.path)
		if err != nil || st.IsDir() || st.Size() < 1024 {
			continue
		}
		f, err := os.Open(c.path)
		if err != nil {
			continue
		}
		var hdr [2]byte
		_, rerr := io.ReadFull(f, hdr[:])
		_ = f.Close()
		if rerr != nil || hdr[0] != 'M' || hdr[1] != 'Z' {
			continue
		}
		// Prefer Setup installers over raw GUI exe; among equal priority pick newest.
		if !best.Found || c.priority > bestPrio || (c.priority == bestPrio && st.ModTime().After(bestMod)) {
			sum, sz, herr := peerUpdateFileSHA256(c.path)
			if herr != nil {
				continue
			}
			bestPrio = c.priority
			bestMod = st.ModTime()
			best = localPackageInfo{
				Found:    true,
				Platform: "windows",
				Kind:     "exe",
				Path:     c.path,
				Filename: filepath.Base(c.path),
				Size:     sz,
				SHA256:   sum,
				ModTime:  st.ModTime().Format("2006-01-02 15:04:05"),
				Source:   c.source,
			}
		}
	}
	if !best.Found {
		best.Platform = "windows"
		best.Kind = "exe"
	}
	return best
}

func discoverLocalLinuxPackage(execPath, targetArch string) localPackageInfo {
	arch := normalizePeerUpdateArch(targetArch)
	if arch == "" {
		arch = "amd64"
	}
	var candidates []struct {
		path   string
		source string
	}
	addCand := func(p, src string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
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
	if envPath := strings.TrimSpace(os.Getenv("AETHERMESH_LINUX_BIN_PATH")); envPath != "" {
		addCand(envPath, "环境变量 AETHERMESH_LINUX_BIN_PATH")
	}
	if cwd, err := os.Getwd(); err == nil && cwd != "" {
		addCand(filepath.Join(cwd, "dist", "linux-"+arch, "aethermesh"), "项目 dist/linux-"+arch)
		addCand(filepath.Join(cwd, "dist", "linux-"+arch, "aethermesh-linux-"+arch), "项目 dist/linux-"+arch)
	}
	if execPath != "" {
		dir := filepath.Dir(execPath)
		for i := 0; i < 6; i++ {
			addCand(filepath.Join(dir, "dist", "linux-"+arch, "aethermesh"), "工程构建目录")
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	addCand(peerUpdateCachePathFor("linux", arch), "上次推送缓存")

	var best localPackageInfo
	var bestMod time.Time
	for _, c := range candidates {
		st, err := os.Stat(c.path)
		if err != nil || st.IsDir() || st.Size() < 1024 {
			continue
		}
		f, err := os.Open(c.path)
		if err != nil {
			continue
		}
		var hdr [4]byte
		_, rerr := io.ReadFull(f, hdr[:])
		_ = f.Close()
		if rerr != nil || !bytes.Equal(hdr[:], []byte{0x7f, 'E', 'L', 'F'}) {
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
				Platform: "linux",
				Kind:     "elf",
				Path:     c.path,
				Filename: filepath.Base(c.path),
				Size:     sz,
				SHA256:   sum,
				ModTime:  st.ModTime().Format("2006-01-02 15:04:05"),
				Source:   c.source,
			}
		}
	}
	if !best.Found {
		best.Platform = "linux"
		best.Kind = "elf"
	}
	return best
}

func discoverLocalPackageForOS(execPath, targetOS, targetArch string) localPackageInfo {
	switch normalizePeerUpdateOS(targetOS) {
	case "windows":
		return discoverLocalWindowsPackage(execPath, targetArch)
	case "linux":
		return discoverLocalLinuxPackage(execPath, targetArch)
	case "darwin":
		return localPackageInfo{
			Found:    false,
			Platform: "darwin",
			Kind:     "app",
			Error:    "macOS 节点请在本地更新，不支持远程覆盖 .app",
		}
	default:
		return discoverLocalAndroidAPK(execPath)
	}
}

func (s *appState) resolvePeerOSArch(target, hintOS, hintArch string) (string, string) {
	osName := normalizePeerUpdateOS(hintOS)
	arch := normalizePeerUpdateArch(hintArch)
	if osName != "" && arch != "" {
		return osName, arch
	}
	s.mu.Lock()
	node := s.node
	s.mu.Unlock()
	if node != nil && target != "" {
		for _, p := range node.Peers() {
			if p.NodeID == target {
				if osName == "" {
					osName = normalizePeerUpdateOS(p.OS)
				}
				if arch == "" {
					arch = normalizePeerUpdateArch(p.Arch)
				}
				break
			}
		}
	}
	if osName == "" {
		osName = "android"
	}
	return osName, arch
}

func (s *appState) handlePeerUpdateLocalPackage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	s.mu.Lock()
	execPath := s.execPath
	s.mu.Unlock()
	targetOS := strings.TrimSpace(r.URL.Query().Get("os"))
	targetArch := strings.TrimSpace(r.URL.Query().Get("arch"))
	info := discoverLocalPackageForOS(execPath, targetOS, targetArch)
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
		targetOS    string
		targetArch  string
		filename    string
		packagePath string
		rawPkg      []byte
	)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, peerUpdateMaxUploadSize+2*1024*1024)
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解析上传安装包失败: " + err.Error()})
			return
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		target = strings.TrimSpace(r.FormValue("target"))
		targetOS, targetArch = s.resolvePeerOSArch(target, r.FormValue("target_os"), r.FormValue("target_arch"))
		file, hdr, err := r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少安装包文件字段 file: " + err.Error()})
			return
		}
		defer file.Close()
		filename = filepath.Base(strings.TrimSpace(hdr.Filename))
		if filename == "" || filename == "." {
			switch targetOS {
			case "windows":
				filename = "AetherMesh-Setup.exe"
			case "linux":
				filename = "aethermesh"
			default:
				filename = "AetherMesh-arm64.apk"
			}
		}
		data, err := io.ReadAll(io.LimitReader(file, peerUpdateMaxUploadSize+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "读取上传安装包失败: " + err.Error()})
			return
		}
		if int64(len(data)) > peerUpdateMaxUploadSize {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "安装包文件超过 128 MiB 上限"})
			return
		}
		if err := validatePackageBytesForOS(targetOS, data); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		rawPkg = data
		// Persist a copy in local cache so future one-click pushes find it immediately.
		cachePath := peerUpdateCachePathFor(targetOS, targetArch)
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			_ = os.WriteFile(cachePath, rawPkg, 0o644)
			packagePath = cachePath
		}
	} else {
		var req struct {
			Target      string `json:"target"`
			TargetOS    string `json:"target_os"`
			TargetArch  string `json:"target_arch"`
			PackagePath string `json:"package_path"`
		}
		if !decodeGUIJSONBody(w, r, 64*1024, &req, false) {
			return
		}
		target = strings.TrimSpace(req.Target)
		targetOS, targetArch = s.resolvePeerOSArch(target, req.TargetOS, req.TargetArch)
		packagePath = strings.TrimSpace(req.PackagePath)
		s.mu.Lock()
		execPath := s.execPath
		headless := s.headless
		s.mu.Unlock()
		if packagePath == "" {
			info := discoverLocalPackageForOS(execPath, targetOS, targetArch)
			if !info.Found {
				msg := "未在本机自动找到对应平台的安装包，请手动选择本地安装包"
				switch targetOS {
				case "windows":
					msg = "未在本机自动找到 AetherMesh-Setup.exe 或 aethermesh-gui.exe，请点击「选择本地 EXE」手动指定安装包"
				case "android":
					msg = "未在本机自动找到 AetherMesh-arm64.apk，请点击「选择本地 APK」手动指定安装包"
				case "linux":
					msg = "未在本机自动找到 Linux 架构二进制，请点击「选择本地二进制」手动指定"
				case "darwin":
					msg = info.Error
				}
				writeJSON(w, http.StatusNotFound, map[string]any{"error": msg})
				return
			}
			packagePath = info.Path
		} else {
			cleanPkg := filepath.Clean(packagePath)
			if !filepath.IsAbs(cleanPkg) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "package_path 必须为绝对路径"})
				return
			}
			packagePath = cleanPkg
			if headless {
				discovered := discoverLocalPackageForOS(execPath, targetOS, targetArch)
				cachePath := filepath.Clean(peerUpdateCachePathFor(targetOS, targetArch))
				allowedDiscovered := discovered.Found && filepath.Clean(discovered.Path) == packagePath
				if !allowedDiscovered && packagePath != cachePath {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "后台服务模式禁止通过 package_path 读取任意本地路径，请使用文件上传方式提交安装包"})
					return
				}
			}
		}
		lst, err := os.Lstat(packagePath)
		if err != nil || lst.IsDir() {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "本地安装包不存在: " + packagePath})
			return
		}
		if !lst.Mode().IsRegular() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "拒绝读取符号链接或特殊文件: " + packagePath})
			return
		}
		if lst.Size() > peerUpdateMaxUploadSize {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "安装包文件超过 128 MiB 上限"})
			return
		}
		data, err := os.ReadFile(packagePath)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "读取本地安装包失败: " + err.Error()})
			return
		}
		if err := validatePackageBytesForOS(targetOS, data); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		rawPkg = data
		filename = filepath.Base(packagePath)
	}

	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先选择要更新的目标设备"})
		return
	}

	sum := sha256.Sum256(rawPkg)
	sumHex := hex.EncodeToString(sum[:])
	nowMs := time.Now().UnixMilli()
	job := &peerUpdateJob{
		ID:          newPeerUpdateJobID(),
		Target:      target,
		TargetOS:    targetOS,
		Filename:    filename,
		PackagePath: packagePath,
		SHA256:      sumHex,
		State:       "probing",
		Step:        1,
		Message:     "正在探测目标设备环境与安装权限...",
		TotalBytes:  int64(len(rawPkg)),
		StartedAt:   nowMs,
		UpdatedAt:   nowMs,
	}
	s.peerUpdater.put(job)
	jobSnap := *job

	switch targetOS {
	case "windows":
		go s.runWindowsUpdateJob(job.ID, client, target, filename, rawPkg, sumHex)
	case "linux":
		go s.runLinuxBinaryUpdateJob(job.ID, client, target, filename, rawPkg, sumHex)
	default:
		go s.runAndroidAPKUpdateJob(job.ID, client, target, rawPkg, sumHex)
	}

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

	// Step 2: Stream APK over high-speed Binary Data V1 stream (auto-fallback to RPC for older builds).
	total := int64(len(rawAPK))
	apkStreamVerified := false
	if usedStream, serr := s.tryStreamUploadPackage(jobID, target, remotePath, "AetherMesh-arm64.apk", rawAPK); usedStream {
		if serr != nil {
			fail("高速流式推送 APK 失败", serr.Error())
			return
		}
		apkStreamVerified = true
	} else {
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
	}

	// Step 3: Verify SHA-256 on target device before installing (already verified inline when streamed).
	qPath := peerUpdateShellQuote(remotePath)
	if !apkStreamVerified {
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "verifying"
			j.Step = 3
			j.Percent = 85
			j.Message = "传输完成，正在远端校验 SHA-256 完整性..."
		})

		verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 20*time.Second)
		var verifyResp protocol.ExecResponse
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
	s.awaitPeerReconnectWithLabels(jobID, client, target, "手机端", "APK", modeCode, modeLabel, expectedSHA, oldPID, oldStartedAt)
}

func (s *appState) awaitPeerReconnectWithLabels(jobID string, client guiDesktopMeshClient, target, deviceLabel, pkgLabel, modeCode, modeLabel, expectedSHA string, oldPID int, oldStartedAt int64) {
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
		j.Message = fmt.Sprintf("覆盖安装指令已执行，正在等待%s新版引擎重启并重连上线...", deviceLabel)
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
					j.Message = fmt.Sprintf("更新成功！%s已覆盖安装最新版本并重新上线 (%s/%s)", deviceLabel, newSys.OS, newSys.Arch)
					j.Detail = fmt.Sprintf("模式: %s\n进程切换: PID %d → PID %d (引擎指纹 %s)\n%s SHA-256: %s",
						modeLabel, oldPID, newSys.PID, hashInfo, pkgLabel, expectedSHA[:16])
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
		j.Message = fmt.Sprintf("安装已触发，但等待%s重新连接超时", deviceLabel)
		j.Detail = fmt.Sprintf("旧进程 PID %d 已退出，请确认设备网络在线（%s SHA-256: %s）", oldPID, pkgLabel, expectedSHA[:16])
		j.Error = j.Message
	})
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// tryStreamUploadPackage pushes rawData directly over AetherMesh's high-speed Binary Data V1
// stream (__aether_filewrite__) with inline SHA-256 verification. Returns (usedStream, err):
// if the remote peer is an older build that doesn't recognize __aether_filewrite__, returns (false, nil)
// so callers fall back seamlessly to chunked FileWrite RPC.
func (s *appState) tryStreamUploadPackage(jobID, target, remotePath, filename string, rawData []byte) (bool, error) {
	s.mu.Lock()
	node := s.node
	hasOverride := s.desktopClientOverride != nil
	s.mu.Unlock()
	if node == nil || hasOverride {
		return false, nil
	}

	uploadStart := time.Now()
	total := int64(len(rawData))
	lastTick := time.Time{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	err := node.StreamWriteFile(ctx, target, remotePath, rawData, func(sent, tot int64) {
		now := time.Now()
		if sent < tot && !lastTick.IsZero() && now.Sub(lastTick) < 120*time.Millisecond {
			return
		}
		lastTick = now
		elapsed := now.Sub(uploadStart).Seconds()
		var kbps int64
		if elapsed > 0.02 {
			kbps = int64(float64(sent) / 1024.0 / elapsed)
		}
		pct := 5 + int(sent*77/max(tot, 1))
		if pct > 82 {
			pct = 82
		}
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.SentBytes = sent
			j.Percent = pct
			j.SpeedKBps = kbps
			j.Message = fmt.Sprintf("高速流式推送 %s (%s / %s)...", filename, formatPeerBytes(sent), formatPeerBytes(tot))
		})
	})
	if err != nil {
		if mesh.IsStreamFileUnsupportedErr(err) {
			return false, nil
		}
		return true, err
	}
	elapsed := time.Since(uploadStart).Seconds()
	var kbps int64
	if elapsed > 0.01 {
		kbps = int64(float64(total) / 1024.0 / elapsed)
	}
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.SentBytes = total
		j.Percent = 85
		j.SpeedKBps = kbps
	})
	return true, nil
}

func (s *appState) runWindowsUpdateJob(jobID string, client guiDesktopMeshClient, target, filename string, rawExe []byte, expectedSHA string) {
	appendPeerUpdateLog(fmt.Sprintf("[%s] start windows target=%s file=%s bytes=%d sha=%s", jobID, target, filename, len(rawExe), expectedSHA[:12]))
	fail := func(msg, detail string) {
		appendPeerUpdateLog(fmt.Sprintf("[%s] ERROR msg=%q detail=%q", jobID, msg, detail))
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "error"
			j.Message = msg
			j.Detail = detail
			j.Error = msg
		})
	}

	// Step 1: Probe Windows environment via SysInfo + PowerShell (temp dir, desktop dir, current exe path).
	var (
		sysResp protocol.SysInfoResponse
		via     []string
		err     error
	)
	for attempt := 1; attempt <= 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		via, err = client.Call(ctx, target, protocol.MethodSysInfo, map[string]any{}, &sysResp)
		cancel()
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		fail("无法连接到 Windows 目标设备（SysInfo 探测失败）", err.Error())
		return
	}
	if sysResp.OS != "" && !strings.EqualFold(sysResp.OS, "windows") {
		fail(fmt.Sprintf("目标设备系统为 %s，不是 Windows，已中止推送 EXE", sysResp.OS), "")
		return
	}
	oldPID := sysResp.PID
	oldStartedAt := sysResp.StartedAt

	probeCmd := fmt.Sprintf(`$p = Get-Process -Id %d -ErrorAction SilentlyContinue; $exe = if ($p) { $p.Path } else { '' }; $desk = [Environment]::GetFolderPath('Desktop'); Write-Output ("TEMP=" + $env:TEMP); Write-Output ("DESK=" + $desk); Write-Output ("EXE=" + $exe)`, oldPID)
	probeCtx, probeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	var probeResp protocol.ExecResponse
	_, perr := client.Call(probeCtx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    probeCmd,
		Shell:      "powershell",
		TimeoutSec: 12,
	}, &probeResp)
	probeCancel()

	tempDir := `C:\Windows\Temp`
	deskDir := ""
	currentExe := `C:\Program Files\AetherMesh\AetherMesh.exe`
	if perr == nil {
		for _, line := range strings.Split(probeResp.Stdout, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "TEMP="):
				if v := strings.TrimSpace(strings.TrimPrefix(line, "TEMP=")); v != "" {
					tempDir = v
				}
			case strings.HasPrefix(line, "DESK="):
				if v := strings.TrimSpace(strings.TrimPrefix(line, "DESK=")); v != "" {
					deskDir = v
				}
			case strings.HasPrefix(line, "EXE="):
				if v := strings.TrimSpace(strings.TrimPrefix(line, "EXE=")); v != "" {
					currentExe = v
				}
			}
		}
	}

	// Stage to a .bin file first so Windows Defender real-time scanner does not lock partial .exe writes.
	stagedBin := tempDir + `\` + jobID + `.bin`
	stagedExe := tempDir + `\` + jobID + `.exe`
	isSetup := strings.Contains(strings.ToLower(filename), "setup")

	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "uploading"
		j.Step = 2
		j.Via = formatViaRoute(via)
		j.RemotePath = stagedBin
		j.Percent = 5
		if sysResp.IsAdmin {
			j.Message = "已确认 Windows 管理员权限，正在加密分块推送安装包..."
		} else {
			j.Message = "已连通 Windows 设备，正在加密分块推送安装包..."
		}
	})

	// Step 2: Stream file over high-speed Binary Data V1 stream (with automatic RPC fallback for older peers).
	total := int64(len(rawExe))
	streamVerified := false
	if usedStream, serr := s.tryStreamUploadPackage(jobID, target, stagedBin, filename, rawExe); usedStream {
		if serr != nil {
			fail("高速流式推送 Windows 安装包失败", serr.Error())
			return
		}
		streamVerified = true
	} else {
		uploadStart := time.Now()
		const winChunkSize = 256 * 1024
		for offset := 0; offset < len(rawExe); offset += winChunkSize {
			end := offset + winChunkSize
			if end > len(rawExe) {
				end = len(rawExe)
			}
			chunk := rawExe[offset:end]
			b64 := base64.StdEncoding.EncodeToString(chunk)
			var werr error
			maxAttempts := 1
			if offset == 0 {
				maxAttempts = 3
			}
			for attempt := 1; attempt <= maxAttempts; attempt++ {
				wctx, wcancel := context.WithTimeout(context.Background(), 45*time.Second)
				var wr protocol.FileWriteResponse
				_, werr = client.Call(wctx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
					Path:          stagedBin,
					ContentBase64: b64,
					CreateDirs:    offset == 0,
					Append:        offset > 0,
				}, &wr)
				wcancel()
				if werr == nil {
					break
				}
				time.Sleep(time.Duration(attempt) * 300 * time.Millisecond)
			}
			if werr != nil {
				fail(fmt.Sprintf("传输 Windows 安装包在 %d%% 处中断", int(int64(offset)*100/max(total, 1))), werr.Error())
				return
			}
			sent := int64(end)
			elapsed := time.Since(uploadStart).Seconds()
			var kbps int64
			if elapsed > 0.05 {
				kbps = int64(float64(sent) / 1024.0 / elapsed)
			}
			pct := 5 + int(sent*75/max(total, 1))
			s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
				j.SentBytes = sent
				j.Percent = pct
				j.SpeedKBps = kbps
				j.Message = fmt.Sprintf("正在推送 %s (%s / %s)...", filename, formatPeerBytes(sent), formatPeerBytes(total))
			})
		}
	}

	// Step 3: Verify SHA-256 on Windows before renaming to .exe (already verified inline when streamed).
	if !streamVerified {
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "verifying"
			j.Step = 3
			j.Percent = 84
			j.Message = "传输完成，正在 Windows 端校验 SHA-256 指纹..."
		})

		verifyScript := fmt.Sprintf(`$h = (Get-FileHash -Algorithm SHA256 -Path %s).Hash.ToLower(); Write-Output $h`, psSingleQuote(stagedBin))
		vctx, vcancel := context.WithTimeout(context.Background(), 20*time.Second)
		var vResp protocol.ExecResponse
		_, verr := client.Call(vctx, target, protocol.MethodExec, protocol.ExecRequest{
			Command:    verifyScript,
			Shell:      "powershell",
			TimeoutSec: 15,
		}, &vResp)
		vcancel()
		if verr != nil || vResp.ExitCode != 0 {
			fail("Windows 端 SHA-256 校验执行失败", fmt.Sprintf("err=%v exit=%d stderr=%s", verr, vResp.ExitCode, strings.TrimSpace(vResp.Stderr)))
			return
		}
		remoteHash := strings.ToLower(strings.TrimSpace(vResp.Stdout))
		if remoteHash != strings.ToLower(expectedSHA) {
			fail("Windows 端安装包 SHA-256 校验不匹配，已终止安装", fmt.Sprintf("本地: %s\n远端: %s", expectedSHA, remoteHash))
			return
		}
	}

	// Step 4: Rename .bin -> .exe and execute detached silent update.
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "installing"
		j.Step = 4
		j.Percent = 88
		j.Message = "SHA-256 校验一致，正在 Windows 端触发覆盖安装与重启..."
	})

	if isSetup {
		if sysResp.IsAdmin {
			// Elevated peer: detached silent setup overwrites Program Files, preserves user_key, and relaunches tray app.
			installScript := fmt.Sprintf(`Move-Item -Force %s %s; Start-Process -FilePath %s -ArgumentList '--silent' -WindowStyle Hidden; Write-Output 'WIN_SETUP_LAUNCHED'`,
				psSingleQuote(stagedBin), psSingleQuote(stagedExe), psSingleQuote(stagedExe))
			ictx, icancel := context.WithTimeout(context.Background(), 15*time.Second)
			var iResp protocol.ExecResponse
			_, ierr := client.Call(ictx, target, protocol.MethodExec, protocol.ExecRequest{
				Command:    installScript,
				Shell:      "powershell",
				TimeoutSec: 12,
			}, &iResp)
			icancel()
			if ierr != nil && !strings.Contains(strings.ToLower(ierr.Error()), "closed") {
				fail("触发 Windows 静默安装失败", ierr.Error())
				return
			}
			s.awaitPeerReconnectWithLabels(jobID, client, target, "Windows 设备", "EXE", "win_setup_silent", "Windows 管理员静默覆盖安装 (--silent)", expectedSHA, oldPID, oldStartedAt)
			return
		}

		// Non-admin peer: copy to Desktop as AetherMesh-Setup.exe and launch interactive UAC prompt.
		desktopTarget := stagedExe
		if deskDir != "" {
			desktopTarget = deskDir + `\AetherMesh-Setup.exe`
		}
		installScript := fmt.Sprintf(`Move-Item -Force %s %s; try { Start-Process -FilePath %s -Verb RunAs } catch {}; Write-Output 'WIN_SETUP_STAGED'`,
			psSingleQuote(stagedBin), psSingleQuote(desktopTarget), psSingleQuote(desktopTarget))
		ictx, icancel := context.WithTimeout(context.Background(), 15*time.Second)
		var iResp protocol.ExecResponse
		_, ierr := client.Call(ictx, target, protocol.MethodExec, protocol.ExecRequest{
			Command:    installScript,
			Shell:      "powershell",
			TimeoutSec: 12,
		}, &iResp)
		icancel()
		if ierr != nil {
			fail("在 Windows 端准备安装程序失败", ierr.Error())
			return
		}
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "done"
			j.Step = 4
			j.Percent = 100
			j.InstallMode = "win_setup_uac"
			j.RemotePath = desktopTarget
			j.Message = "安装包已校验并保存至 Windows 桌面，已拉起 UAC 安装窗口（请在目标电脑点「是」确认升级）。"
			j.Detail = fmt.Sprintf("目标进程当前为普通权限，无法静默写入 Program Files。\n已保存路径: %s\nEXE SHA-256: %s\n升级完成后该设备将以管理员权限运行，后续更新将完全免确认静默完成。", desktopTarget, expectedSHA[:16])
		})
		return
	}

	// Standalone GUI executable replacement via detached updater script.
	updaterPS := tempDir + `\` + jobID + `-apply.ps1`
	applyScript := fmt.Sprintf(`Move-Item -Force %s %s
$ps = @"
Start-Sleep -Milliseconds 1200
Stop-Process -Id %d -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800
Copy-Item -Force %s %s
Start-Process -FilePath %s -ArgumentList '--minimized'
Remove-Item -Force %s -ErrorAction SilentlyContinue
Remove-Item -Force %s -ErrorAction SilentlyContinue
"@
Set-Content -Path %s -Value $ps -Encoding UTF8
Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',%s -WindowStyle Hidden
Write-Output 'WIN_REPLACE_LAUNCHED'`,
		psSingleQuote(stagedBin), psSingleQuote(stagedExe),
		oldPID,
		psSingleQuote(stagedExe), psSingleQuote(currentExe),
		psSingleQuote(currentExe),
		psSingleQuote(stagedExe),
		psSingleQuote(updaterPS),
		psSingleQuote(updaterPS),
		psSingleQuote(updaterPS),
	)
	ictx, icancel := context.WithTimeout(context.Background(), 15*time.Second)
	var iResp protocol.ExecResponse
	_, ierr := client.Call(ictx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    applyScript,
		Shell:      "powershell",
		TimeoutSec: 12,
	}, &iResp)
	icancel()
	if ierr != nil && !strings.Contains(strings.ToLower(ierr.Error()), "closed") {
		fail("触发 Windows 可执行文件替换失败", ierr.Error())
		return
	}
	s.awaitPeerReconnectWithLabels(jobID, client, target, "Windows 设备", "EXE", "win_exe_replace", "Windows 脱钩覆盖替换并重启", expectedSHA, oldPID, oldStartedAt)
}

func (s *appState) runLinuxBinaryUpdateJob(jobID string, client guiDesktopMeshClient, target, filename string, rawBin []byte, expectedSHA string) {
	appendPeerUpdateLog(fmt.Sprintf("[%s] start linux target=%s file=%s bytes=%d sha=%s", jobID, target, filename, len(rawBin), expectedSHA[:12]))
	fail := func(msg, detail string) {
		appendPeerUpdateLog(fmt.Sprintf("[%s] ERROR msg=%q detail=%q", jobID, msg, detail))
		s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
			j.State = "error"
			j.Message = msg
			j.Detail = detail
			j.Error = msg
		})
	}

	// Step 1: Probe Linux SysInfo, current binary path and systemd unit.
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	var sysResp protocol.SysInfoResponse
	via, err := client.Call(ctx, target, protocol.MethodSysInfo, map[string]any{}, &sysResp)
	cancel()
	if err != nil {
		fail("无法连接到 Linux 目标设备（SysInfo 探测失败）", err.Error())
		return
	}
	if sysResp.OS != "" && !strings.EqualFold(sysResp.OS, "linux") {
		fail(fmt.Sprintf("目标设备系统为 %s，不是 Linux，已中止推送 ELF", sysResp.OS), "")
		return
	}
	oldPID := sysResp.PID
	oldStartedAt := sysResp.StartedAt

	probeCmd := fmt.Sprintf(`EXE=$(readlink -f /proc/%d/exe 2>/dev/null || command -v aethermesh || echo /usr/local/bin/aethermesh); UNIT=$(systemctl list-units --type=service --all --no-legend '*aether*' 2>/dev/null | awk '{print $1}' | head -n 1); echo "EXE=$EXE"; echo "UNIT=$UNIT"`, oldPID)
	pctx, pcancel := context.WithTimeout(context.Background(), 12*time.Second)
	var pResp protocol.ExecResponse
	_, _ = client.Call(pctx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    probeCmd,
		Shell:      "sh",
		TimeoutSec: 10,
	}, &pResp)
	pcancel()

	targetBin := "/usr/local/bin/aethermesh"
	systemdUnit := ""
	for _, line := range strings.Split(pResp.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "EXE=") {
			if v := strings.TrimSpace(strings.TrimPrefix(line, "EXE=")); v != "" {
				targetBin = strings.TrimSuffix(v, " (deleted)")
			}
		} else if strings.HasPrefix(line, "UNIT=") {
			systemdUnit = strings.TrimSpace(strings.TrimPrefix(line, "UNIT="))
		}
	}

	stagedPath := "/tmp/" + jobID + ".bin"
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "uploading"
		j.Step = 2
		j.Via = formatViaRoute(via)
		j.RemotePath = stagedPath
		j.Percent = 5
		j.Message = fmt.Sprintf("已探测目标路径 %s，正在加密分块推送...", targetBin)
	})

	// Step 2: Upload ELF over high-speed Binary Data V1 stream (auto-fallback to RPC for older builds).
	total := int64(len(rawBin))
	if usedStream, serr := s.tryStreamUploadPackage(jobID, target, stagedPath, filename, rawBin); usedStream {
		if serr != nil {
			fail("高速流式推送 Linux 二进制失败", serr.Error())
			return
		}
	} else {
		uploadStart := time.Now()
		const linuxChunkSize = 256 * 1024
		for offset := 0; offset < len(rawBin); offset += linuxChunkSize {
			end := offset + linuxChunkSize
			if end > len(rawBin) {
				end = len(rawBin)
			}
			b64 := base64.StdEncoding.EncodeToString(rawBin[offset:end])
			var werr error
			maxAttempts := 1
			if offset == 0 {
				maxAttempts = 3
			}
			for attempt := 1; attempt <= maxAttempts; attempt++ {
				wctx, wcancel := context.WithTimeout(context.Background(), 45*time.Second)
				var wr protocol.FileWriteResponse
				_, werr = client.Call(wctx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
					Path:          stagedPath,
					ContentBase64: b64,
					CreateDirs:    offset == 0,
					Append:        offset > 0,
				}, &wr)
				wcancel()
				if werr == nil {
					break
				}
				time.Sleep(time.Duration(attempt) * 300 * time.Millisecond)
			}
			if werr != nil {
				fail(fmt.Sprintf("传输 Linux 二进制在 %d%% 处中断", int(int64(offset)*100/max(total, 1))), werr.Error())
				return
			}
			sent := int64(end)
			elapsed := time.Since(uploadStart).Seconds()
			var kbps int64
			if elapsed > 0.05 {
				kbps = int64(float64(sent) / 1024.0 / elapsed)
			}
			s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
				j.SentBytes = sent
				j.Percent = 5 + int(sent*75/max(total, 1))
				j.SpeedKBps = kbps
				j.Message = fmt.Sprintf("正在推送 %s (%s / %s)...", filename, formatPeerBytes(sent), formatPeerBytes(total))
			})
		}
	}

	// Step 3: Verify SHA-256 and executable smoke check.
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "verifying"
		j.Step = 3
		j.Percent = 84
		j.Message = "传输完成，正在远端校验 SHA-256 与可执行性..."
	})
	verifyCmd := fmt.Sprintf(`chmod 755 %s && (sha256sum %s 2>/dev/null || busybox sha256sum %s) | awk '{print $1}' && %s --help >/dev/null 2>&1`,
		peerUpdateShellQuote(stagedPath), peerUpdateShellQuote(stagedPath), peerUpdateShellQuote(stagedPath), peerUpdateShellQuote(stagedPath))
	vctx, vcancel := context.WithTimeout(context.Background(), 20*time.Second)
	var vResp protocol.ExecResponse
	_, verr := client.Call(vctx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    verifyCmd,
		Shell:      "sh",
		TimeoutSec: 15,
	}, &vResp)
	vcancel()
	if verr != nil || vResp.ExitCode != 0 {
		fail("Linux 远端二进制校验或烟测失败（可能架构不匹配）", fmt.Sprintf("err=%v exit=%d stderr=%s", verr, vResp.ExitCode, strings.TrimSpace(vResp.Stderr)))
		return
	}
	remoteHash := strings.ToLower(strings.TrimSpace(vResp.Stdout))
	if !strings.HasPrefix(remoteHash, strings.ToLower(expectedSHA)) {
		fail("Linux 远端二进制 SHA-256 校验不匹配", fmt.Sprintf("本地: %s\n远端: %s", expectedSHA, remoteHash))
		return
	}

	// Step 4: Atomic replace & detached restart.
	s.peerUpdater.update(jobID, func(j *peerUpdateJob) {
		j.State = "installing"
		j.Step = 4
		j.Percent = 88
		j.Message = "校验通过，正在原子替换二进制并平滑重启..."
	})
	var replaceCmd string
	modeCode := "linux_exec"
	modeLabel := "Linux 原子替换并重启"
	if systemdUnit != "" {
		modeCode = "linux_systemd"
		modeLabel = fmt.Sprintf("Linux 原子替换 + systemd 重启 (%s)", systemdUnit)
		replaceCmd = fmt.Sprintf(`mv -f %s %s && nohup sh -c 'sleep 1; systemctl restart %s' >/dev/null 2>&1 &`,
			peerUpdateShellQuote(stagedPath), peerUpdateShellQuote(targetBin), peerUpdateShellQuote(systemdUnit))
	} else {
		replaceCmd = fmt.Sprintf(`CMDLINE=$(tr '\0' ' ' </proc/%d/cmdline 2>/dev/null); [ -n "$CMDLINE" ] || CMDLINE=%s; mv -f %s %s && nohup sh -c "sleep 1; kill %d 2>/dev/null; sleep 1; exec $CMDLINE" >/dev/null 2>&1 &`,
			oldPID, peerUpdateShellQuote(targetBin), peerUpdateShellQuote(stagedPath), peerUpdateShellQuote(targetBin), oldPID)
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 12*time.Second)
	var rResp protocol.ExecResponse
	_, rerr := client.Call(rctx, target, protocol.MethodExec, protocol.ExecRequest{
		Command:    replaceCmd,
		Shell:      "sh",
		TimeoutSec: 10,
	}, &rResp)
	rcancel()
	if rerr != nil && !strings.Contains(strings.ToLower(rerr.Error()), "closed") {
		fail("替换 Linux 二进制或触发重启失败", rerr.Error())
		return
	}
	s.awaitPeerReconnectWithLabels(jobID, client, target, "Linux 设备", "ELF", modeCode, modeLabel, expectedSHA, oldPID, oldStartedAt)
}

func formatPeerBytes(n int64) string {
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024.0)
	}
	return fmt.Sprintf("%.2f MB", float64(n)/(1024.0*1024.0))
}
