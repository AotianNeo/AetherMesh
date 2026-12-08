package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/agent"
	"aethermesh/internal/config"
	"aethermesh/internal/desktop"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/transport"
	"aethermesh/internal/tun"
	"aethermesh/internal/webui"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

const guiContentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

func setDesktopSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "aether_token",
		Value:    token,
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
	})
}

func desktopUICapabilities() map[string]bool {
	return map[string]bool{
		"terminal_ws":     true,
		"remote_desktop":  true,
		"file_transfer":   true,
		"daemon_service":  true,
		"dock_replay":     true,
		"tun_desktop":     true,
		"account_session": true,
		"chat":            true,
		"topology":        true,
	}
}

type guiConfig struct {
	UserKey        string   `json:"user_key"`
	NodeName       string   `json:"node_name"`
	TrustRaw       string   `json:"trust_raw"`
	SignalURLs     string   `json:"signal_urls"`
	AgentListen    string   `json:"agent_listen"`
	AgentExit      string   `json:"agent_exit"`
	DisableLAN     bool     `json:"disable_lan,omitempty"`
	HideRelay      bool     `json:"hide_relay"`
	GuardPeers     []string `json:"guard_peers,omitempty"`
	BootstrapAddrs []string `json:"bootstrap_addrs,omitempty"`
}

var (
	guiConfigPathOverride    string
	startMinimizedToTray     bool
	isTransientFrontendShell bool
	guiTrayStatusProvider    func() (connected bool, peerCount int, status string)
)

func guiConfigPath() string {
	if strings.TrimSpace(guiConfigPathOverride) != "" {
		return guiConfigPathOverride
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "aethermesh-gui.json"
	}
	return filepath.Join(home, ".aethermesh", "gui-config.json")
}

func guiSessionAccountPath() string {
	return filepath.Join(filepath.Dir(guiConfigPath()), mesh.SessionAccountFileName)
}

func loadPersistedDesktopSessionAccount() (*mesh.SessionAccount, error) {
	primary := guiSessionAccountPath()
	if acc, err := mesh.LoadSessionAccount(primary); err == nil {
		return acc, nil
	}
	def := mesh.DefaultSessionAccountPath()
	if def != primary {
		if acc, err := mesh.LoadSessionAccount(def); err == nil {
			return acc, nil
		}
	}
	return nil, os.ErrNotExist
}

func resolveDesktopSessionAccount(cfg guiConfig) (*mesh.SessionAccount, error) {
	key := strings.TrimSpace(cfg.UserKey)
	if acc, err := loadPersistedDesktopSessionAccount(); err == nil {
		if key == "" || acc.MeshUserKey == key {
			return acc, nil
		}
		acc.Wipe()
	}
	if key != "" {
		return mesh.SessionAccountFromUserKey(key, cfg.NodeName)
	}
	return nil, fmt.Errorf("尚未配置密钥或生成助记词账号")
}

func loadGUIConfig() guiConfig {
	hostName, _ := os.Hostname()
	hostName = strings.TrimSuffix(strings.ToLower(hostName), ".local")
	if hostName == "" {
		hostName = "my-device"
	}
	cfg := guiConfig{
		NodeName:    hostName,
		SignalURLs:  strings.Join(config.DefaultSignalURLs, ","),
		AgentListen: "127.0.0.1:10808",
	}
	if b, err := os.ReadFile(guiConfigPath()); err == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if v := os.Getenv("AETHER_KEY"); v != "" && cfg.UserKey == "" {
		cfg.UserKey = v
	}
	if v := os.Getenv("AETHERMESH_SIGNALS"); v != "" && cfg.SignalURLs == "" {
		cfg.SignalURLs = v
	}
	if !cfg.DisableLAN {
		cfg.SignalURLs = strings.Join(config.EnsureLANSignal(config.ParseSignalList(cfg.SignalURLs)), ",")
	}
	return cfg
}

func saveGUIConfig(cfg guiConfig) {
	p := guiConfigPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if b, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		_ = os.WriteFile(p, b, 0o600)
	}
}

const secretMask = "***"

type redactedGUIConfig struct {
	UserKey        string   `json:"user_key"`
	HasUserKey     bool     `json:"has_user_key"`
	NodeName       string   `json:"node_name"`
	TrustRaw       string   `json:"trust_raw"`
	HasTrustRaw    bool     `json:"has_trust_raw"`
	SignalURLs     string   `json:"signal_urls"`
	AgentListen    string   `json:"agent_listen"`
	AgentExit      string   `json:"agent_exit"`
	DisableLAN     bool     `json:"disable_lan,omitempty"`
	HideRelay      bool     `json:"hide_relay"`
	GuardPeers     []string `json:"guard_peers,omitempty"`
	BootstrapAddrs []string `json:"bootstrap_addrs,omitempty"`
}

func redactGUIConfig(cfg guiConfig) redactedGUIConfig {
	out := redactedGUIConfig{
		NodeName:       cfg.NodeName,
		SignalURLs:     cfg.SignalURLs,
		AgentListen:    cfg.AgentListen,
		AgentExit:      cfg.AgentExit,
		DisableLAN:     cfg.DisableLAN,
		HideRelay:      cfg.HideRelay,
		GuardPeers:     append([]string(nil), cfg.GuardPeers...),
		BootstrapAddrs: append([]string(nil), cfg.BootstrapAddrs...),
	}
	if cfg.UserKey != "" {
		out.UserKey = secretMask
		out.HasUserKey = true
	}
	if cfg.TrustRaw != "" {
		out.TrustRaw = secretMask
		out.HasTrustRaw = true
	}
	return out
}

type appState struct {
	mu                    sync.Mutex
	cfg                   guiConfig
	sessionToken          string
	listenPort            string
	uiListenAddr          string
	headless              bool
	execPath              string
	buildHash             string
	httpSrv               *http.Server
	node                  *mesh.Node
	nodeCancel            context.CancelFunc
	agentCancel           context.CancelFunc
	agentActive           bool
	agentListen           string
	agentExit             string
	meshTUN               *tun.MeshTUN
	tunIface              string
	ptyMgr                *ptyManager
	desktopView           *desktopViewer
	desktopBridge         *guiDesktopBridge
	peerUpdater           *peerUpdateManager
	peerSpeedtest         *peerSpeedtestManager
	desktopClientOverride guiDesktopMeshClient
	statusText            string
	nodeID                string
	routeID               string
	virtualIP             string
}

func generateSessionToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("failed to generate session token: %v", err))
	}
	return hex.EncodeToString(b)
}

func newAppState(cfg guiConfig) *appState {
	return &appState{
		cfg:           cfg,
		sessionToken:  generateSessionToken(),
		agentListen:   cfg.AgentListen,
		agentExit:     cfg.AgentExit,
		ptyMgr:        newPTYManager(),
		desktopView:   newDesktopViewer(),
		desktopBridge: newGUIDesktopBridge(),
		peerUpdater:   newPeerUpdateManager(),
		peerSpeedtest: newPeerSpeedtestManager(),
		statusText:    "未连接 — 请在设置中填写 UserKey 后连接",
	}
}

func parseTrustRaw(raw string) map[string]string {
	trusted := make(map[string]string)
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == ',' || r == ';' }) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fk, sc := line, "chat"
		if idx := strings.LastIndex(line, ":"); idx > 0 {
			cand := strings.ToLower(strings.TrimSpace(line[idx+1:]))
			if cand == "chat" || cand == "tcp" || cand == "all" || cand == "control" {
				fk = strings.TrimSpace(line[:idx])
				sc = cand
			}
		}
		if fk != "" {
			trusted[fk] = sc
		}
	}
	return trusted
}

func (s *appState) connectMesh(cfg guiConfig) error {
	key := strings.TrimSpace(cfg.UserKey)
	if len(key) < 16 {
		s.mu.Lock()
		s.statusText = "错误：UserKey 至少需要 16 个字符"
		s.mu.Unlock()
		return fmt.Errorf("UserKey must be at least 16 characters")
	}
	saveGUIConfig(cfg)
	s.disconnectMesh()

	urls := config.ParseSignalList(cfg.SignalURLs)
	if len(urls) == 0 {
		urls = append([]string(nil), config.DefaultSignalURLs...)
	}
	if cfg.DisableLAN {
		filtered := make([]string, 0, len(urls))
		for _, u := range urls {
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "lan://") {
				filtered = append(filtered, u)
			}
		}
		urls = filtered
	} else {
		urls = config.EnsureLANSignal(urls)
	}

	trusted := parseTrustRaw(cfg.TrustRaw)
	var deterministicID *mesh.DeviceIdentity
	if acc, err := loadPersistedDesktopSessionAccount(); err == nil {
		if acc.MeshUserKey == key {
			deterministicID = acc.Identity
		} else {
			acc.Wipe()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	node := mesh.NewNode(mesh.Config{
		NodeID:           strings.TrimSpace(cfg.NodeName),
		Identity:         deterministicID,
		UserKey:          key,
		TrustedKeys:      trusted,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       urls,
		CanRelay:         true,
		HideRelay:        cfg.HideRelay,
		GuardPeers:       append([]string(nil), cfg.GuardPeers...),
		BootstrapAddrs:   append([]string(nil), cfg.BootstrapAddrs...),
		TransportMode:    "auto",
		DirectListenAddr: ":0",
	}, p2p.ICEOptions{})

	s.mu.Lock()
	s.cfg = cfg
	s.statusText = "正在接入去中心化零知识 Mesh..."
	s.mu.Unlock()

	go func() {
		if err := node.Start(ctx); err != nil {
			cancel()
			s.mu.Lock()
			s.statusText = fmt.Sprintf("连接失败：%v", err)
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		s.node = node
		s.nodeCancel = cancel
		s.nodeID = node.NodeID()
		s.routeID = node.RouteID()
		s.virtualIP = node.VirtualIP()
		s.statusText = fmt.Sprintf("已上线 · %s", node.NodeID())
		autoAgent := strings.TrimSpace(cfg.AgentListen) != ""
		listen := cfg.AgentListen
		exit := cfg.AgentExit
		s.mu.Unlock()

		if autoAgent {
			_ = s.startAgent(listen, exit)
		}
	}()
	return nil
}

func (s *appState) disconnectMesh() {
	s.stopTUN()
	s.stopAgent()
	s.mu.Lock()
	cancel := s.nodeCancel
	node := s.node
	pm := s.ptyMgr
	db := s.desktopBridge
	s.nodeCancel = nil
	s.node = nil
	s.nodeID = ""
	s.routeID = ""
	s.virtualIP = ""
	s.statusText = "已断开连接"
	s.mu.Unlock()

	if db != nil {
		db.CloseAll()
	}
	if pm != nil {
		pm.DetachAll()
	}
	if cancel != nil {
		cancel()
	}
	if node != nil {
		_ = node.Close()
	}
}

func validateLoopbackUIAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid --ui-listen address: %w", err)
	}
	if port == "" {
		return fmt.Errorf("--ui-listen port cannot be empty")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("--ui-listen must be a loopback address (127.0.0.1, ::1, or localhost), got %q", addr)
	}
	return nil
}

func validateLoopbackListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("无效的监听地址: %w", err)
	}
	if port == "" {
		return fmt.Errorf("监听端口不能为空")
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.Equal(net.IPv4(127, 0, 0, 1)) && !ip.Equal(net.IPv6loopback)) {
		return fmt.Errorf("Agent监听地址仅允许回环地址 (127.0.0.1 或 ::1)")
	}
	return nil
}

func (s *appState) startAgent(listenAddr, exitNode string) error {
	s.stopAgent()
	s.mu.Lock()
	node := s.node
	s.mu.Unlock()
	if node == nil {
		return fmt.Errorf("请先连接 Mesh 网络")
	}
	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "127.0.0.1:10808"
	}
	if err := validateLoopbackListenAddr(listenAddr); err != nil {
		return err
	}
	exitNode = strings.TrimSpace(exitNode)

	pctx, pcancel := context.WithCancel(context.Background())
	dialFn := agent.NewMeshSmartDialer(func(c context.Context, target, addr string) (io.ReadWriteCloser, error) {
		return node.DialTCP(c, target, addr)
	}, exitNode)

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		pcancel()
		return fmt.Errorf("监听 %s 失败: %w", listenAddr, err)
	}
	_ = ln.Close()

	s.mu.Lock()
	s.agentCancel = pcancel
	s.agentActive = true
	s.agentListen = listenAddr
	s.agentExit = exitNode
	s.cfg.AgentListen = listenAddr
	s.cfg.AgentExit = exitNode
	saveGUIConfig(s.cfg)
	s.mu.Unlock()

	go func() {
		if err := agent.ServeDualAgent(pctx, listenAddr, dialFn); err != nil && pctx.Err() == nil {
			s.mu.Lock()
			s.agentActive = false
			s.agentCancel = nil
			s.statusText = fmt.Sprintf("Agent异常：%v", err)
			s.mu.Unlock()
		}
	}()
	return nil
}

func (s *appState) stopAgent() {
	s.mu.Lock()
	cancel := s.agentCancel
	s.agentCancel = nil
	s.agentActive = false
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *appState) startTUN() error {
	s.mu.Lock()
	if s.meshTUN != nil {
		s.mu.Unlock()
		return nil
	}
	node := s.node
	s.mu.Unlock()
	if node == nil {
		return fmt.Errorf("请先连接 Mesh 网络")
	}
	mt, err := tun.Start(context.Background(), node)
	if err != nil {
		return fmt.Errorf("开启虚拟网卡失败（Mac/Linux 需管理员权限，可用命令行运行：sudo aethermesh mesh join --tun --key ...）：%w", err)
	}
	s.mu.Lock()
	s.meshTUN = mt
	s.tunIface = mt.IfaceName()
	s.mu.Unlock()
	return nil
}

func (s *appState) stopTUN() {
	s.mu.Lock()
	mt := s.meshTUN
	s.meshTUN = nil
	s.tunIface = ""
	s.mu.Unlock()
	if mt != nil {
		_ = mt.Close()
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isAllowedHost(host, port string) bool {
	if host == "" {
		return false
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if port != "" && p != port {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func isSameOrigin(r *http.Request, port string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host) && isAllowedHost(u.Host, port)
}

func (s *appState) validSessionToken(tok string) bool {
	if tok == "" || s.sessionToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(tok), []byte(s.sessionToken)) == 1
}

func (s *appState) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			setDesktopSessionCookie(w, s.sessionToken)
			if s.headless && r.URL.Path == "/" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": "backend"})
				return
			}
		}
		if s.headless {
			http.NotFound(w, r)
			return
		}
		if !webui.ServeAsset(w, r) {
			http.NotFound(w, r)
			return
		}
	})

	mux.HandleFunc("/api/pty/list", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"tabs": s.ptyMgr.List()})
	})

	mux.HandleFunc("/api/pty/sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Cols   int    `json:"cols"`
			Rows   int    `json:"rows"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeJSON(w, 200, map[string]any{"tabs": s.ptyMgr.List()})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		tabs, err := s.ptyMgr.SyncTarget(ctx, node, req.Target, req.Cols, req.Rows)
		if err != nil {
			writeJSON(w, 200, map[string]any{"tabs": tabs, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"tabs": tabs})
	})

	mux.HandleFunc("/api/pty/open", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Shell  string `json:"shell"`
			Cols   int    `json:"cols"`
			Rows   int    `json:"rows"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		info, err := s.ptyMgr.Open(ctx, node, req.Target, req.Shell, req.Cols, req.Rows)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"tab": info})
	})

	mux.HandleFunc("/api/pty/close", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		s.ptyMgr.CloseTab(node, req.ID)
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	acceptWS := func(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
		if r.Header.Get("Origin") == "" || !isSameOrigin(r, s.listenPort) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return nil, fmt.Errorf("forbidden origin")
		}
		return websocket.Accept(w, r, &websocket.AcceptOptions{
			InsecureSkipVerify: true, // Origin strictly checked above via isSameOrigin
		})
	}
	mux.HandleFunc("/api/desktop/start", s.handleDesktopStart)
	mux.HandleFunc("/api/desktop/stop", s.handleDesktopStop)
	mux.HandleFunc("/api/desktop/input", s.handleDesktopInput)
	mux.HandleFunc("/api/desktop/ws", func(w http.ResponseWriter, r *http.Request) {
		s.handleDesktopWS(w, r, acceptWS)
	})
	mux.HandleFunc("/api/desktop/clipboard", s.handleDesktopClipboard)
	mux.HandleFunc("/api/desktop/action", s.handleDesktopAction)
	mux.HandleFunc("/api/desktop/permissions/request", s.handleDesktopPermissionsRequest)
	mux.HandleFunc("/api/files/list", s.handleFilesList)
	mux.HandleFunc("/api/files/read", s.handleFilesRead)
	mux.HandleFunc("/api/files/write", s.handleFilesWrite)
	mux.HandleFunc("/api/files/upload", s.handleFilesUploadStream)
	mux.HandleFunc("/api/files/download", s.handleFilesDownloadStream)
	mux.HandleFunc("/api/peer/update/local-package", s.handlePeerUpdateLocalPackage)
	mux.HandleFunc("/api/peer/update/start", s.handlePeerUpdateStart)
	mux.HandleFunc("/api/peer/update/status", s.handlePeerUpdateStatus)
	mux.HandleFunc("/api/peer/speedtest/start", s.handlePeerSpeedtestStart)
	mux.HandleFunc("/api/peer/speedtest/status", s.handlePeerSpeedtestStatus)
	mux.HandleFunc("/api/peer/speedtest/cancel", s.handlePeerSpeedtestCancel)

	mux.HandleFunc("/api/pty/ws", func(w http.ResponseWriter, r *http.Request) {
		tabID := r.URL.Query().Get("id")
		sess := s.ptyMgr.Get(tabID)
		if sess == nil {
			http.Error(w, "pty tab not found", 404)
			return
		}
		conn, err := acceptWS(w, r)
		if err != nil {
			return
		}
		conn.SetReadLimit(1 << 20)
		client := &wsClient{conn: conn}
		replay := sess.attachClient(client)
		if len(replay) > 0 {
			_ = client.writeBinary(replay)
		}
		defer func() {
			sess.detachClient(client)
			_ = conn.CloseNow()
		}()
		for {
			_, msgBytes, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var ctl struct {
				Type string `json:"type"`
				Data string `json:"data"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if json.Unmarshal(msgBytes, &ctl) != nil {
				continue
			}
			s.mu.Lock()
			node := s.node
			s.mu.Unlock()
			switch ctl.Type {
			case "input":
				_ = s.ptyMgr.WriteInput(node, tabID, []byte(ctl.Data))
			case "resize":
				_ = s.ptyMgr.Resize(node, tabID, ctl.Cols, ctl.Rows)
			}
		}
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		node := s.node
		resp := map[string]any{
			"ui_profile":             "desktop",
			"ui_capabilities":        desktopUICapabilities(),
			"connected":              node != nil,
			"status":                 s.statusText,
			"node_id":                s.nodeID,
			"route_id":               s.routeID,
			"virtual_ip":             s.virtualIP,
			"tun_active":             s.meshTUN != nil,
			"tun_iface":              s.tunIface,
			"agent_active":           s.agentActive,
			"agent_listen":           s.agentListen,
			"agent_exit":             s.agentExit,
			"visiontcp_supported":    transport.VisionTCPSupported(),
			"visiontcp_hint":         transport.VisionTCPPrivilegeHint(),
			"service":                getServiceStatus(),
			"desktop_permissions":    desktop.PlatformPermissions(),
			"backend_build_hash":     s.buildHash,
			"daemon_feature_version": currentDaemonFeatureVersion,
			"config":                 redactGUIConfig(s.cfg),
			"peers":                  []mesh.PeerInfo{},
			"chats":                  []protocol.ChatMessage{},
		}
		cfgSnap := s.cfg
		s.mu.Unlock()
		if node != nil {
			resp["session_id"] = node.SessionAccountID()
			resp["peers"] = node.Peers()
			resp["chats"] = node.ChatHistory()
		}
		if acc, err := resolveDesktopSessionAccount(cfgSnap); err == nil {
			resp["has_session_mnemonic"] = true
			if _, hasSID := resp["session_id"]; !hasSID {
				resp["session_id"] = acc.AccountID
			}
			acc.Wipe()
		} else {
			resp["has_session_mnemonic"] = false
		}
		writeJSON(w, 200, resp)
	})

	mux.HandleFunc("/api/session/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DisplayName string `json:"display_name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		cfg := s.cfg
		s.mu.Unlock()
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = strings.TrimSpace(cfg.NodeName)
		}
		acc, err := mesh.GenerateSessionAccount(name)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		defer acc.Wipe()
		if err := mesh.SaveSessionAccount(guiSessionAccountPath(), acc); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		cfg.UserKey = acc.MeshUserKey
		if name != "" {
			cfg.NodeName = name
		}
		if err := s.connectMesh(cfg); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":         true,
			"account_id": acc.AccountID,
			"mnemonic":   acc.Mnemonic,
		})
	})

	mux.HandleFunc("/api/session/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Mnemonic    string `json:"mnemonic"`
			DisplayName string `json:"display_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		cfg := s.cfg
		s.mu.Unlock()
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = strings.TrimSpace(cfg.NodeName)
		}
		acc, err := mesh.SessionAccountFromMnemonic(req.Mnemonic, name)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		defer acc.Wipe()
		if err := mesh.SaveSessionAccount(guiSessionAccountPath(), acc); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		cfg.UserKey = acc.MeshUserKey
		if name != "" {
			cfg.NodeName = name
		}
		if err := s.connectMesh(cfg); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":         true,
			"account_id": acc.AccountID,
		})
	})

	mux.HandleFunc("/api/session/mnemonic", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		cfg := s.cfg
		node := s.node
		s.mu.Unlock()
		acc, err := resolveDesktopSessionAccount(cfg)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": err.Error()})
			return
		}
		defer acc.Wipe()
		accountID := acc.AccountID
		if node != nil && node.SessionAccountID() != "" {
			accountID = node.SessionAccountID()
		}
		writeJSON(w, 200, map[string]any{
			"account_id": accountID,
			"mnemonic":   acc.Mnemonic,
			"word_count": len(strings.Fields(acc.Mnemonic)),
		})
	})

	mux.HandleFunc("/api/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var cfg guiConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		prevCfg := s.cfg
		s.mu.Unlock()
		if cfg.UserKey == secretMask {
			cfg.UserKey = prevCfg.UserKey
		}
		if cfg.TrustRaw == secretMask {
			cfg.TrustRaw = prevCfg.TrustRaw
		}
		if cfg.GuardPeers == nil && len(prevCfg.GuardPeers) > 0 {
			cfg.GuardPeers = append([]string(nil), prevCfg.GuardPeers...)
		}
		if cfg.BootstrapAddrs == nil && len(prevCfg.BootstrapAddrs) > 0 {
			cfg.BootstrapAddrs = append([]string(nil), prevCfg.BootstrapAddrs...)
		}
		if err := s.connectMesh(cfg); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		s.disconnectMesh()
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/agent", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Action string `json:"action"` // start | stop | switch
			Listen string `json:"listen"`
			Exit   string `json:"exit"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if req.Action == "stop" {
			s.stopAgent()
			writeJSON(w, 200, map[string]any{"ok": true, "agent_active": false})
			return
		}
		s.mu.Lock()
		listen := req.Listen
		if listen == "" {
			listen = s.agentListen
		}
		if listen == "" {
			listen = "127.0.0.1:10808"
		}
		s.mu.Unlock()
		if err := validateLoopbackListenAddr(listen); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := s.startAgent(listen, req.Exit); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "agent_active": true, "agent_listen": listen, "agent_exit": req.Exit})
	})

	mux.HandleFunc("/api/tun", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Action string `json:"action"` // start | stop
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if req.Action == "stop" {
			s.stopTUN()
			writeJSON(w, 200, map[string]any{"ok": true, "tun_active": false})
			return
		}
		if err := s.startTUN(); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		iface := s.tunIface
		vip := s.virtualIP
		s.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "tun_active": true, "tun_iface": iface, "virtual_ip": vip})
	})

	mux.HandleFunc("/api/service/install", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		execPath, err := os.Executable()
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		if abs, aerr := filepath.Abs(execPath); aerr == nil {
			execPath = abs
		}
		listenAddr := s.uiListenAddr
		if listenAddr == "" {
			listenAddr = "127.0.0.1:10809"
		}
		cfgPath := guiConfigPath()
		// Respond first, then release local listener so LaunchDaemon can bind the same loopback port.
		writeJSON(w, 200, map[string]any{"ok": true, "restarting": true})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go func() {
			time.Sleep(180 * time.Millisecond)
			s.disconnectMesh()
			if s.httpSrv != nil {
				_ = s.httpSrv.Close()
			}
			if err := InstallLaunchDaemon(execPath, listenAddr, cfgPath); err != nil {
				log.Printf("[gui] LaunchDaemon install aborted/failed: %v", err)
				// Re-bind local HTTP server if user cancelled Touch ID / password prompt.
				if ln, lerr := net.Listen("tcp", listenAddr); lerr == nil {
					srv := &http.Server{Handler: s.routes()}
					s.mu.Lock()
					s.httpSrv = srv
					s.mu.Unlock()
					go func() { _ = srv.Serve(ln) }()
					if len(strings.TrimSpace(s.cfg.UserKey)) >= 16 {
						_ = s.connectMesh(s.cfg)
					}
				}
				return
			}
			// Daemon is now serving uiListenAddr as root; keep native window open and exit only when window closes.
		}()
	})

	mux.HandleFunc("/api/dock/replay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		if !replayDockAnimation() {
			writeJSON(w, 400, map[string]any{"error": "Dock breakout animation requires the macOS desktop window"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/service/upgrade", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		if !s.headless {
			writeJSON(w, 400, map[string]any{"error": "not running as privileged service", "requires_elevation": true})
			return
		}
		var req struct {
			SourcePath string `json:"source_path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		method, err := verifySignedUpgradeBinary(s.execPath, req.SourcePath)
		if err != nil {
			writeJSON(w, 403, map[string]any{"error": err.Error(), "requires_elevation": true})
			return
		}
		if err := atomicReplaceExecutable(req.SourcePath, s.execPath); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "mode": "silent", "verified_by": method})
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		go func() {
			time.Sleep(250 * time.Millisecond)
			s.disconnectMesh()
			if s.httpSrv != nil {
				_ = s.httpSrv.Close()
			}
			os.Exit(0)
		}()
	})

	mux.HandleFunc("/api/service/uninstall", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		if err := UninstallLaunchDaemon(); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target  string `json:"target"`
			Command string `json:"command"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeJSON(w, 400, map[string]any{"error": "Mesh 未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		var resp protocol.ExecResponse
		via, err := node.Call(ctx, req.Target, protocol.MethodExec, protocol.ExecRequest{
			Command:    req.Command,
			TimeoutSec: 20,
		}, &resp)
		if err != nil {
			writeJSON(w, 200, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"via":         via,
			"exit_code":   resp.ExitCode,
			"stdout":      resp.Stdout,
			"stderr":      resp.Stderr,
			"duration_ms": resp.DurationMs,
		})
	})

	mux.HandleFunc("/api/sysinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeJSON(w, 400, map[string]any{"error": "Mesh 未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		var resp protocol.SysInfoResponse
		via, err := node.Call(ctx, req.Target, protocol.MethodSysInfo, nil, &resp)
		if err != nil {
			writeJSON(w, 200, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"via": via, "sysinfo": resp})
	})

	mux.HandleFunc("/api/chat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeJSON(w, 400, map[string]any{"error": "Mesh 未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		msg, via, err := node.SendChat(ctx, req.Target, req.Text)
		if err != nil {
			writeJSON(w, 200, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"message": msg, "via": via})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", guiContentSecurityPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !isLoopbackRemoteAddr(r.RemoteAddr) {
			http.Error(w, "forbidden remote address", http.StatusForbidden)
			return
		}
		if !isAllowedHost(r.Host, s.listenPort) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.URL.Path == "/api/pty/ws" || r.URL.Path == "/api/desktop/ws" {
				tok := r.Header.Get("X-Aether-Token")
				if tok == "" {
					tok = r.URL.Query().Get("token")
				}
				if tok == "" {
					if c, err := r.Cookie("aether_token"); err == nil {
						tok = c.Value
					}
				}
				if !s.validSessionToken(tok) {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			} else {
				if !s.validSessionToken(r.Header.Get("X-Aether-Token")) {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
					return
				}
				if r.Method == http.MethodPost {
					if r.Header.Get("Origin") != "" && !isSameOrigin(r, s.listenPort) {
						writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
						return
					}
					mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
					allowMultipart := (r.URL.Path == "/api/files/upload" || r.URL.Path == "/api/peer/update/start") && mediaType == "multipart/form-data"
					if err != nil || (mediaType != "application/json" && !allowMultipart) {
						writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"error": "Content-Type must be application/json"})
						return
					}
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func runPTYDaemonCLI(args []string) error {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	id := fs.String("id", "", "pty session id")
	shell := fs.String("shell", "auto", "shell to launch")
	cwd := fs.String("cwd", "", "working directory")
	cols := fs.Int("cols", 100, "columns")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "metadata json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta)
}

func setupGUIRuntimeLogAndSessionFile(token, listenAddr string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return
	}
	dir := filepath.Join(home, ".aethermesh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	logPath := filepath.Join(dir, "gui-runtime.log")
	if st, err := os.Stat(logPath); err == nil && st.Size() > 512*1024 {
		_ = os.Remove(logPath)
	}
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	}
	if b, err := json.Marshal(map[string]string{
		"listen": listenAddr,
		"token":  token,
	}); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "gui-session.json"), b, 0o600)
	}
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "pty-daemon" {
		if err := runPTYDaemonCLI(os.Args[2:]); err != nil {
			os.Exit(1)
		}
		return
	}
	uiListen := flag.String("ui-listen", "127.0.0.1:10809", "local Web UI listen address (loopback only)")
	cfgFlag := flag.String("config", "", "path to gui-config.json")
	headless := flag.Bool("headless", false, "run background daemon without opening native UI window")
	minimized := flag.Bool("minimized", false, "start minimized in system tray (Windows)")
	trayAlias := flag.Bool("tray", false, "alias for --minimized")
	flag.Parse()

	startMinimizedToTray = *minimized || *trayAlias

	if strings.TrimSpace(*cfgFlag) != "" {
		guiConfigPathOverride = strings.TrimSpace(*cfgFlag)
	}

	if err := validateLoopbackUIAddr(*uiListen); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	// If a privileged LaunchDaemon backend is already serving this loopback port,
	// launch an isolated normal-user frontend shell serving our latest web/* assets
	// and forwarding /api/* to the root backend.
	if !*headless && probeLocalUIHealthy(*uiListen) {
		isTransientFrontendShell = true
		uiURL, closeShell, err := startFrontendShell(*uiListen)
		if err != nil {
			uiURL = "http://" + *uiListen
		} else {
			defer func() { _ = closeShell() }()
		}
		_ = runNativeWindow("AetherMesh", uiURL)
		return
	}

	cfg := loadGUIConfig()
	st := newAppState(cfg)
	guiTrayStatusProvider = func() (bool, int, string) {
		st.mu.Lock()
		n := st.node
		status := st.statusText
		st.mu.Unlock()
		if n == nil {
			return false, 0, status
		}
		return true, len(n.Peers()), status
	}
	if exe, err := os.Executable(); err == nil {
		if abs, aerr := filepath.Abs(exe); aerr == nil {
			exe = abs
		}
		st.execPath = exe
		if h, herr := computeFileSHA256(exe); herr == nil {
			st.buildHash = h
		}
	}
	st.uiListenAddr = *uiListen
	st.headless = *headless

	ln, err := net.Listen("tcp", *uiListen)
	if err != nil {
		if *headless {
			os.Exit(1)
		}
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(1)
		}
	}

	if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		st.listenPort = port
	}
	setupGUIRuntimeLogAndSessionFile(st.sessionToken, ln.Addr().String())

	srv := &http.Server{Handler: st.routes()}
	st.httpSrv = srv
	go func() {
		_ = srv.Serve(ln)
	}()

	if len(strings.TrimSpace(cfg.UserKey)) >= 16 {
		_ = st.connectMesh(cfg)
	}

	if *headless {
		select {}
	}

	uiURL := "http://" + ln.Addr().String()
	_ = runNativeWindow("AetherMesh", uiURL)
	st.disconnectMesh()
	_ = srv.Close()
}

func probeLocalUIHealthy(addr string) bool {
	c := &http.Client{Timeout: 400 * time.Millisecond}
	resp, err := c.Get("http://" + addr + "/")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

const (
	guiDesktopClipboardMaxBytes = 30 * 1024
	guiDesktopFileWriteMaxBytes = 16 * 1024 * 1024
	guiDesktopSmallBodyMaxBytes = 1 * 1024 * 1024
	guiDesktopWriteBodyMaxBytes = 24 * 1024 * 1024
	guiDesktopWSFrameQueueMax   = 3
	guiDesktopWSWriteTimeout    = 5 * time.Second

	guiMethodDesktopClipboard = "desktop_clipboard"
	guiMethodDesktopAction    = "desktop_action"
)

type guiDesktopMeshClient interface {
	Call(ctx context.Context, dstNodeID, method string, params any, out any) ([]string, error)
	SendEvent(ctx context.Context, dstNodeID, method string, params any) error
	SubscribeEvents(key string, fn func(mesh.Packet)) func()
}

type guiDesktopStartHTTPRequest struct {
	Target      string `json:"target"`
	FPS         int    `json:"fps,omitempty"`
	Quality     int    `json:"quality,omitempty"`
	MaxWidth    int    `json:"max_width,omitempty"`
	ViewOnly    bool   `json:"view_only,omitempty"`
	ShowCursor  *bool  `json:"show_cursor,omitempty"`
	Codec       string `json:"codec,omitempty"`
	BitrateKbps int    `json:"bitrate_kbps,omitempty"`
}

type guiWireDesktopStartRequest struct {
	FPS         int    `json:"fps,omitempty"`
	Quality     int    `json:"quality,omitempty"`
	MaxWidth    int    `json:"max_width,omitempty"`
	ViewOnly    bool   `json:"view_only,omitempty"`
	ShowCursor  *bool  `json:"show_cursor,omitempty"`
	Codec       string `json:"codec,omitempty"`
	BitrateKbps int    `json:"bitrate_kbps,omitempty"`
}

type guiWireDesktopStartResponse struct {
	SessionID  string `json:"session_id"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	ViewOnly   *bool  `json:"view_only,omitempty"`
	Codec      string `json:"codec,omitempty"`
	StreamAddr string `json:"stream_addr,omitempty"`
}

type guiWireDesktopStopRequest struct {
	SessionID string `json:"session_id,omitempty"`
}

type guiDesktopInputPayload struct {
	Target    string   `json:"target,omitempty"`
	SessionID string   `json:"session_id,omitempty"`
	Kind      string   `json:"kind"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	DX        float64  `json:"dx,omitempty"`
	DY        float64  `json:"dy,omitempty"`
	Button    int      `json:"button,omitempty"`
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Code      string   `json:"code,omitempty"`
	Text      string   `json:"text,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Combo     string   `json:"combo,omitempty"`
	Pressed   bool     `json:"pressed,omitempty"`
}

type guiWireDesktopInputEvent struct {
	SessionID string   `json:"session_id,omitempty"`
	Kind      string   `json:"kind"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	DX        float64  `json:"dx,omitempty"`
	DY        float64  `json:"dy,omitempty"`
	Button    int      `json:"button,omitempty"`
	DeltaX    int      `json:"delta_x,omitempty"`
	DeltaY    int      `json:"delta_y,omitempty"`
	Key       string   `json:"key,omitempty"`
	Code      string   `json:"code,omitempty"`
	Text      string   `json:"text,omitempty"`
	Modifiers []string `json:"modifiers,omitempty"`
	Combo     string   `json:"combo,omitempty"`
	Pressed   bool     `json:"pressed,omitempty"`
}

type guiWireDesktopFrameEvent struct {
	SessionID  string `json:"session_id"`
	Seq        uint64 `json:"seq"`
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	Format     string `json:"format"`
	DataBase64 string `json:"data_b64"`
	Timestamp  int64  `json:"ts"`
}

type guiWireDesktopClipboardRequest struct {
	Op   string `json:"op"`
	Text string `json:"text,omitempty"`
}

type guiWireDesktopClipboardResponse struct {
	OK   bool   `json:"ok"`
	Text string `json:"text"`
}

type guiWireDesktopActionRequest struct {
	Action  string `json:"action"`
	Confirm bool   `json:"confirm,omitempty"`
}

type guiWireDesktopActionResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

type guiDesktopWSConnEntry struct {
	target    string
	sessionID string
	cancel    context.CancelFunc
}

type guiWSFrameQueue struct {
	mu     sync.Mutex
	closed bool
	maxLen int
	frames [][]byte
	notify chan struct{}
}

func newGUIWSFrameQueue(maxLen int) *guiWSFrameQueue {
	if maxLen <= 0 {
		maxLen = 2
	}
	return &guiWSFrameQueue{
		maxLen: maxLen,
		notify: make(chan struct{}, 1),
	}
}

func (q *guiWSFrameQueue) push(frame []byte) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	for len(q.frames) >= q.maxLen {
		q.frames[0] = nil
		q.frames = q.frames[1:]
	}
	q.frames = append(q.frames, frame)
	q.mu.Unlock()

	select {
	case q.notify <- struct{}{}:
	default:
	}
}

func (q *guiWSFrameQueue) pop(ctx context.Context) ([]byte, bool) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		if len(q.frames) > 0 {
			frame := q.frames[0]
			q.frames[0] = nil
			q.frames = q.frames[1:]
			q.mu.Unlock()
			return frame, true
		}
		q.mu.Unlock()

		select {
		case <-ctx.Done():
			return nil, false
		case <-q.notify:
		}
	}
}

func (q *guiWSFrameQueue) close() {
	q.mu.Lock()
	q.closed = true
	for i := range q.frames {
		q.frames[i] = nil
	}
	q.frames = nil
	q.mu.Unlock()
}

type guiDesktopBridge struct {
	mu         sync.Mutex
	lastTarget string
	sessions   map[string]string
	wsConns    map[string]*guiDesktopWSConnEntry
}

func newGUIDesktopBridge() *guiDesktopBridge {
	return &guiDesktopBridge{
		sessions: make(map[string]string),
		wsConns:  make(map[string]*guiDesktopWSConnEntry),
	}
}

func (b *guiDesktopBridge) recordSession(target, sessionID string) {
	b.mu.Lock()
	b.lastTarget = target
	if sessionID != "" {
		b.sessions[target] = sessionID
	}
	b.mu.Unlock()
}

func (b *guiDesktopBridge) resolveTargetAndSession(target, sessionID string) (string, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if target == "" {
		target = b.lastTarget
	}
	if sessionID == "" && target != "" {
		sessionID = b.sessions[target]
	}
	return target, sessionID
}

func (b *guiDesktopBridge) clearAndCancelTarget(target, sessionID string) (string, string) {
	b.mu.Lock()
	if target == "" {
		target = b.lastTarget
	}
	if sessionID == "" && target != "" {
		sessionID = b.sessions[target]
	}
	if target != "" {
		delete(b.sessions, target)
		if b.lastTarget == target {
			b.lastTarget = ""
		}
	}
	var cancels []context.CancelFunc
	for id, entry := range b.wsConns {
		if (target != "" && entry.target == target) || (sessionID != "" && entry.sessionID == sessionID) || (target == "" && sessionID == "") {
			cancels = append(cancels, entry.cancel)
			delete(b.wsConns, id)
		}
	}
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	return target, sessionID
}

func (b *guiDesktopBridge) registerWS(id, target, sessionID string, cancel context.CancelFunc) {
	b.mu.Lock()
	b.wsConns[id] = &guiDesktopWSConnEntry{
		target:    target,
		sessionID: sessionID,
		cancel:    cancel,
	}
	b.mu.Unlock()
}

func (b *guiDesktopBridge) unregisterWS(id string) {
	b.mu.Lock()
	delete(b.wsConns, id)
	b.mu.Unlock()
}

func (b *guiDesktopBridge) CloseAll() {
	b.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(b.wsConns))
	for id, entry := range b.wsConns {
		cancels = append(cancels, entry.cancel)
		delete(b.wsConns, id)
	}
	b.sessions = make(map[string]string)
	b.lastTarget = ""
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

func (s *appState) activeDesktopClient() guiDesktopMeshClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.desktopClientOverride != nil {
		return s.desktopClientOverride
	}
	if s.node == nil {
		return nil
	}
	return s.node
}

func decodeGUIJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, allowEmpty bool) bool {
	if maxBytes <= 0 {
		maxBytes = guiDesktopSmallBodyMaxBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil {
		if allowEmpty && errors.Is(err, io.EOF) {
			return true
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return false
	}
	return true
}

func toGUIWireDesktopInput(req guiDesktopInputPayload, sessionID string) guiWireDesktopInputEvent {
	return guiWireDesktopInputEvent{
		SessionID: sessionID,
		Kind:      strings.TrimSpace(req.Kind),
		X:         req.X,
		Y:         req.Y,
		DX:        req.DX,
		DY:        req.DY,
		Button:    req.Button,
		DeltaX:    req.DeltaX,
		DeltaY:    req.DeltaY,
		Key:       req.Key,
		Code:      req.Code,
		Text:      req.Text,
		Modifiers: append([]string(nil), req.Modifiers...),
		Combo:     req.Combo,
		Pressed:   req.Pressed,
	}
}

func (s *appState) handleDesktopStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req guiDesktopStartHTTPRequest
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	var out guiWireDesktopStartResponse
	via, err := client.Call(ctx, target, protocol.MethodDesktopStart, guiWireDesktopStartRequest{
		FPS:         req.FPS,
		Quality:     req.Quality,
		MaxWidth:    req.MaxWidth,
		ViewOnly:    req.ViewOnly,
		ShowCursor:  req.ShowCursor,
		Codec:       req.Codec,
		BitrateKbps: req.BitrateKbps,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	viewOnly := req.ViewOnly
	if out.ViewOnly != nil {
		viewOnly = *out.ViewOnly
	}
	s.desktopBridge.recordSession(target, out.SessionID)
	sessPayload := map[string]any{
		"session_id":  out.SessionID,
		"width":       out.Width,
		"height":      out.Height,
		"view_only":   viewOnly,
		"codec":       out.Codec,
		"stream_addr": out.StreamAddr,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"session_id":  out.SessionID,
		"width":       out.Width,
		"height":      out.Height,
		"view_only":   viewOnly,
		"codec":       out.Codec,
		"stream_addr": out.StreamAddr,
		"via":         via,
		"session":     sessPayload,
	})
}

func (s *appState) handleDesktopStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target    string `json:"target"`
		SessionID string `json:"session_id"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, true) {
		return
	}
	target, sessionID := s.desktopBridge.clearAndCancelTarget(strings.TrimSpace(req.Target), strings.TrimSpace(req.SessionID))
	client := s.activeDesktopClient()
	if client != nil && target != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		var dummy map[string]any
		_, _ = client.Call(ctx, target, protocol.MethodDesktopStop, guiWireDesktopStopRequest{SessionID: sessionID}, &dummy)
		cancel()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"stopped": true,
	})
}

func (s *appState) handleDesktopInput(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req guiDesktopInputPayload
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target, sessionID := s.desktopBridge.resolveTargetAndSession(strings.TrimSpace(req.Target), strings.TrimSpace(req.SessionID))
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Kind) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "kind is required"})
		return
	}
	if len(req.Text) > guiDesktopClipboardMaxBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "input text exceeds 30 KiB limit"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := client.SendEvent(ctx, target, protocol.EventDesktopInput, toGUIWireDesktopInput(req, sessionID)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *appState) handleDesktopWS(w http.ResponseWriter, r *http.Request, accept func(http.ResponseWriter, *http.Request) (*websocket.Conn, error)) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if r.Header.Get("Origin") == "" || !isSameOrigin(r, s.listenPort) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	target, sessionID := s.desktopBridge.resolveTargetAndSession(
		strings.TrimSpace(r.URL.Query().Get("target")),
		strings.TrimSpace(r.URL.Query().Get("session_id")),
	)
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	conn, err := accept(w, r)
	if err != nil {
		return
	}
	conn.SetReadLimit(1 << 20)

	ctx, cancel := context.WithCancel(r.Context())
	wsID := uuid.NewString()[:8]
	s.desktopBridge.registerWS(wsID, target, sessionID, cancel)

	var srcMu sync.Mutex
	var lastFrameSrc string

	type tcpStreamDialer interface {
		DialTCP(ctx context.Context, dstNodeID, addr string) (io.ReadWriteCloser, error)
	}

	var binStream *mesh.DesktopBinaryStreamClient
	if target != "" && sessionID != "" {
		if dialer, ok := client.(tcpStreamDialer); ok {
			if bs, berr := mesh.OpenDesktopBinaryStream(ctx, dialer.DialTCP, target, sessionID); berr == nil {
				binStream = bs
			}
		}
	}

	var wg sync.WaitGroup
	var queue *guiWSFrameQueue
	var unsub func()

	if binStream != nil {
		binCh := make(chan []byte, 4)
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer close(binCh)
			waitingKey := false
			for {
				raw, isKey, rerr := binStream.ReadFrame()
				if rerr != nil {
					cancel()
					return
				}
				if waitingKey && !isKey {
					continue
				}
				select {
				case binCh <- raw:
					if isKey {
						waitingKey = false
					}
				default:
					for {
						select {
						case <-binCh:
						default:
							goto drainedGUI
						}
					}
				drainedGUI:
					if isKey {
						select {
						case binCh <- raw:
							waitingKey = false
						default:
						}
					} else {
						waitingKey = true
						binStream.RequestKeyframe()
					}
				}
			}
		}()
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case frame, ok := <-binCh:
					if !ok {
						return
					}
					wCtx, wCancel := context.WithTimeout(ctx, guiDesktopWSWriteTimeout)
					wErr := conn.Write(wCtx, websocket.MessageBinary, frame)
					wCancel()
					if wErr != nil {
						cancel()
						return
					}
				}
			}
		}()
	} else {
		queue = newGUIWSFrameQueue(guiDesktopWSFrameQueueMax)
		unsub = client.SubscribeEvents("desktop-ws:"+wsID, func(pkt mesh.Packet) {
			if pkt.Envelope.Method != protocol.EventDesktopFrame {
				return
			}
			var ev guiWireDesktopFrameEvent
			if json.Unmarshal(pkt.Envelope.Params, &ev) != nil {
				return
			}
			if sessionID != "" && ev.SessionID != sessionID {
				return
			}
			if ev.DataBase64 == "" {
				return
			}
			if ev.Format == "" {
				ev.Format = "jpeg"
			}
			if pkt.Src != "" {
				srcMu.Lock()
				lastFrameSrc = pkt.Src
				srcMu.Unlock()
			}
			rawJSON, merr := json.Marshal(ev)
			if merr != nil {
				return
			}
			queue.push(rawJSON)
		})

		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				frame, ok := queue.pop(ctx)
				if !ok {
					return
				}
				wCtx, wCancel := context.WithTimeout(ctx, guiDesktopWSWriteTimeout)
				wErr := conn.Write(wCtx, websocket.MessageText, frame)
				wCancel()
				if wErr != nil {
					cancel()
					return
				}
			}
		}()
	}

	defer func() {
		cancel()
		if binStream != nil {
			_ = binStream.Close()
		}
		if queue != nil {
			queue.close()
		}
		if unsub != nil {
			unsub()
		}
		s.desktopBridge.unregisterWS(wsID)
		_ = conn.CloseNow()
		wg.Wait()
	}()

	for {
		_, msg, rerr := conn.Read(ctx)
		if rerr != nil {
			return
		}
		var ev guiDesktopInputPayload
		if json.Unmarshal(msg, &ev) != nil {
			continue
		}
		kind := strings.TrimSpace(ev.Kind)
		if kind == "" || len(ev.Text) > guiDesktopClipboardMaxBytes {
			continue
		}
		if kind == "request_keyframe" {
			if binStream != nil {
				binStream.RequestKeyframe()
			}
			continue
		}
		evTarget := strings.TrimSpace(ev.Target)
		evSID := strings.TrimSpace(ev.SessionID)
		if evTarget == "" || evSID == "" {
			fallbackTarget, fallbackSID := s.desktopBridge.resolveTargetAndSession(target, sessionID)
			if evTarget == "" {
				evTarget = fallbackTarget
			}
			if evTarget == "" {
				srcMu.Lock()
				evTarget = lastFrameSrc
				srcMu.Unlock()
			}
			if evSID == "" {
				evSID = fallbackSID
			}
		}
		if evTarget == "" {
			continue
		}
		c := s.activeDesktopClient()
		if c == nil {
			continue
		}
		sendCtx, sendCancel := context.WithTimeout(ctx, 3*time.Second)
		_ = c.SendEvent(sendCtx, evTarget, protocol.EventDesktopInput, toGUIWireDesktopInput(ev, evSID))
		sendCancel()
	}
}

func (s *appState) handleDesktopClipboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Op     string `json:"op"`
		Text   string `json:"text"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	op := strings.ToLower(strings.TrimSpace(req.Op))
	if op != "get" && op != "set" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "op must be get or set"})
		return
	}
	if len(req.Text) > guiDesktopClipboardMaxBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "clipboard text exceeds 30 KiB limit"})
		return
	}
	text := req.Text
	if op == "get" {
		text = ""
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var out guiWireDesktopClipboardResponse
	via, err := client.Call(ctx, target, guiMethodDesktopClipboard, guiWireDesktopClipboardRequest{
		Op:   op,
		Text: text,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   out.OK,
		"text": out.Text,
		"via":  via,
	})
}

func (s *appState) handleDesktopAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target  string `json:"target"`
		Action  string `json:"action"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "action is required"})
		return
	}
	if (action == "reboot" || action == "shutdown") && !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "reboot and shutdown require confirm=true"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var out guiWireDesktopActionResponse
	via, err := client.Call(ctx, target, guiMethodDesktopAction, guiWireDesktopActionRequest{
		Action:  action,
		Confirm: req.Confirm,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      out.OK,
		"message": out.Message,
		"via":     via,
	})
}

func (s *appState) handleDesktopPermissionsRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		OpenSettings bool `json:"open_settings"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, true) {
		return
	}
	st := desktop.RequestPlatformPermissions(req.OpenSettings)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"desktop_permissions": st,
	})
}

func (s *appState) handleFilesList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Path   string `json:"path"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var out protocol.FileListResponse
	via, err := client.Call(ctx, target, protocol.MethodFileList, protocol.FileListRequest{
		Path: req.Path,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	entries := out.Entries
	if entries == nil {
		entries = []protocol.FileEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":    out.Path,
		"entries": entries,
		"via":     via,
	})
}

func (s *appState) handleFilesRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target   string `json:"target"`
		Path     string `json:"path"`
		MaxBytes int    `json:"max_bytes,omitempty"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "path is required"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	// Prefer high-speed Binary Data V1 stream (__aether_fileread__), auto-fallback to RPC for older peers.
	s.mu.Lock()
	node := s.node
	hasOverride := s.desktopClientOverride != nil
	s.mu.Unlock()
	if node != nil && !hasOverride {
		maxB := int64(req.MaxBytes)
		if maxB <= 0 {
			maxB = 16 << 20
		}
		raw, fileSize, truncated, serr := node.StreamReadFile(ctx, target, req.Path, maxB)
		if serr == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"path":           req.Path,
				"size":           fileSize,
				"truncated":      truncated,
				"content_base64": base64.StdEncoding.EncodeToString(raw),
				"via":            []string{"stream-v1"},
			})
			return
		}
		if !mesh.IsStreamFileUnsupportedErr(serr) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": serr.Error()})
			return
		}
	}

	var out protocol.FileReadResponse
	via, err := client.Call(ctx, target, protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     req.Path,
		MaxBytes: req.MaxBytes,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":           out.Path,
		"size":           out.Size,
		"truncated":      out.Truncated,
		"content_base64": out.ContentBase64,
		"via":            via,
	})
}

func (s *appState) handleFilesWrite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target        string `json:"target"`
		Path          string `json:"path"`
		ContentBase64 string `json:"content_base64"`
		DataB64       string `json:"data_b64"`
		CreateDirs    bool   `json:"create_dirs,omitempty"`
		Append        bool   `json:"append,omitempty"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopWriteBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	if target == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target is required"})
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "path is required"})
		return
	}
	b64 := strings.TrimSpace(req.ContentBase64)
	if b64 == "" {
		b64 = strings.TrimSpace(req.DataB64)
	}
	maxEncodedLen := base64.StdEncoding.EncodedLen(guiDesktopFileWriteMaxBytes)
	if len(b64) > maxEncodedLen {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "file write payload exceeds 16 MiB limit"})
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid base64 content: " + err.Error()})
		return
	}
	if len(raw) > guiDesktopFileWriteMaxBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "file write payload exceeds 16 MiB limit"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	// Prefer high-speed Binary Data V1 stream (__aether_filewrite__) for full-file writes.
	s.mu.Lock()
	node := s.node
	hasOverride := s.desktopClientOverride != nil
	s.mu.Unlock()
	if node != nil && !hasOverride && !req.Append && len(raw) > 0 {
		if serr := node.StreamWriteFile(ctx, target, req.Path, raw, nil); serr == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":            true,
				"path":          req.Path,
				"written":       len(raw),
				"bytes_written": len(raw),
				"via":           []string{"stream-v1"},
			})
			return
		} else if !mesh.IsStreamFileUnsupportedErr(serr) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": serr.Error()})
			return
		}
	}

	var out protocol.FileWriteResponse
	via, err := client.Call(ctx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          req.Path,
		ContentBase64: b64,
		CreateDirs:    req.CreateDirs,
		Append:        req.Append,
	}, &out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"path":          out.Path,
		"written":       out.BytesWritten,
		"bytes_written": out.BytesWritten,
		"via":           via,
	})
}

func (s *appState) handleFilesUploadStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	const maxUpload = 256 << 20
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+2*1024*1024)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "parse upload failed: " + err.Error()})
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	target := strings.TrimSpace(r.FormValue("target"))
	remotePath := strings.TrimSpace(r.FormValue("path"))
	if target == "" || remotePath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target and path are required"})
		return
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "file field required: " + err.Error()})
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxUpload+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read upload failed: " + err.Error()})
		return
	}
	if int64(len(raw)) > maxUpload {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 256 MiB limit"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}
	s.mu.Lock()
	node := s.node
	hasOverride := s.desktopClientOverride != nil
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if node != nil && !hasOverride && len(raw) > 0 {
		if serr := node.StreamWriteFile(ctx, target, remotePath, raw, nil); serr == nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok":            true,
				"path":          remotePath,
				"written":       len(raw),
				"bytes_written": len(raw),
				"via":           []string{"stream-v1"},
			})
			return
		} else if !mesh.IsStreamFileUnsupportedErr(serr) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": serr.Error()})
			return
		}
	}
	const chunkSz = 256 * 1024
	for off := 0; off < len(raw) || (off == 0 && len(raw) == 0); off += chunkSz {
		end := off + chunkSz
		if end > len(raw) {
			end = len(raw)
		}
		var out protocol.FileWriteResponse
		if _, err := client.Call(ctx, target, protocol.MethodFileWrite, protocol.FileWriteRequest{
			Path:          remotePath,
			ContentBase64: base64.StdEncoding.EncodeToString(raw[off:end]),
			CreateDirs:    off == 0,
			Append:        off > 0,
		}, &out); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if len(raw) == 0 {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"path":          remotePath,
		"written":       len(raw),
		"bytes_written": len(raw),
		"via":           []string{"rpc-fallback"},
	})
}

func (s *appState) handleFilesDownloadStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Target string `json:"target"`
		Path   string `json:"path"`
	}
	if !decodeGUIJSONBody(w, r, guiDesktopSmallBodyMaxBytes, &req, false) {
		return
	}
	target := strings.TrimSpace(req.Target)
	remotePath := strings.TrimSpace(req.Path)
	if target == "" || remotePath == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "target and path are required"})
		return
	}
	client := s.activeDesktopClient()
	if client == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Mesh 未连接"})
		return
	}
	s.mu.Lock()
	node := s.node
	hasOverride := s.desktopClientOverride != nil
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	var serr error
	headerWritten := false
	if node != nil && !hasOverride {
		_, _, serr = node.StreamReadFileToWriter(ctx, target, remotePath, 256<<20, w, func(sendBytes, fileSize int64, truncated bool) {
			headerWritten = true
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Aether-File-Size", fmt.Sprintf("%d", fileSize))
			if truncated {
				w.Header().Set("X-Aether-Truncated", "1")
			}
			if sendBytes >= 0 {
				w.Header().Set("Content-Length", fmt.Sprintf("%d", sendBytes))
			}
			w.WriteHeader(http.StatusOK)
		})
		if serr == nil || headerWritten {
			return
		}
	}
	if node == nil || hasOverride || mesh.IsStreamFileUnsupportedErr(serr) {
		var out protocol.FileReadResponse
		if _, err := client.Call(ctx, target, protocol.MethodFileRead, protocol.FileReadRequest{
			Path:     remotePath,
			MaxBytes: 16 << 20,
		}, &out); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		raw, err := base64.StdEncoding.DecodeString(out.ContentBase64)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Aether-File-Size", fmt.Sprintf("%d", out.Size))
		if out.Truncated {
			w.Header().Set("X-Aether-Truncated", "1")
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(raw)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": serr.Error()})
}
