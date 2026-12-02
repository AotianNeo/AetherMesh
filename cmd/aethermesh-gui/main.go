package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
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

	"github.com/coder/websocket"
	"aethermesh/internal/agent"
	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/transport"
	"aethermesh/internal/tun"
)

//go:embed web/*
var webFS embed.FS

const guiContentSecurityPolicy = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"

type guiConfig struct {
	UserKey     string   `json:"user_key"`
	NodeName    string   `json:"node_name"`
	TrustRaw    string   `json:"trust_raw"`
	SignalURLs  string   `json:"signal_urls"`
	AgentListen string   `json:"agent_listen"`
	AgentExit   string   `json:"agent_exit"`
	DisableLAN  bool     `json:"disable_lan,omitempty"`
	HideRelay   bool     `json:"hide_relay"`
	GuardPeers  []string `json:"guard_peers,omitempty"`
}

var guiConfigPathOverride string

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
	UserKey     string   `json:"user_key"`
	HasUserKey  bool     `json:"has_user_key"`
	NodeName    string   `json:"node_name"`
	TrustRaw    string   `json:"trust_raw"`
	HasTrustRaw bool     `json:"has_trust_raw"`
	SignalURLs  string   `json:"signal_urls"`
	AgentListen string   `json:"agent_listen"`
	AgentExit   string   `json:"agent_exit"`
	DisableLAN  bool     `json:"disable_lan,omitempty"`
	HideRelay   bool     `json:"hide_relay"`
	GuardPeers  []string `json:"guard_peers,omitempty"`
}

func redactGUIConfig(cfg guiConfig) redactedGUIConfig {
	out := redactedGUIConfig{
		NodeName:    cfg.NodeName,
		SignalURLs:  cfg.SignalURLs,
		AgentListen: cfg.AgentListen,
		AgentExit:   cfg.AgentExit,
		DisableLAN:  cfg.DisableLAN,
		HideRelay:   cfg.HideRelay,
		GuardPeers:  append([]string(nil), cfg.GuardPeers...),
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
	mu           sync.Mutex
	cfg          guiConfig
	sessionToken string
	listenPort   string
	uiListenAddr string
	headless     bool
	execPath     string
	buildHash    string
	httpSrv      *http.Server
	node         *mesh.Node
	nodeCancel   context.CancelFunc
	agentCancel  context.CancelFunc
	agentActive  bool
	agentListen  string
	agentExit    string
	meshTUN      *tun.MeshTUN
	tunIface     string
	ptyMgr       *ptyManager
	desktopView  *desktopViewer
	statusText   string
	nodeID       string
	routeID      string
	virtualIP    string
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
		cfg:          cfg,
		sessionToken: generateSessionToken(),
		agentListen:  cfg.AgentListen,
		agentExit:    cfg.AgentExit,
		ptyMgr:       newPTYManager(),
		desktopView:  newDesktopViewer(),
		statusText:   "未连接 — 请在设置中填写 UserKey 后连接",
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
	s.nodeCancel = nil
	s.node = nil
	s.nodeID = ""
	s.routeID = ""
	s.virtualIP = ""
	s.statusText = "已断开连接"
	s.mu.Unlock()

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
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "aether_token",
			Value:    s.sessionToken,
			Path:     "/",
			HttpOnly: false,
			SameSite: http.SameSiteStrictMode,
		})
		if s.headless {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": "backend"})
			return
		}
		b, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})

	serveAsset := func(path, ctype string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := webFS.ReadFile(path)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ctype)
			_, _ = w.Write(b)
		}
	}
	mux.HandleFunc("/xterm.css", serveAsset("web/xterm.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/xterm.min.js", serveAsset("web/xterm.min.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/xterm-addon-fit.min.js", serveAsset("web/xterm-addon-fit.min.js", "application/javascript; charset=utf-8"))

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
	mux.HandleFunc("/api/desktop/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target   string `json:"target"`
			FPS      int    `json:"fps"`
			Quality  int    `json:"quality"`
			MaxWidth int    `json:"max_width"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		resp, err := s.desktopView.Start(ctx, node, req.Target, req.FPS, req.Quality, req.MaxWidth)
		if err != nil {
			writeJSON(w, 200, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"session": resp})
	})

	mux.HandleFunc("/api/desktop/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		s.desktopView.Stop(node, req.Target)
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/desktop/ws", func(w http.ResponseWriter, r *http.Request) {
		s.desktopView.handleWS(w, r, acceptWS, func() *mesh.Node {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.node
		})
	})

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
			"connected":           node != nil,
			"status":              s.statusText,
			"node_id":             s.nodeID,
			"route_id":            s.routeID,
			"virtual_ip":          s.virtualIP,
			"tun_active":          s.meshTUN != nil,
			"tun_iface":           s.tunIface,
			"agent_active":        s.agentActive,
			"agent_listen":        s.agentListen,
			"agent_exit":          s.agentExit,
			"visiontcp_supported": transport.VisionTCPSupported(),
			"visiontcp_hint":      transport.VisionTCPPrivilegeHint(),
			"service":                getServiceStatus(),
			"backend_build_hash":     s.buildHash,
			"daemon_feature_version": currentDaemonFeatureVersion,
			"config":                 redactGUIConfig(s.cfg),
			"peers":               []mesh.PeerInfo{},
			"chats":               []protocol.ChatMessage{},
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
					if err != nil || mediaType != "application/json" {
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
	flag.Parse()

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
