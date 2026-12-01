package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
)

//go:embed web/*
var mobileWebFS embed.FS

type mobileContact struct {
	AccountID string `json:"account_id"`
	Alias     string `json:"alias,omitempty"`
	Scope     string `json:"scope"`
	AddedAt   string `json:"added_at"`
}

type mobileServer struct {
	mu           sync.Mutex
	dataDir      string
	sessionToken string
	account      *mesh.SessionAccount
	contacts     []mobileContact
	node         *mesh.Node
	nodeCancel   context.CancelFunc
	statusText   string
}

func generateMobileToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func installAndroidDNSFallback(dnsListRaw string) {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil && strings.TrimSpace(dnsListRaw) == "" {
		return
	}
	var servers []string
	seen := make(map[string]struct{})
	addDNS := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(strings.Trim(s, "[]"), "53")
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			servers = append(servers, s)
		}
	}
	for _, part := range strings.Split(dnsListRaw, ",") {
		addDNS(part)
	}
	addDNS("223.5.5.5:53")
	addDNS("1.1.1.1:53")
	addDNS("8.8.8.8:53")

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, srv := range servers {
				c, err := dialer.DialContext(ctx, network, srv)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			if lastErr == nil {
				lastErr = errors.New("no dns server reachable")
			}
			return nil, lastErr
		},
	}
	log.Printf("[mobile] pure-Go DNS resolver active (servers=%v)", servers)
}

func newMobileServer(dataDir, token string) *mobileServer {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = filepath.Join(config.DefaultConfigDir(), "mobile")
	}
	_ = os.MkdirAll(dataDir, 0o700)
	if strings.TrimSpace(token) == "" {
		token = generateMobileToken()
	}
	s := &mobileServer{
		dataDir:      dataDir,
		sessionToken: token,
		statusText:   "未登录 — 请新建账号 ID 或导入助记词",
	}
	s.loadContactsLocked()
	if acc, err := mesh.LoadSessionAccount(s.accountPath()); err == nil {
		s.account = acc
		s.statusText = "正在恢复账号并接入去中心化 Mesh..."
	}
	return s
}

func (s *mobileServer) accountPath() string {
	return filepath.Join(s.dataDir, mesh.SessionAccountFileName)
}

func (s *mobileServer) contactsPath() string {
	return filepath.Join(s.dataDir, "contacts.json")
}

func (s *mobileServer) loadContactsLocked() {
	raw, err := os.ReadFile(s.contactsPath())
	if err != nil {
		return
	}
	var list []mobileContact
	if json.Unmarshal(raw, &list) == nil {
		s.contacts = list
	}
}

func (s *mobileServer) saveContactsLocked() error {
	raw, err := json.MarshalIndent(s.contacts, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.contactsPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.contactsPath())
}

func (s *mobileServer) stopNodeLocked() {
	if s.nodeCancel != nil {
		s.nodeCancel()
		s.nodeCancel = nil
	}
	if s.node != nil {
		_ = s.node.Close()
		s.node = nil
	}
}

func (s *mobileServer) startMeshForAccount(acc *mesh.SessionAccount) error {
	if acc == nil {
		return errors.New("nil account")
	}
	s.mu.Lock()
	s.stopNodeLocked()
	trusted := make(map[string]string, len(s.contacts))
	for _, c := range s.contacts {
		if strings.TrimSpace(c.AccountID) != "" {
			sc := c.Scope
			if sc == "" {
				sc = "chat"
			}
			trusted[c.AccountID] = sc
		}
	}
	displayName := strings.TrimSpace(acc.DisplayName)
	if displayName == "" {
		displayName = "mobile-" + acc.AccountID[2:8]
	}
	s.statusText = "正在接入去中心化 Mesh..."
	s.mu.Unlock()

	urls := append([]string(nil), config.DefaultSignalURLs...)
	urls = config.EnsureLANSignal(urls)

	ctx, cancel := context.WithCancel(context.Background())
	node := mesh.NewNode(mesh.Config{
		NodeID:           displayName,
		Identity:         acc.Identity,
		UserKey:          acc.MeshUserKey,
		TrustedKeys:      trusted,
		PrivateOnly:      true,
		Room:             config.DefaultGlobalMeshRoom,
		Token:            config.DefaultGlobalMeshToken,
		SignalURLs:       urls,
		CanRelay:         false,
		TransportMode:    "auto",
		DirectListenAddr: ":0",
	}, p2p.ICEOptions{})

	s.mu.Lock()
	s.node = node
	s.nodeCancel = cancel
	s.mu.Unlock()

	go func() {
		if err := node.Start(ctx); err != nil {
			cancel()
			s.mu.Lock()
			if s.node == node {
				s.node = nil
				s.nodeCancel = nil
				s.statusText = fmt.Sprintf("连接失败：%v", err)
			}
			s.mu.Unlock()
			return
		}
		s.mu.Lock()
		if s.node == node {
			s.statusText = fmt.Sprintf("已加密在线 · %s", node.NodeID())
		}
		s.mu.Unlock()
	}()
	return nil
}

func (s *mobileServer) validToken(r *http.Request) bool {
	tok := r.Header.Get("X-Aether-Token")
	if tok == "" {
		if c, err := r.Cookie("aether_mobile_token"); err == nil {
			tok = c.Value
		}
	}
	return tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.sessionToken)) == 1
}

func writeMobileJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func isLoopbackAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *mobileServer) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeMobileJSON(w, 200, map[string]any{"ok": true, "os": runtime.GOOS, "arch": runtime.GOARCH})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		b, err := mobileWebFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "missing mobile ui", 500)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "aether_mobile_token",
			Value:    s.sessionToken,
			Path:     "/",
			SameSite: http.SameSiteStrictMode,
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(b)
	})

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		acc := s.account
		node := s.node
		contacts := append([]mobileContact(nil), s.contacts...)
		status := s.statusText
		s.mu.Unlock()

		resp := map[string]any{
			"has_account": acc != nil,
			"connected":   node != nil,
			"status":      status,
			"contacts":    contacts,
			"peers":       []mesh.PeerInfo{},
			"chats":       []protocol.ChatMessage{},
		}
		if acc != nil {
			resp["account_id"] = acc.AccountID
			resp["display_name"] = acc.DisplayName
			resp["created_at"] = acc.CreatedAt.Format(time.RFC3339)
		}
		if node != nil {
			resp["node_id"] = node.NodeID()
			resp["route_id"] = node.RouteID()
			resp["virtual_ip"] = node.VirtualIP()
			resp["peers"] = node.Peers()
			resp["chats"] = node.ChatHistory()
		}
		writeMobileJSON(w, 200, resp)
	})

	mux.HandleFunc("/api/account/preview-mnemonic", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Mnemonic string `json:"mnemonic"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		acc, err := mesh.SessionAccountFromMnemonic(req.Mnemonic, "")
		if err != nil {
			writeMobileJSON(w, 200, map[string]any{"valid": false, "error": err.Error()})
			return
		}
		id := acc.AccountID
		acc.Wipe()
		writeMobileJSON(w, 200, map[string]any{"valid": true, "account_id": id})
	})

	mux.HandleFunc("/api/account/create", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DisplayName string `json:"display_name"`
			Connect     *bool  `json:"connect"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = "AetherPhone"
		}
		acc, err := mesh.GenerateSessionAccount(name)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		if err := mesh.SaveSessionAccount(s.accountPath(), acc); err != nil {
			acc.Wipe()
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		if s.account != nil {
			s.account.Wipe()
		}
		s.account = acc
		s.mu.Unlock()

		shouldConnect := req.Connect == nil || *req.Connect
		if shouldConnect {
			_ = s.startMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{
			"ok":           true,
			"account_id":   acc.AccountID,
			"mnemonic":     acc.Mnemonic,
			"display_name": acc.DisplayName,
		})
	})

	mux.HandleFunc("/api/account/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Mnemonic    string `json:"mnemonic"`
			DisplayName string `json:"display_name"`
			Connect     *bool  `json:"connect"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			name = "AetherPhone"
		}
		acc, err := mesh.SessionAccountFromMnemonic(req.Mnemonic, name)
		if err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if err := mesh.SaveSessionAccount(s.accountPath(), acc); err != nil {
			acc.Wipe()
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		if s.account != nil {
			s.account.Wipe()
		}
		s.account = acc
		s.mu.Unlock()

		shouldConnect := req.Connect == nil || *req.Connect
		if shouldConnect {
			_ = s.startMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{
			"ok":           true,
			"account_id":   acc.AccountID,
			"display_name": acc.DisplayName,
		})
	})

	mux.HandleFunc("/api/account/mnemonic", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		acc := s.account
		s.mu.Unlock()
		if acc == nil {
			writeMobileJSON(w, 404, map[string]any{"error": "尚未创建账号 ID"})
			return
		}
		writeMobileJSON(w, 200, map[string]any{
			"account_id": acc.AccountID,
			"mnemonic":   acc.Mnemonic,
		})
	})

	mux.HandleFunc("/api/account/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			DisplayName string `json:"display_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		name := strings.TrimSpace(req.DisplayName)
		if name == "" {
			writeMobileJSON(w, 400, map[string]any{"error": "昵称不能为空"})
			return
		}
		s.mu.Lock()
		acc := s.account
		if acc == nil {
			s.mu.Unlock()
			writeMobileJSON(w, 404, map[string]any{"error": "尚未创建账号"})
			return
		}
		acc.DisplayName = name
		err := mesh.SaveSessionAccount(s.accountPath(), acc)
		s.mu.Unlock()
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		_ = s.startMeshForAccount(acc)
		writeMobileJSON(w, 200, map[string]any{"ok": true, "display_name": name})
	})

	mux.HandleFunc("/api/account/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		s.mu.Lock()
		s.stopNodeLocked()
		if s.account != nil {
			s.account.Wipe()
			s.account = nil
		}
		s.contacts = nil
		s.statusText = "已退出账号"
		_ = os.Remove(s.accountPath())
		_ = os.Remove(s.contactsPath())
		s.mu.Unlock()
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/contacts/add", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			AccountID string `json:"account_id"`
			Alias     string `json:"alias"`
			Scope     string `json:"scope"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		rawID := strings.TrimSpace(req.AccountID)
		pub, err := mesh.ParseIdentityPublicKey(rawID)
		if err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": "无效的账号 ID（需为 66 位 05... 十六进制 ID 或 aepk-... 公钥）"})
			return
		}
		canonicalID := mesh.EncodeSessionAccountID(pub)
		scope := strings.ToLower(strings.TrimSpace(req.Scope))
		if scope != "all" && scope != "tcp" && scope != "chat" {
			scope = "chat"
		}
		alias := strings.TrimSpace(req.Alias)
		if alias == "" {
			alias = canonicalID[:10] + "..." + canonicalID[len(canonicalID)-6:]
		}

		s.mu.Lock()
		if s.account != nil && strings.EqualFold(s.account.AccountID, canonicalID) {
			s.mu.Unlock()
			writeMobileJSON(w, 400, map[string]any{"error": "不能添加自己的账号 ID"})
			return
		}
		updated := false
		for i := range s.contacts {
			if strings.EqualFold(s.contacts[i].AccountID, canonicalID) {
				s.contacts[i].Alias = alias
				s.contacts[i].Scope = scope
				updated = true
				break
			}
		}
		if !updated {
			s.contacts = append(s.contacts, mobileContact{
				AccountID: canonicalID,
				Alias:     alias,
				Scope:     scope,
				AddedAt:   time.Now().UTC().Format(time.RFC3339),
			})
		}
		_ = s.saveContactsLocked()
		node := s.node
		s.mu.Unlock()

		if node != nil {
			if err := node.AddTrustedKey(canonicalID, scope); err != nil {
				writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
				return
			}
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true, "account_id": canonicalID, "alias": alias, "scope": scope})
	})

	mux.HandleFunc("/api/contacts/remove", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			AccountID string `json:"account_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		target := strings.ToLower(strings.TrimSpace(req.AccountID))
		s.mu.Lock()
		kept := s.contacts[:0]
		for _, c := range s.contacts {
			if strings.ToLower(c.AccountID) != target {
				kept = append(kept, c)
			}
		}
		s.contacts = kept
		_ = s.saveContactsLocked()
		acc := s.account
		s.mu.Unlock()
		if acc != nil {
			_ = s.startMeshForAccount(acc)
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/chat/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		msg, via, err := node.SendChat(ctx, strings.TrimSpace(req.Target), req.Text)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"ok": true, "message": msg, "via": via})
	})

	mux.HandleFunc("/api/sysinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target string `json:"target"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		var out protocol.SysInfoResponse
		via, err := node.Call(ctx, strings.TrimSpace(req.Target), protocol.MethodSysInfo, nil, &out)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"sysinfo": out, "via": via})
	})

	mux.HandleFunc("/api/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeMobileJSON(w, 405, map[string]any{"error": "method not allowed"})
			return
		}
		var req struct {
			Target  string `json:"target"`
			Command string `json:"command"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeMobileJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		s.mu.Lock()
		node := s.node
		s.mu.Unlock()
		if node == nil {
			writeMobileJSON(w, 400, map[string]any{"error": "Mesh 尚未连接"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		var out protocol.ExecResponse
		via, err := node.Call(ctx, strings.TrimSpace(req.Target), protocol.MethodExec, protocol.ExecRequest{
			Command:    req.Command,
			TimeoutSec: 25,
		}, &out)
		if err != nil {
			writeMobileJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeMobileJSON(w, 200, map[string]any{"result": out, "via": via})
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !isLoopbackAddr(r.RemoteAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !s.validToken(r) {
			writeMobileJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18089", "loopback HTTP listen address for mobile WebView")
	dataDir := flag.String("data-dir", "", "persistent directory for Session account and contacts")
	dnsServers := flag.String("dns", "", "comma-separated DNS servers for Android pure-Go resolver")
	token := flag.String("token", "", "optional session auth token")
	flag.Parse()

	installAndroidDNSFallback(*dnsServers)
	srv := newMobileServer(*dataDir, *token)
	if srv.account != nil {
		_ = srv.startMeshForAccount(srv.account)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("[mobile] listen %s failed: %v", *listenAddr, err)
	}
	log.Printf("[mobile] AetherMesh mobile engine listening on http://%s (data=%s)", ln.Addr().String(), srv.dataDir)
	if err := http.Serve(ln, srv.handler()); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[mobile] server error: %v", err)
	}
}
