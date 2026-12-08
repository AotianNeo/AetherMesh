package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aethermesh/internal/webui"
	"github.com/coder/websocket"
)

type frontendShell struct {
	backendAddr  string
	sessionToken string
	listenPort   string
	execPath     string
	buildHash    string
	httpClient   *http.Client

	tokMu      sync.Mutex
	backendTok string
}

func newFrontendShell(backendAddr string) *frontendShell {
	var rb [32]byte
	_, _ = rand.Read(rb[:])
	exe, _ := os.Executable()
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	hash, _ := computeFileSHA256(exe)
	return &frontendShell{
		backendAddr:  strings.TrimSpace(backendAddr),
		sessionToken: hex.EncodeToString(rb[:]),
		execPath:     exe,
		buildHash:    hash,
		httpClient:   &http.Client{Timeout: 6 * time.Minute},
	}
}

func (f *frontendShell) fetchBackendToken(ctx context.Context, forceRefresh bool) (string, error) {
	f.tokMu.Lock()
	if !forceRefresh && f.backendTok != "" {
		tok := f.backendTok
		f.tokMu.Unlock()
		return tok, nil
	}
	f.tokMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+f.backendAddr+"/", nil)
	if err != nil {
		return "", err
	}
	resp, err := f.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	var tok string
	for _, c := range resp.Cookies() {
		if c.Name == "aether_token" && c.Value != "" {
			tok = c.Value
			break
		}
	}
	if tok == "" {
		return "", fmt.Errorf("backend did not issue session token")
	}

	f.tokMu.Lock()
	f.backendTok = tok
	f.tokMu.Unlock()
	return tok, nil
}

func (f *frontendShell) forwardAPI(w http.ResponseWriter, r *http.Request) {
	maxBody := int64(32 << 20)
	if r.URL.Path == "/api/files/upload" {
		maxBody = (256 << 20) + (4 << 20)
	} else if r.URL.Path == "/api/peer/update/start" {
		maxBody = (128 << 20) + (4 << 20)
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "failed to read request body"})
		return
	}
	if int64(len(bodyBytes)) > maxBody {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body exceeds size limit"})
		return
	}

	targetURL := "http://" + f.backendAddr + r.URL.RequestURI()
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := f.fetchBackendToken(r.Context(), attempt > 0)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "backend unreachable: " + err.Error()})
			return
		}

		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bytes.NewReader(bodyBytes))
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		req.Header.Set("X-Aether-Token", tok)
		req.Header.Set("Origin", "http://"+f.backendAddr)
		req.AddCookie(&http.Cookie{Name: "aether_token", Value: tok})

		resp, err := f.httpClient.Do(req)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "backend request failed: " + err.Error()})
			return
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}

		for k, vals := range resp.Header {
			lk := strings.ToLower(k)
			if lk == "content-length" || lk == "transfer-encoding" || lk == "connection" || lk == "set-cookie" {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		_ = resp.Body.Close()
		return
	}
}

func (f *frontendShell) forwardWS(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") == "" || !isSameOrigin(r, f.listenPort) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}

	tok, err := f.fetchBackendToken(r.Context(), false)
	if err != nil {
		http.Error(w, "backend unreachable", http.StatusBadGateway)
		return
	}

	q := r.URL.Query()
	q.Set("token", tok)
	backendWSURL := "ws://" + f.backendAddr + r.URL.Path + "?" + q.Encode()

	dialHdr := http.Header{}
	dialHdr.Set("Origin", "http://"+f.backendAddr)
	backendConn, resp, err := websocket.Dial(r.Context(), backendWSURL, &websocket.DialOptions{
		HTTPHeader: dialHdr,
	})
	if err != nil && resp != nil && resp.StatusCode == http.StatusUnauthorized {
		if tok, err = f.fetchBackendToken(r.Context(), true); err == nil {
			q.Set("token", tok)
			backendWSURL = "ws://" + f.backendAddr + r.URL.Path + "?" + q.Encode()
			backendConn, _, err = websocket.Dial(r.Context(), backendWSURL, &websocket.DialOptions{
				HTTPHeader: dialHdr,
			})
		}
	}
	if err != nil {
		http.Error(w, "backend websocket dial failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = backendConn.CloseNow() }()

	clientConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin verified above via isSameOrigin
	})
	if err != nil {
		return
	}
	defer func() { _ = clientConn.CloseNow() }()

	clientConn.SetReadLimit(8 << 20)
	backendConn.SetReadLimit(8 << 20)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	relay := func(dst, src *websocket.Conn) {
		defer cancel()
		for {
			typ, data, rerr := src.Read(ctx)
			if rerr != nil {
				return
			}
			if werr := dst.Write(ctx, typ, data); werr != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		relay(backendConn, clientConn)
		_ = backendConn.CloseNow()
		_ = clientConn.CloseNow()
	}()
	relay(clientConn, backendConn)
	cancel()
	_ = backendConn.CloseNow()
	_ = clientConn.CloseNow()
	wg.Wait()
}

func (f *frontendShell) routes() http.Handler {
	mux := http.NewServeMux()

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

	mux.HandleFunc("/api/state", f.forwardState)
	mux.HandleFunc("/api/session/mnemonic", f.handleSessionMnemonic)
	mux.HandleFunc("/api/service/upgrade", f.handleServiceUpgrade)
	mux.HandleFunc("/api/service/install", f.handleServiceInstall)
	mux.HandleFunc("/api/service/uninstall", f.handleServiceUninstall)
	mux.HandleFunc("/api/pty/ws", f.forwardWS)
	mux.HandleFunc("/api/desktop/ws", f.forwardWS)
	mux.HandleFunc("/api/", f.forwardAPI)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			setDesktopSessionCookie(w, f.sessionToken)
		}
		if !webui.ServeAsset(w, r) {
			http.NotFound(w, r)
			return
		}
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", guiContentSecurityPolicy)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !isLoopbackRemoteAddr(r.RemoteAddr) {
			http.Error(w, "forbidden remote address", http.StatusForbidden)
			return
		}
		if !isAllowedHost(r.Host, f.listenPort) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Header.Get("Origin") != "" && !isSameOrigin(r, f.listenPort) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
				return
			}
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
				if subtle.ConstantTimeCompare([]byte(tok), []byte(f.sessionToken)) != 1 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			} else if r.Method == http.MethodGet || r.Method == http.MethodHead {
				tok := r.Header.Get("X-Aether-Token")
				if tok == "" {
					if c, err := r.Cookie("aether_token"); err == nil {
						tok = c.Value
					}
				}
				if subtle.ConstantTimeCompare([]byte(tok), []byte(f.sessionToken)) != 1 {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
					return
				}
			} else {
				tok := r.Header.Get("X-Aether-Token")
				if subtle.ConstantTimeCompare([]byte(tok), []byte(f.sessionToken)) != 1 {
					writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
					return
				}
				if r.Method == http.MethodPost {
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

// startFrontendShell starts a normal-privilege frontend UI server that serves
// local web/* assets and forwards /api/* calls to the privileged backend.
func (f *frontendShell) forwardState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := f.fetchBackendToken(r.Context(), attempt > 0)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "backend unreachable: " + err.Error()})
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+f.backendAddr+"/api/state", nil)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		req.Header.Set("X-Aether-Token", tok)
		req.Header.Set("Origin", "http://"+f.backendAddr)
		req.AddCookie(&http.Cookie{Name: "aether_token", Value: tok})

		resp, err := f.httpClient.Do(req)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "backend request failed: " + err.Error()})
			return
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}
		body, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr != nil || resp.StatusCode != http.StatusOK {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(body)
			return
		}
		var payload map[string]any
		if json.Unmarshal(body, &payload) != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}
		payload["ui_profile"] = "desktop"
		payload["ui_capabilities"] = desktopUICapabilities()
		backendHash, _ := payload["backend_build_hash"].(string)
		payload["frontend_build_hash"] = f.buildHash
		upgradeNeeded := false
		if rawVer, hasVer := payload["daemon_feature_version"].(float64); hasVer {
			upgradeNeeded = int(rawVer) < currentDaemonFeatureVersion
		} else {
			upgradeNeeded = (f.buildHash != "" && backendHash != f.buildHash)
		}
		payload["backend_upgrade_needed"] = upgradeNeeded
		if hasMnem, _ := payload["has_session_mnemonic"].(bool); !hasMnem {
			if acc, err := resolveDesktopSessionAccount(loadGUIConfig()); err == nil {
				payload["has_session_mnemonic"] = true
				if sid, _ := payload["session_id"].(string); strings.TrimSpace(sid) == "" {
					payload["session_id"] = acc.AccountID
				}
				acc.Wipe()
			}
		}
		writeJSON(w, http.StatusOK, payload)
		return
	}
}

func (f *frontendShell) handleSessionMnemonic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := f.fetchBackendToken(r.Context(), attempt > 0)
		if err != nil {
			break
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://"+f.backendAddr+"/api/session/mnemonic", nil)
		if err != nil {
			break
		}
		req.Header.Set("X-Aether-Token", tok)
		req.Header.Set("Origin", "http://"+f.backendAddr)
		req.AddCookie(&http.Cookie{Name: "aether_token", Value: tok})
		resp, err := f.httpClient.Do(req)
		if err != nil {
			break
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}
		body, rerr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if rerr == nil && resp.StatusCode == http.StatusOK {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}
		break
	}
	acc, err := resolveDesktopSessionAccount(loadGUIConfig())
	if err != nil {
		writeJSON(w, 404, map[string]any{"error": err.Error()})
		return
	}
	defer acc.Wipe()
	writeJSON(w, 200, map[string]any{
		"account_id": acc.AccountID,
		"mnemonic":   acc.Mnemonic,
		"word_count": len(strings.Fields(acc.Mnemonic)),
	})
}

func (f *frontendShell) trySilentBackendUpgrade(ctx context.Context) (bool, string) {
	if f.execPath == "" {
		return false, "unknown executable path"
	}
	body, _ := json.Marshal(map[string]string{"source_path": f.execPath})
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := f.fetchBackendToken(ctx, attempt > 0)
		if err != nil {
			return false, err.Error()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+f.backendAddr+"/api/service/upgrade", bytes.NewReader(body))
		if err != nil {
			return false, err.Error()
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Aether-Token", tok)
		req.Header.Set("Origin", "http://"+f.backendAddr)
		req.AddCookie(&http.Cookie{Name: "aether_token", Value: tok})

		resp, err := f.httpClient.Do(req)
		if err != nil {
			return false, err.Error()
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			continue
		}
		respBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true, ""
		}
		return false, strings.TrimSpace(string(respBody))
	}
	return false, "unauthorized"
}

func (f *frontendShell) handleServiceUpgrade(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	if ok, _ := f.trySilentBackendUpgrade(r.Context()); ok {
		writeJSON(w, 200, map[string]any{"ok": true, "mode": "silent"})
		return
	}
	if f.execPath == "" {
		writeJSON(w, 500, map[string]any{"error": "cannot resolve current executable path"})
		return
	}
	if err := InstallLaunchDaemon(f.execPath, f.backendAddr, guiConfigPath()); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "mode": "elevated"})
}

func (f *frontendShell) handleServiceInstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	if f.execPath == "" {
		writeJSON(w, 500, map[string]any{"error": "cannot resolve current executable path"})
		return
	}
	if err := InstallLaunchDaemon(f.execPath, f.backendAddr, guiConfigPath()); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "mode": "elevated"})
}

func (f *frontendShell) handleServiceUninstall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	if err := UninstallLaunchDaemon(); err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func startFrontendShell(backendAddr string) (string, func() error, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	sh := newFrontendShell(backendAddr)
	if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		sh.listenPort = port
	}
	srv := &http.Server{Handler: sh.routes()}
	go func() {
		_ = srv.Serve(ln)
	}()
	return "http://" + ln.Addr().String(), srv.Close, nil
}
