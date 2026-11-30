package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type frontendShell struct {
	backendAddr  string
	sessionToken string
	listenPort   string
	httpClient   *http.Client

	tokMu      sync.Mutex
	backendTok string
}

func newFrontendShell(backendAddr string) *frontendShell {
	var rb [32]byte
	_, _ = rand.Read(rb[:])
	return &frontendShell{
		backendAddr:  strings.TrimSpace(backendAddr),
		sessionToken: hex.EncodeToString(rb[:]),
		httpClient:   &http.Client{Timeout: 60 * time.Second},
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
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 32*1024*1024))
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "failed to read request body"})
		return
	}

	targetURL := "http://" + f.backendAddr + r.URL.RequestURI()
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := f.fetchBackendToken(r.Context(), attempt > 0)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "backend unreachable: " + err.Error()})
			return
		}

		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, strings.NewReader(string(bodyBytes)))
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

	clientConn.SetReadLimit(4 << 20)
	backendConn.SetReadLimit(4 << 20)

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

	go relay(backendConn, clientConn)
	relay(clientConn, backendConn)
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

	mux.HandleFunc("/api/pty/ws", f.forwardWS)
	mux.HandleFunc("/api/desktop/ws", f.forwardWS)
	mux.HandleFunc("/api/", f.forwardAPI)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
			http.SetCookie(w, &http.Cookie{
				Name:     "aether_token",
				Value:    f.sessionToken,
				Path:     "/",
				HttpOnly: false,
				SameSite: http.SameSiteStrictMode,
			})
		}
		data, err := webFS.ReadFile("web/" + p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if ct := mime.TypeByExtension(filepath.Ext(p)); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		}
		_, _ = w.Write(data)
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
			if origin := r.Header.Get("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !isAllowedHost(u.Host, f.listenPort) {
					http.Error(w, "forbidden origin", http.StatusForbidden)
					return
				}
			}
			if r.Method == http.MethodPost {
				ct := strings.ToLower(r.Header.Get("Content-Type"))
				if !strings.HasPrefix(ct, "application/json") {
					http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
					return
				}
			}
			tok := r.Header.Get("X-Aether-Token")
			if tok == "" {
				if c, err := r.Cookie("aether_token"); err == nil {
					tok = c.Value
				}
			}
			if tok == "" && (r.URL.Path == "/api/pty/ws" || r.URL.Path == "/api/desktop/ws") {
				tok = r.URL.Query().Get("token")
			}
			if subtle.ConstantTimeCompare([]byte(tok), []byte(f.sessionToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// startFrontendShell starts a normal-privilege frontend UI server that serves
// local web/* assets and forwards /api/* calls to the privileged backend.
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
