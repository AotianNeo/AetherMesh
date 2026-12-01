//go:build !cloudflare

package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type wssAddr string

func (a wssAddr) Network() string { return "wss" }
func (a wssAddr) String() string  { return string(a) }

type wssFrameConn struct {
	conn       *websocket.Conn
	remoteAddr string
	ctx        context.Context
	cancel     context.CancelFunc
	readMu     sync.Mutex
	writeMu    sync.Mutex
	closeOnce  sync.Once
}

func (w *wssFrameConn) ReadFrame() ([]byte, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()
	_, data, err := w.conn.Read(w.ctx)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxFrameBytes {
		return nil, fmt.Errorf("wss frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	return data, nil
}

func (w *wssFrameConn) WriteFrame(data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("frame too large: %d > %d", len(data), MaxFrameBytes)
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	return w.conn.Write(ctx, websocket.MessageBinary, data)
}

func (w *wssFrameConn) LocalAddr() net.Addr   { return wssAddr("local-wss") }
func (w *wssFrameConn) RemoteAddr() net.Addr  { return wssAddr(w.remoteAddr) }
func (w *wssFrameConn) TransportName() string { return "wss" }

func (w *wssFrameConn) Close() error {
	w.closeOnce.Do(func() {
		w.cancel()
		_ = w.conn.Close(websocket.StatusNormalClosure, "")
	})
	return nil
}

func buildWSSDialURLAndClient(rawURL string) (string, string, *http.Client, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", "", nil, fmt.Errorf("parse wss url: %w", err)
	}
	q := u.Query()
	edgeIP := strings.TrimSpace(q.Get("edge_ip"))
	q.Del("edge_ip")
	u.RawQuery = q.Encode()

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "wss") || strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}

	var httpClient *http.Client
	remoteDisplay := net.JoinHostPort(host, port)
	if edgeIP != "" {
		dialTarget := net.JoinHostPort(edgeIP, port)
		remoteDisplay = dialTarget + " (sni=" + host + ")"
		tr := http.DefaultTransport.(*http.Transport).Clone()
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, dialTarget)
		}
		if strings.EqualFold(u.Scheme, "wss") {
			tr.TLSClientConfig = &tls.Config{ServerName: host}
		}
		httpClient = &http.Client{Transport: tr}
	}
	return u.String(), remoteDisplay, httpClient, nil
}

// DialWSS dials a Cloudflare Worker or HTTPS/WSS Mesh endpoint (supporting optional ?edge_ip=...
// for anti-DNS-poisoning edge routing with preserved TLS SNI) and performs RouteID authentication.
func DialWSS(ctx context.Context, wssURL string, opts DialOptions) (FrameConn, string, error) {
	dialURL, remoteDisplay, httpClient, err := buildWSSDialURLAndClient(wssURL)
	if err != nil {
		return nil, "", err
	}
	hdr := http.Header{}
	hdr.Set("User-Agent", "ws/8.18.0")
	conn, _, err := websocket.Dial(ctx, dialURL, &websocket.DialOptions{
		HTTPHeader: hdr,
		HTTPClient: httpClient,
	})
	if err != nil {
		return nil, "", fmt.Errorf("dial wss %s: %w", dialURL, err)
	}
	conn.SetReadLimit(MaxFrameBytes)

	wctx, cancel := context.WithCancel(context.Background())
	fc := &wssFrameConn{
		conn:       conn,
		remoteAddr: remoteDisplay,
		ctx:        wctx,
		cancel:     cancel,
	}

	var remoteID string
	if len(opts.LinkKey) > 0 {
		remoteID, err = exchangeRouteIDStealth(ctx, fc, opts.LocalRouteID, opts.LinkKey, false, nil)
	} else {
		remoteID, err = exchangeRouteID(ctx, fc, opts.LocalRouteID)
	}
	if err != nil {
		_ = fc.Close()
		return nil, "", err
	}
	return fc, remoteID, nil
}
